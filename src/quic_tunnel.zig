const std = @import("std");
const net_os = @import("net_os.zig");
const capnp = @import("capnp.zig");
const config = @import("config.zig");
const origin = @import("origin.zig");
const c = @cImport({
    @cInclude("c_shim.h");
});

const ALPN_ARGOTUNNEL = "\x0aargotunnel";
const WRITE_FLAG_FIN: u32 = 0x02; // NGTCP2_WRITE_STREAM_FLAG_FIN
const RECV_FLAG_FIN: u32 = 0x01;
const MAX_OUT_BUF: usize = 2 * 1024 * 1024;

pub const RunOutcome = enum {
    graceful,
    retry,
    fatal,
};

pub const RunResult = struct {
    outcome: RunOutcome,
    registered: bool,
};

pub const TunnelParams = struct {
    allocator: std.mem.Allocator,
    edge_addr: std.net.Address,
    sni: [:0]const u8,
    quic_tls_ctx: *c.cf_tls_ctx,
    origin_tls_verify: *c.cf_tls_ctx,
    origin_tls_insecure: *c.cf_tls_ctx,
    creds: *const config.TunnelCreds,
    client_id: [16]u8,
    conn_index: u8,
    prev_attempts: u8,
    origin_url: *const config.OriginUrl,
    url_explicit: bool,
    host_header: []const u8,
    no_tls_verify: bool,
    ingress: *config.IngressStore,
    local_ingress_json: []const u8,
    stop_flag: ?*std.atomic.Value(bool) = null,
    registered_flag: ?*std.atomic.Value(bool) = null,
    skip_local_config_push: bool = false,
};

fn isStopped(params: *const TunnelParams) bool {
    return net_os.shutdown_requested.load(.acquire) or (if (params.stop_flag) |sf| sf.load(.acquire) else false);
}

const StreamMode = enum { preamble, data_body, rpc_body, done };

const StreamEntry = struct {
    allocator: std.mem.Allocator,
    id: i64,
    mode: StreamMode = .preamble,
    in_buf: std.ArrayList(u8),
    req_pipe: origin.StreamPipe,
    wake: *net_os.WakePair,

    out_mu: std.Thread.Mutex = .{},
    out_cv: std.Thread.Condition = .{},
    out_buf: std.ArrayList(u8),
    out_pos: usize = 0,
    out_eof: bool = false,
    out_fin_sent: bool = false,
    out_aborted: bool = false,

    remote_closed: bool = false,
    worker_done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    worker_thread: ?std.Thread = null,

    fn create(allocator: std.mem.Allocator, id: i64, wake: *net_os.WakePair) !*StreamEntry {
        const e = try allocator.create(StreamEntry);
        e.* = .{
            .allocator = allocator,
            .id = id,
            .in_buf = std.ArrayList(u8).init(allocator),
            .req_pipe = origin.StreamPipe.init(allocator, wake),
            .wake = wake,
            .out_buf = std.ArrayList(u8).init(allocator),
        };
        return e;
    }

    fn destroy(self: *StreamEntry) void {
        if (self.worker_thread) |t| {
            t.join();
            self.worker_thread = null;
        }
        self.req_pipe.deinit();
        self.in_buf.deinit();
        self.out_buf.deinit();
        self.allocator.destroy(self);
    }

    fn queueOut(self: *StreamEntry, data: []const u8) bool {
        self.out_mu.lock();
        defer self.out_mu.unlock();
        while (!self.out_aborted and (self.out_buf.items.len - self.out_pos) > MAX_OUT_BUF) {
            self.out_cv.timedWait(&self.out_mu, 20 * std.time.ns_per_ms) catch {};
        }
        if (self.out_aborted) return false;
        self.out_buf.appendSlice(data) catch return false;
        self.wake.signal();
        return true;
    }

    fn queueOutImmediate(self: *StreamEntry, data: []const u8) void {
        self.out_mu.lock();
        defer self.out_mu.unlock();
        if (self.out_aborted) return;
        self.out_buf.appendSlice(data) catch {};
        self.wake.signal();
    }

    fn finishOut(self: *StreamEntry) void {
        self.out_mu.lock();
        self.out_eof = true;
        self.out_cv.broadcast();
        self.out_mu.unlock();
        self.wake.signal();
    }

    fn abort(self: *StreamEntry) void {
        self.out_mu.lock();
        self.out_aborted = true;
        self.out_eof = true;
        self.out_cv.broadcast();
        self.out_mu.unlock();
        self.req_pipe.close();
    }
};

const WorkerArgs = struct {
    entry: *StreamEntry,
    params: *const TunnelParams,
    req_raw: []u8,
    req_reader: capnp.Reader,
    req: capnp.ConnectRequest,
};

const QuicSinkCtx = struct {
    entry: *StreamEntry,
    allocator: std.mem.Allocator,
    headers_sent: bool = false,
};

fn quicSinkOnHeaders(ctx_ptr: *anyopaque, status: u16, headers: []const config.HeaderPair, _: bool) bool {
    const sc: *QuicSinkCtx = @ptrCast(@alignCast(ctx_ptr));
    if (sc.headers_sent) return true;
    sc.headers_sent = true;

    var metas = std.ArrayList(capnp.Metadata).init(sc.allocator);
    defer metas.deinit();
    var owned_keys = std.ArrayList([]u8).init(sc.allocator);
    defer {
        for (owned_keys.items) |k| sc.allocator.free(k);
        owned_keys.deinit();
    }

    var sbuf: [16]u8 = undefined;
    const status_str = std.fmt.bufPrint(&sbuf, "{d}", .{status}) catch "502";
    metas.append(.{ .key = "HttpStatus", .val = status_str }) catch return false;

    for (headers) |h| {
        const key = std.fmt.allocPrint(sc.allocator, "HttpHeader:{s}", .{h.name}) catch return false;
        owned_keys.append(key) catch {
            sc.allocator.free(key);
            return false;
        };
        metas.append(.{ .key = key, .val = h.val }) catch return false;
    }

    return sendConnectResp(sc.allocator, sc.entry, "", metas.items);
}

fn quicSinkOnBody(ctx_ptr: *anyopaque, data: []const u8) bool {
    const sc: *QuicSinkCtx = @ptrCast(@alignCast(ctx_ptr));
    if (data.len == 0) return true;
    return sc.entry.queueOut(data);
}

fn quicSinkOnDone(ctx_ptr: *anyopaque) void {
    const sc: *QuicSinkCtx = @ptrCast(@alignCast(ctx_ptr));
    sc.entry.finishOut();
}

fn sendConnectResp(allocator: std.mem.Allocator, entry: *StreamEntry, err_text: []const u8, metas: []const capnp.Metadata) bool {
    const framed = capnp.encodeConnectResponse(allocator, err_text, metas) catch return false;
    defer allocator.free(framed);
    var preamble: [8]u8 = undefined;
    @memcpy(preamble[0..6], &capnp.DATA_STREAM_SIG);
    @memcpy(preamble[6..8], capnp.PROTOCOL_VERSION);
    if (!entry.queueOut(&preamble)) return false;
    return entry.queueOut(framed);
}

fn sendStaticStatus(allocator: std.mem.Allocator, entry: *StreamEntry, status: u16, body: []const u8) void {
    var sbuf: [16]u8 = undefined;
    const status_str = std.fmt.bufPrint(&sbuf, "{d}", .{status}) catch "500";
    if (body.len > 0) {
        var lbuf: [16]u8 = undefined;
        const len_str = std.fmt.bufPrint(&lbuf, "{d}", .{body.len}) catch "0";
        const metas = [_]capnp.Metadata{
            .{ .key = "HttpStatus", .val = status_str },
            .{ .key = "HttpHeader:Content-Type", .val = "text/plain" },
            .{ .key = "HttpHeader:Content-Length", .val = len_str },
        };
        if (sendConnectResp(allocator, entry, "", &metas)) {
            _ = entry.queueOut(body);
        }
    } else {
        const metas = [_]capnp.Metadata{.{ .key = "HttpStatus", .val = status_str }};
        _ = sendConnectResp(allocator, entry, "", &metas);
    }
    entry.finishOut();
}

fn extractPathAndQuery(dest: []const u8) []const u8 {
    if (std.mem.indexOf(u8, dest, "://")) |p| {
        const after = dest[p + 3 ..];
        if (std.mem.indexOfScalar(u8, after, '/')) |sl| return after[sl..];
        return "/";
    }
    if (dest.len > 0 and dest[0] == '/') return dest;
    return "/";
}

fn dataStreamWorker(args_ptr: *WorkerArgs) void {
    const allocator = args_ptr.entry.allocator;
    const entry = args_ptr.entry;
    const params = args_ptr.params;
    const req_raw = args_ptr.req_raw;
    var req_reader = args_ptr.req_reader;
    const req = args_ptr.req;
    defer {
        allocator.free(req.metadata);
        req_reader.deinit();
        allocator.free(req_raw);
        allocator.destroy(args_ptr);
        entry.worker_done.store(true, .release);
        entry.wake.signal();
    }

    if (req.conn_type != .http and req.conn_type != .websocket) {
        sendStaticStatus(allocator, entry, 502, "");
        return;
    }

    var method: []const u8 = "GET";
    var req_host: []const u8 = "";
    var headers = std.ArrayList(config.HeaderPair).init(allocator);
    defer headers.deinit();

    for (req.metadata) |m| {
        if (std.mem.eql(u8, m.key, "HttpMethod")) {
            method = m.val;
        } else if (std.mem.eql(u8, m.key, "HttpHost")) {
            req_host = m.val;
        } else if (std.mem.startsWith(u8, m.key, "HttpHeader:")) {
            const hname = m.key["HttpHeader:".len..];
            headers.append(.{ .name = hname, .val = m.val }) catch {};
        }
    }

    const req_path = extractPathAndQuery(req.dest);

    var target = origin.OriginTarget{
        .scheme = params.origin_url.scheme,
        .host = params.origin_url.host,
        .host_header = params.origin_url.host_header,
        .port = params.origin_url.port,
        .is_tls = params.origin_url.is_tls,
        .no_tls_verify = params.no_tls_verify,
    };
    var hh_override = params.host_header;

    var matched_opt: ?@TypeOf(params.ingress.matchRule(req_host, req_path, allocator).?) = null;
    defer if (matched_opt) |*m| m.deinit(allocator);

    if (!params.url_explicit) {
        if (params.ingress.matchRule(req_host, req_path, allocator)) |m| {
            matched_opt = m;
            switch (m.rule.kind) {
                .http_status => {
                    sendStaticStatus(allocator, entry, m.rule.status_code, "");
                    return;
                },
                .hello_world => {
                    sendStaticStatus(allocator, entry, 200, "Hello World from cloudflared-zig\n");
                    return;
                },
                .unsupported => {
                    sendStaticStatus(allocator, entry, 502, "");
                    return;
                },
                .http => {
                    if (m.rule.target) |t| {
                        target.scheme = t.scheme;
                        target.host = t.host;
                        target.host_header = t.host_header;
                        target.port = t.port;
                        target.is_tls = t.is_tls;
                    }
                    if (hh_override.len == 0) hh_override = m.rule.host_header;
                    target.no_tls_verify = target.no_tls_verify or m.rule.no_tls_verify;
                },
            }
        } else if (params.ingress.has_local) {
            sendStaticStatus(allocator, entry, 503, "");
            return;
        }
    }

    var sink_ctx = QuicSinkCtx{ .entry = entry, .allocator = allocator };
    const sink = origin.ResponseSink{
        .ctx = &sink_ctx,
        .on_headers = quicSinkOnHeaders,
        .on_body = quicSinkOnBody,
        .on_done = quicSinkOnDone,
    };

    origin.proxyToOrigin(
        allocator,
        params.origin_tls_verify,
        params.origin_tls_insecure,
        target,
        hh_override,
        .{
            .method = method,
            .path = req_path,
            .req_host = req_host,
            .is_websocket = req.conn_type == .websocket,
            .headers = headers.items,
            .req_body = &entry.req_pipe,
        },
        sink,
    );
}

const QuicState = struct {
    allocator: std.mem.Allocator,
    params: *const TunnelParams,
    q: ?*c.cf_quic = null,
    wake: *net_os.WakePair,
    streams: std.AutoHashMap(i64, *StreamEntry),

    handshake_done: bool = false,
    ctrl_stream_id: i64 = -1,
    ctrl_in: std.ArrayList(u8),
    ctrl_out: std.ArrayList(u8),
    ctrl_out_pos: usize = 0,
    boot_sent: bool = false,
    reg_sent: bool = false,
    registered: bool = false,
    remotely_managed: bool = false,
    unreg_sent: bool = false,
    unreg_done: bool = false,
    unreg_deadline_ns: u64 = 0,
    failed: bool = false,

    fn deinit(self: *QuicState) void {
        var it = self.streams.valueIterator();
        while (it.next()) |ep| {
            ep.*.abort();
            ep.*.destroy();
        }
        self.streams.deinit();
        self.ctrl_in.deinit();
        self.ctrl_out.deinit();
    }

    fn processControlIn(self: *QuicState) void {
        while (self.ctrl_in.items.len > 0) {
            var dec = capnp.decodeRpcMessage(self.allocator, self.ctrl_in.items) catch |err| switch (err) {
                error.NeedMoreData => return,
                else => {
                    const dump_len = @min(self.ctrl_in.items.len, 64);
                    std.log.err("[quic] invalid control RPC message: {any} len={d} hex={}", .{
                        err,
                        self.ctrl_in.items.len,
                        std.fmt.fmtSliceHexLower(self.ctrl_in.items[0..dump_len]),
                    });
                    self.failed = true;
                    return;
                },
            };
            const consumed = dec.consumed;
            switch (dec.msg) {
                .return_results => |*rr| {
                    defer rr.msg.deinit();
                    if (rr.answer_id == 1) {
                        // Do NOT Finish(1): keep Bootstrap promisedAnswer alive for q=3 and q=4.
                    } else if (rr.answer_id == 2) {
                        const reg_res = capnp.decodeRegistrationResult(&rr.msg, rr.payload_content) catch {
                            std.log.err("[quic] failed to decode RegisterConnection response", .{});
                            self.failed = true;
                            return;
                        };
                        const fin = capnp.encodeFinish(self.allocator, 2) catch null;
                        if (fin) |b| {
                            self.ctrl_out.appendSlice(b) catch {};
                            self.allocator.free(b);
                        }
                        switch (reg_res) {
                            .ok => |ok| {
                                self.registered = true;
                                if (self.params.registered_flag) |rf| rf.store(true, .release);
                                self.remotely_managed = ok.remotely_managed;
                                const conn_uuid = config.formatUuid(ok.uuid);
                                std.log.info("[conn {d}] Registered QUIC tunnel connection connID={s} location={s} remotelyManaged={}", .{
                                    self.params.conn_index,
                                    conn_uuid,
                                    ok.location_name,
                                    ok.remotely_managed,
                                });
                                if (self.params.conn_index == 0 and !ok.remotely_managed and !self.params.skip_local_config_push) {
                                    const cfg_msg = capnp.encodeUpdateLocalConfiguration(self.allocator, 3, 1, self.params.local_ingress_json) catch null;
                                    if (cfg_msg) |b| {
                                        self.ctrl_out.appendSlice(b) catch {};
                                        self.allocator.free(b);
                                    }
                                }
                            },
                            .err => |e| {
                                std.log.err("[conn {d}] edge rejected QUIC registration: {s}", .{ self.params.conn_index, e.cause });
                                self.failed = true;
                            },
                        }
                    } else if (rr.answer_id == 3 or rr.answer_id == 4) {
                        const fin = capnp.encodeFinish(self.allocator, rr.answer_id) catch null;
                        if (fin) |b| {
                            self.ctrl_out.appendSlice(b) catch {};
                            self.allocator.free(b);
                        }
                        if (rr.answer_id == 4) {
                            self.unreg_done = true;
                            std.log.info("[conn {d}] Unregistered QUIC tunnel connection", .{self.params.conn_index});
                        }
                    }
                },
                .return_exception => |ex| {
                    if (ex.answer_id == 2) {
                        std.log.err("[conn {d}] RegisterConnection RPC exception: {s}", .{ self.params.conn_index, ex.reason });
                        self.failed = true;
                    } else if (ex.answer_id == 4) {
                        self.unreg_done = true;
                    }
                },
                .return_empty => |re| {
                    if (re.answer_id == 4) {
                        self.unreg_done = true;
                        std.log.info("[conn {d}] Unregistered QUIC tunnel connection", .{self.params.conn_index});
                    }
                },
                else => {},
            }
            const rem = self.ctrl_in.items.len - consumed;
            if (rem > 0) std.mem.copyForwards(u8, self.ctrl_in.items[0..rem], self.ctrl_in.items[consumed..]);
            self.ctrl_in.shrinkRetainingCapacity(rem);
        }
    }

    fn processStreamRpc(self: *QuicState, entry: *StreamEntry) void {
        while (entry.in_buf.items.len > 0) {
            var dec = capnp.decodeRpcMessage(self.allocator, entry.in_buf.items) catch |err| switch (err) {
                error.NeedMoreData => return,
                else => {
                    entry.mode = .done;
                    entry.finishOut();
                    return;
                },
            };
            const consumed = dec.consumed;
            switch (dec.msg) {
                .bootstrap => |b| {
                    const reply = capnp.encodeBootstrapReturn(self.allocator, b.question_id, 1) catch null;
                    if (reply) |bytes| {
                        entry.queueOutImmediate(bytes);
                        self.allocator.free(bytes);
                    }
                },
                .call => |*call| {
                    defer call.msg.deinit();
                    if (call.interface_id == capnp.CONFIGURATION_MANAGER_ID and call.method_id == capnp.METHOD_UPDATE_CONFIGURATION) {
                        var applied: i32 = 0;
                        var err_txt: []const u8 = "";
                        if (call.params_content) |pc| {
                            const ver = call.msg.getI32(pc, 0);
                            const cfg_bytes = call.msg.getData(pc, 0) catch "";
                            if (self.params.ingress.applyRemoteJson(ver, cfg_bytes)) |v| {
                                applied = v;
                                std.log.info("[quic] Updated remote configuration version={d}", .{v});
                            } else |err| {
                                err_txt = @errorName(err);
                            }
                        }
                        const reply = capnp.encodeUpdateConfigReturn(self.allocator, call.question_id, applied, err_txt) catch null;
                        if (reply) |bytes| {
                            entry.queueOutImmediate(bytes);
                            self.allocator.free(bytes);
                        }
                    } else {
                        const reply = capnp.encodeReturnException(self.allocator, call.question_id, "unsupported method") catch null;
                        if (reply) |bytes| {
                            entry.queueOutImmediate(bytes);
                            self.allocator.free(bytes);
                        }
                    }
                },
                else => {},
            }
            const rem = entry.in_buf.items.len - consumed;
            if (rem > 0) std.mem.copyForwards(u8, entry.in_buf.items[0..rem], entry.in_buf.items[consumed..]);
            entry.in_buf.shrinkRetainingCapacity(rem);
        }
    }

    fn handleStreamData(self: *QuicState, stream_id: i64, flags: u32, data: []const u8) void {
        const is_fin = (flags & RECV_FLAG_FIN) != 0;
        if (stream_id == self.ctrl_stream_id) {
            if (data.len > 0) {
                self.ctrl_in.appendSlice(data) catch {};
                self.processControlIn();
                if (self.q) |q| {
                    c.cf_quic_extend_stream_offset(q, stream_id, data.len);
                    c.cf_quic_extend_conn_offset(q, data.len);
                }
            }
            return;
        }

        const gop = self.streams.getOrPut(stream_id) catch return;
        if (!gop.found_existing) {
            gop.value_ptr.* = StreamEntry.create(self.allocator, stream_id, self.wake) catch {
                _ = self.streams.remove(stream_id);
                return;
            };
        }
        const entry = gop.value_ptr.*;

        if (entry.mode == .preamble) {
            if (data.len > 0) entry.in_buf.appendSlice(data) catch return;
            if (entry.in_buf.items.len < 6) return;

            if (std.mem.eql(u8, entry.in_buf.items[0..6], &capnp.DATA_STREAM_SIG)) {
                if (entry.in_buf.items.len < 8) return;
                const peek = capnp.decodeConnectRequest(self.allocator, entry.in_buf.items[8..]) catch |err| switch (err) {
                    error.NeedMoreData => return,
                    else => {
                        entry.mode = .done;
                        entry.finishOut();
                        return;
                    },
                };
                const total_hdr = 8 + peek.consumed;
                var peek_reader = peek.reader;
                peek_reader.deinit();
                self.allocator.free(peek.req.metadata);

                const req_raw = self.allocator.dupe(u8, entry.in_buf.items[8..total_hdr]) catch {
                    entry.mode = .done;
                    entry.finishOut();
                    return;
                };
                const dec = capnp.decodeConnectRequest(self.allocator, req_raw) catch {
                    self.allocator.free(req_raw);
                    entry.mode = .done;
                    entry.finishOut();
                    return;
                };

                const leftover = entry.in_buf.items[total_hdr..];
                if (leftover.len > 0) {
                    _ = entry.req_pipe.push(leftover);
                }
                if (is_fin) entry.req_pipe.finishWrite();
                if (self.q) |q| {
                    c.cf_quic_extend_stream_offset(q, stream_id, total_hdr);
                    c.cf_quic_extend_conn_offset(q, total_hdr);
                }
                entry.in_buf.clearAndFree();
                entry.mode = .data_body;

                const wargs = self.allocator.create(WorkerArgs) catch {
                    var r = dec.reader;
                    r.deinit();
                    self.allocator.free(dec.req.metadata);
                    self.allocator.free(req_raw);
                    entry.finishOut();
                    return;
                };
                wargs.* = .{
                    .entry = entry,
                    .params = self.params,
                    .req_raw = req_raw,
                    .req_reader = dec.reader,
                    .req = dec.req,
                };
                entry.worker_thread = std.Thread.spawn(.{}, dataStreamWorker, .{wargs}) catch {
                    var r = dec.reader;
                    r.deinit();
                    self.allocator.free(dec.req.metadata);
                    self.allocator.free(req_raw);
                    self.allocator.destroy(wargs);
                    entry.worker_done.store(true, .release);
                    entry.finishOut();
                    return;
                };
            } else if (std.mem.eql(u8, entry.in_buf.items[0..6], &capnp.RPC_STREAM_SIG)) {
                const rest_len = entry.in_buf.items.len - 6;
                if (rest_len > 0) std.mem.copyForwards(u8, entry.in_buf.items[0..rest_len], entry.in_buf.items[6..]);
                entry.in_buf.shrinkRetainingCapacity(rest_len);
                entry.mode = .rpc_body;
                if (self.q) |q| {
                    c.cf_quic_extend_stream_offset(q, stream_id, data.len);
                    c.cf_quic_extend_conn_offset(q, data.len);
                }
                self.processStreamRpc(entry);
            } else {
                entry.mode = .done;
                entry.finishOut();
            }
            return;
        }

        if (entry.mode == .data_body) {
            if (data.len > 0) {
                _ = entry.req_pipe.push(data);
            }
            if (is_fin) entry.req_pipe.finishWrite();
            return;
        }

        if (entry.mode == .rpc_body) {
            if (data.len > 0) {
                entry.in_buf.appendSlice(data) catch return;
                if (self.q) |q| {
                    c.cf_quic_extend_stream_offset(q, stream_id, data.len);
                    c.cf_quic_extend_conn_offset(q, data.len);
                }
                self.processStreamRpc(entry);
            }
            if (is_fin) entry.finishOut();
        }
    }
};

fn quicOnRecvStreamData(ud: ?*anyopaque, stream_id: i64, flags: u32, data: [*c]const u8, datalen: usize) callconv(.C) void {
    const st: *QuicState = @ptrCast(@alignCast(ud.?));
    const slice: []const u8 = if (datalen > 0) data[0..datalen] else &.{};
    st.handleStreamData(stream_id, flags, slice);
}

fn quicOnStreamClose(ud: ?*anyopaque, stream_id: i64, _: u64) callconv(.C) void {
    const st: *QuicState = @ptrCast(@alignCast(ud.?));
    if (st.streams.get(stream_id)) |entry| {
        entry.remote_closed = true;
        entry.req_pipe.finishWrite();
        entry.abort();
    } else if (stream_id == st.ctrl_stream_id and !st.unreg_sent) {
        st.failed = true;
    }
}

fn quicOnHandshakeCompleted(ud: ?*anyopaque) callconv(.C) void {
    const st: *QuicState = @ptrCast(@alignCast(ud.?));
    st.handshake_done = true;
}

fn encodeSockaddr(addr: std.net.Address, out: *[128]u8) u32 {
    const slen: usize = addr.getOsSockLen();
    const src: [*]const u8 = @ptrCast(&addr.any);
    @memcpy(out[0..slen], src[0..slen]);
    return @intCast(slen);
}

pub fn runOnce(params: *const TunnelParams) RunResult {
    const a = params.allocator;
    var wake = net_os.WakePair.init() catch return .{ .outcome = .retry, .registered = false };
    defer wake.deinit();

    const udp = net_os.openConnectedUdp(params.edge_addr) catch |err| {
        std.log.warn("[conn {d}] QUIC UDP open error: {any}", .{ params.conn_index, err });
        return .{ .outcome = .retry, .registered = false };
    };
    defer net_os.closeSocket(udp.fd);

    var lbuf: [128]u8 = undefined;
    var rbuf: [128]u8 = undefined;
    const llen = encodeSockaddr(udp.local, &lbuf);
    const rlen = encodeSockaddr(params.edge_addr, &rbuf);

    var st = QuicState{
        .allocator = a,
        .params = params,
        .wake = &wake,
        .streams = std.AutoHashMap(i64, *StreamEntry).init(a),
        .ctrl_in = std.ArrayList(u8).init(a),
        .ctrl_out = std.ArrayList(u8).init(a),
    };
    defer st.deinit();

    const cbs = c.cf_quic_callbacks{
        .on_recv_stream_data = quicOnRecvStreamData,
        .on_stream_close = quicOnStreamClose,
        .on_stream_open = null,
        .on_handshake_completed = quicOnHandshakeCompleted,
        .on_acked_stream_data_offset = null,
    };

    const start_ns = net_os.nowNs();
    const q = c.cf_quic_client_new(params.quic_tls_ctx, &lbuf, llen, &rbuf, rlen, params.sni.ptr, ALPN_ARGOTUNNEL.ptr, ALPN_ARGOTUNNEL.len, start_ns, &cbs, &st) orelse
        return .{ .outcome = .retry, .registered = false };
    defer c.cf_quic_free(q);
    st.q = q;

    var ip_buf: [16]u8 = undefined;
    const local_ip = net_os.localIpBytes(udp.local, &ip_buf);

    var pkt: [1500]u8 = undefined;
    var to_remove = std.ArrayList(i64).init(a);
    defer to_remove.deinit();

    std.log.info("[conn {d}] Dialing Cloudflare edge (QUIC ngtcp2+wolfSSL)", .{params.conn_index});

    while (true) {
        const now = net_os.nowNs();

        // Open control stream 0 and pipeline Bootstrap + RegisterConnection.
        if (st.handshake_done and !st.boot_sent) {
            var sid: i64 = 0;
            if (c.cf_quic_open_bidi_stream(q, &sid) == 0) {
                st.ctrl_stream_id = sid;
                const boot = capnp.encodeBootstrap(a, 1) catch return .{ .outcome = .retry, .registered = st.registered };
                defer a.free(boot);
                st.ctrl_out.appendSlice(boot) catch return .{ .outcome = .retry, .registered = st.registered };
                st.boot_sent = true;

                const arch = if (net_os.is_windows) "windows_amd64" else "linux_amd64";
                const reg = capnp.encodeRegisterConnection(
                    a,
                    2,
                    1,
                    params.creds.account_tag,
                    params.creds.secret,
                    params.creds.tunnel_id,
                    params.conn_index,
                    params.client_id,
                    local_ip,
                    config.VERSION,
                    arch,
                    params.prev_attempts,
                ) catch return .{ .outcome = .retry, .registered = st.registered };
                defer a.free(reg);
                st.ctrl_out.appendSlice(reg) catch return .{ .outcome = .retry, .registered = st.registered };
                st.reg_sent = true;
            }
        }

        // Initiate graceful UnregisterConnection on shutdown signal.
        if (isStopped(params) and !st.unreg_sent) {
            if (!st.registered) {
                const cn = c.cf_quic_write_close(q, 0, &pkt, pkt.len, now);
                if (cn > 0) net_os.sendUdp(udp.fd, pkt[0..@intCast(cn)]) catch {};
                return .{ .outcome = .graceful, .registered = st.registered };
            }
            const unreg = capnp.encodeUnregisterConnection(a, 4, 1) catch null;
            if (unreg) |b| {
                st.ctrl_out.appendSlice(b) catch {};
                a.free(b);
            }
            st.unreg_sent = true;
            const deadline_s: u64 = if (params.stop_flag != null) 3 else 5;
            st.unreg_deadline_ns = now + deadline_s * std.time.ns_per_s;
        }
        if (st.unreg_sent and (st.unreg_done or now >= st.unreg_deadline_ns)) {
            const cn = c.cf_quic_write_close(q, 0, &pkt, pkt.len, now);
            if (cn > 0) net_os.sendUdp(udp.fd, pkt[0..@intCast(cn)]) catch {};
            return .{ .outcome = .graceful, .registered = st.registered };
        }

        // Flush control stream outbound bytes.
        while (st.ctrl_stream_id >= 0 and st.ctrl_out_pos < st.ctrl_out.items.len) {
            const rem = st.ctrl_out.items[st.ctrl_out_pos..];
            var consumed: u64 = 0;
            const wn = c.cf_quic_write_stream(q, st.ctrl_stream_id, 0, rem.ptr, rem.len, &consumed, &pkt, pkt.len, now);
            if (wn > 0) net_os.sendUdp(udp.fd, pkt[0..@intCast(wn)]) catch break;
            if (consumed > 0) {
                st.ctrl_out_pos += @intCast(consumed);
                if (st.ctrl_out_pos == st.ctrl_out.items.len) {
                    st.ctrl_out.clearRetainingCapacity();
                    st.ctrl_out_pos = 0;
                }
            }
            if (wn <= 0 and consumed == 0) break;
        }

        // Flush data/RPC streams and extend flow control for consumed inbound bytes.
        to_remove.clearRetainingCapacity();
        var it = st.streams.iterator();
        while (it.next()) |kv| {
            const entry = kv.value_ptr.*;
            const consumed_in = entry.req_pipe.takeConsumed();
            if (consumed_in > 0) {
                c.cf_quic_extend_stream_offset(q, entry.id, consumed_in);
                c.cf_quic_extend_conn_offset(q, consumed_in);
            }

            if (!entry.out_fin_sent) {
                entry.out_mu.lock();
                var sent_any = false;
                while (entry.out_pos < entry.out_buf.items.len or (entry.out_eof and !entry.out_fin_sent)) {
                    const rem = entry.out_buf.items[entry.out_pos..];
                    const send_fin = entry.out_eof;
                    const flags: u32 = if (send_fin) WRITE_FLAG_FIN else 0;
                    var consumed: u64 = 0;
                    const wn = c.cf_quic_write_stream(q, entry.id, flags, rem.ptr, rem.len, &consumed, &pkt, pkt.len, now);
                    if (wn > 0) net_os.sendUdp(udp.fd, pkt[0..@intCast(wn)]) catch break;
                    if (consumed > 0) {
                        entry.out_pos += @intCast(consumed);
                        sent_any = true;
                        if (entry.out_pos == entry.out_buf.items.len) {
                            entry.out_buf.clearRetainingCapacity();
                            entry.out_pos = 0;
                        }
                    }
                    if (send_fin and entry.out_pos == entry.out_buf.items.len and wn > 0) {
                        entry.out_fin_sent = true;
                        break;
                    }
                    if (wn <= 0 and consumed == 0) break;
                }
                if (sent_any) entry.out_cv.broadcast();
                entry.out_mu.unlock();
            }

            if (entry.worker_done.load(.acquire) and (entry.out_fin_sent or entry.remote_closed)) {
                to_remove.append(entry.id) catch {};
            } else if (entry.mode == .rpc_body and entry.out_fin_sent and entry.remote_closed) {
                to_remove.append(entry.id) catch {};
            }
        }
        for (to_remove.items) |sid| {
            if (st.streams.fetchRemove(sid)) |kv| {
                const discarded = kv.value.req_pipe.takeConsumed() + kv.value.req_pipe.unreadBytes();
                if (discarded > 0) {
                    c.cf_quic_extend_conn_offset(q, discarded);
                }
                kv.value.destroy();
            }
        }

        // Write pending ACK/control/crypto packets.
        while (true) {
            const wn = c.cf_quic_write_pkt(q, &pkt, pkt.len, now);
            if (wn <= 0) break;
            net_os.sendUdp(udp.fd, pkt[0..@intCast(wn)]) catch break;
        }

        if (st.failed or c.cf_quic_is_draining_or_closing(q) != 0) {
            return .{
                .outcome = if (isStopped(params)) .graceful else .retry,
                .registered = st.registered,
            };
        }

        var wait_ms: i32 = 25;
        const exp = c.cf_quic_get_expiry(q);
        if (exp > now) {
            const diff_ms = (exp - now) / std.time.ns_per_ms;
            wait_ms = @intCast(@min(@max(diff_ms, 1), 100));
        }

        var pfds = [2]net_os.PollFd{
            .{ .fd = udp.fd, .events = net_os.POLLIN, .revents = 0 },
            .{ .fd = wake.read_fd, .events = net_os.POLLIN, .revents = 0 },
        };
        const ready = net_os.poll(&pfds, wait_ms) catch return .{ .outcome = .retry, .registered = st.registered };
        const rnow = net_os.nowNs();
        if (ready > 0) {
            if ((pfds[1].revents & net_os.POLLIN) != 0) {
                wake.drain();
            }
            if ((pfds[0].revents & net_os.POLLIN) != 0) {
                while (true) {
                    const rn = net_os.recvUdp(udp.fd, &pkt) catch break;
                    if (rn == 0) break;
                    const rc = c.cf_quic_read_pkt(q, &lbuf, llen, &rbuf, rlen, pkt[0..rn].ptr, rn, rnow);
                    if (rc != 0 and c.cf_quic_is_draining_or_closing(q) != 0) break;
                }
            }
        }
        if (rnow >= c.cf_quic_get_expiry(q)) {
            if (c.cf_quic_handle_expiry(q, rnow) != 0) {
                return .{
                    .outcome = if (isStopped(params)) .graceful else .retry,
                    .registered = st.registered,
                };
            }
        }
    }
}
