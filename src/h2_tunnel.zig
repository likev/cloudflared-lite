const std = @import("std");
const net_os = @import("net_os.zig");
const capnp = @import("capnp.zig");
const config = @import("config.zig");
const origin = @import("origin.zig");
const quic_tunnel = @import("quic_tunnel.zig");
const c = @cImport({
    @cInclude("c_shim.h");
});

pub const RunOutcome = quic_tunnel.RunOutcome;
pub const RunResult = quic_tunnel.RunResult;

pub const TunnelParams = struct {
    allocator: std.mem.Allocator,
    edge_addr: std.net.Address,
    sni: [:0]const u8,
    h2_tls_ctx: *c.cf_tls_ctx,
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

const UPGRADE_HDR = "cf-cloudflared-proxy-connection-upgrade";
const RESP_HEADERS_HDR = "cf-cloudflared-response-headers";
const RESP_META_HDR = "cf-cloudflared-response-meta";
const META_ORIGIN = "{\"src\":\"origin\"}";
const META_CLOUDFLARED = "{\"src\":\"cloudflared\"}";
const MAX_OUT_BUF: usize = 2 * 1024 * 1024;
const MAX_CONFIG_BODY: usize = 1024 * 1024;

const StreamKind = enum { pending, control, config_update, proxy };

const OwnedHeader = struct {
    name: []u8,
    val: []u8,
};

const H2StreamEntry = struct {
    allocator: std.mem.Allocator,
    id: i32,
    kind: StreamKind = .pending,
    method: []u8 = &.{},
    path: []u8 = &.{},
    req_host: []u8 = &.{},
    upgrade: []u8 = &.{},
    req_headers: std.ArrayList(OwnedHeader),
    req_pipe: origin.StreamPipe,
    in_buf: std.ArrayList(u8),
    wake: *net_os.WakePair,

    out_mu: std.Thread.Mutex = .{},
    out_cv: std.Thread.Condition = .{},
    headers_ready: bool = false,
    headers_submitted: bool = false,
    resp_status: u16 = 502,
    resp_b64_headers: []u8 = &.{},
    resp_cl: []u8 = &.{},
    resp_content_type: []const u8 = "",
    resp_meta: []const u8 = META_ORIGIN,
    resp_include_user_hdrs: bool = true,
    resp_has_body: bool = false,
    out_buf: std.ArrayList(u8),
    out_pos: usize = 0,
    out_eof: bool = false,
    out_deferred: bool = false,
    out_aborted: bool = false,
    out_stream_ended: bool = false,

    remote_closed: bool = false,
    worker_done: std.atomic.Value(bool) = std.atomic.Value(bool).init(true),
    worker_thread: ?std.Thread = null,

    fn create(allocator: std.mem.Allocator, id: i32, wake: *net_os.WakePair) !*H2StreamEntry {
        const e = try allocator.create(H2StreamEntry);
        e.* = .{
            .allocator = allocator,
            .id = id,
            .req_headers = std.ArrayList(OwnedHeader).init(allocator),
            .req_pipe = origin.StreamPipe.init(allocator, wake),
            .in_buf = std.ArrayList(u8).init(allocator),
            .wake = wake,
            .out_buf = std.ArrayList(u8).init(allocator),
        };
        return e;
    }

    fn destroy(self: *H2StreamEntry) void {
        if (self.worker_thread) |t| {
            t.join();
            self.worker_thread = null;
        }
        if (self.method.len > 0) self.allocator.free(self.method);
        if (self.path.len > 0) self.allocator.free(self.path);
        if (self.req_host.len > 0) self.allocator.free(self.req_host);
        if (self.upgrade.len > 0) self.allocator.free(self.upgrade);
        for (self.req_headers.items) |h| {
            self.allocator.free(h.name);
            self.allocator.free(h.val);
        }
        self.req_headers.deinit();
        if (self.resp_b64_headers.len > 0) self.allocator.free(self.resp_b64_headers);
        if (self.resp_cl.len > 0) self.allocator.free(self.resp_cl);
        self.req_pipe.deinit();
        self.in_buf.deinit();
        self.out_buf.deinit();
        self.allocator.destroy(self);
    }

    fn setResponseHead(
        self: *H2StreamEntry,
        status: u16,
        b64_headers: []u8,
        cl: []u8,
        content_type: []const u8,
        meta: []const u8,
        include_user_hdrs: bool,
        has_body: bool,
    ) bool {
        self.out_mu.lock();
        defer self.out_mu.unlock();
        if (self.out_aborted or self.headers_ready) {
            if (b64_headers.len > 0) self.allocator.free(b64_headers);
            if (cl.len > 0) self.allocator.free(cl);
            return false;
        }
        self.resp_status = status;
        self.resp_b64_headers = b64_headers;
        self.resp_cl = cl;
        self.resp_content_type = content_type;
        self.resp_meta = meta;
        self.resp_include_user_hdrs = include_user_hdrs;
        self.resp_has_body = has_body;
        self.headers_ready = true;
        if (!has_body) {
            self.out_eof = true;
        }
        self.wake.signal();
        return true;
    }

    fn queueOut(self: *H2StreamEntry, data: []const u8) bool {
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

    fn finishOut(self: *H2StreamEntry) void {
        self.out_mu.lock();
        self.out_eof = true;
        self.out_cv.broadcast();
        self.out_mu.unlock();
        self.wake.signal();
    }

    fn abort(self: *H2StreamEntry) void {
        self.out_mu.lock();
        self.out_aborted = true;
        self.out_eof = true;
        self.out_cv.broadcast();
        self.out_mu.unlock();
        self.req_pipe.close();
    }
};

const H2WorkerArgs = struct {
    entry: *H2StreamEntry,
    params: *const TunnelParams,
    is_websocket: bool,
};

const H2SinkCtx = struct {
    entry: *H2StreamEntry,
    allocator: std.mem.Allocator,
    headers_sent: bool = false,
};

fn h2SinkOnHeaders(ctx_ptr: *anyopaque, status: u16, headers: []const config.HeaderPair, has_body: bool) bool {
    const sc: *H2SinkCtx = @ptrCast(@alignCast(ctx_ptr));
    if (sc.headers_sent) return true;
    sc.headers_sent = true;

    const is_101 = (status == 101);
    const h2_status: u16 = if (is_101) 200 else status;

    var cl_owned: []u8 = &.{};
    if (!is_101) {
        for (headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
                cl_owned = sc.allocator.dupe(u8, h.val) catch &.{};
                break;
            }
        }
    }
    const b64 = config.serializeHeadersB64(sc.allocator, headers) catch {
        if (cl_owned.len > 0) sc.allocator.free(cl_owned);
        return false;
    };
    return sc.entry.setResponseHead(h2_status, b64, cl_owned, "", META_ORIGIN, true, has_body);
}

fn h2SinkOnBody(ctx_ptr: *anyopaque, data: []const u8) bool {
    const sc: *H2SinkCtx = @ptrCast(@alignCast(ctx_ptr));
    if (data.len == 0) return true;
    return sc.entry.queueOut(data);
}

fn h2SinkOnDone(ctx_ptr: *anyopaque) void {
    const sc: *H2SinkCtx = @ptrCast(@alignCast(ctx_ptr));
    sc.entry.finishOut();
}

fn proxyWorker(args_ptr: *H2WorkerArgs) void {
    const allocator = args_ptr.entry.allocator;
    const entry = args_ptr.entry;
    const params = args_ptr.params;
    const is_ws = args_ptr.is_websocket;
    defer {
        allocator.destroy(args_ptr);
        entry.worker_done.store(true, .release);
        entry.wake.signal();
    }

    const req_path = if (entry.path.len > 0) entry.path else "/";
    const method = if (entry.method.len > 0) entry.method else "GET";

    var target = origin.OriginTarget{
        .scheme = params.origin_url.scheme,
        .host = params.origin_url.host,
        .host_header = params.origin_url.host_header,
        .port = params.origin_url.port,
        .is_tls = params.origin_url.is_tls,
        .no_tls_verify = params.no_tls_verify,
    };
    var hh_override = params.host_header;

    var matched_opt: ?@TypeOf(params.ingress.matchRule(entry.req_host, req_path, allocator).?) = null;
    defer if (matched_opt) |*m| m.deinit(allocator);

    if (!params.url_explicit) {
        if (params.ingress.matchRule(entry.req_host, req_path, allocator)) |m| {
            matched_opt = m;
            switch (m.rule.kind) {
                .http_status => {
                    _ = entry.setResponseHead(m.rule.status_code, &.{}, &.{}, "", META_ORIGIN, true, false);
                    return;
                },
                .hello_world => {
                    const body = "Hello World from cloudflared-zig\n";
                    const empty: []u8 = &.{};
                    const cl_s: []u8 = std.fmt.allocPrint(allocator, "{d}", .{body.len}) catch empty;
                    const hdrs = [_]config.HeaderPair{
                        .{ .name = "Content-Type", .val = "text/plain" },
                        .{ .name = "Content-Length", .val = if (cl_s.len > 0) cl_s else "33" },
                    };
                    const b64: []u8 = config.serializeHeadersB64(allocator, &hdrs) catch empty;
                    if (entry.setResponseHead(200, b64, cl_s, "", META_ORIGIN, true, true)) {
                        _ = entry.queueOut(body);
                    }
                    entry.finishOut();
                    return;
                },
                .unsupported => {
                    _ = entry.setResponseHead(502, &.{}, &.{}, "", META_CLOUDFLARED, false, false);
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
            _ = entry.setResponseHead(503, &.{}, &.{}, "", META_ORIGIN, true, false);
            return;
        }
    }

    var hdrs = std.ArrayList(config.HeaderPair).init(allocator);
    defer hdrs.deinit();
    for (entry.req_headers.items) |h| {
        hdrs.append(.{ .name = h.name, .val = h.val }) catch {};
    }

    var sink_ctx = H2SinkCtx{ .entry = entry, .allocator = allocator };
    const sink = origin.ResponseSink{
        .ctx = &sink_ctx,
        .on_headers = h2SinkOnHeaders,
        .on_body = h2SinkOnBody,
        .on_done = h2SinkOnDone,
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
            .req_host = entry.req_host,
            .is_websocket = is_ws,
            .headers = hdrs.items,
            .req_body = &entry.req_pipe,
        },
        sink,
    );
}

const H2State = struct {
    allocator: std.mem.Allocator,
    params: *const TunnelParams,
    h2: ?*c.cf_h2 = null,
    wake: *net_os.WakePair,
    streams: std.AutoHashMap(i32, *H2StreamEntry),

    ctrl_stream_id: i32 = -1,
    ctrl_in: std.ArrayList(u8),
    ctrl_out: std.ArrayList(u8),
    ctrl_out_pos: usize = 0,
    registered: bool = false,
    remotely_managed: bool = false,
    unreg_sent: bool = false,
    unreg_done: bool = false,
    unreg_deadline_ns: u64 = 0,
    failed: bool = false,

    fn deinit(self: *H2State) void {
        var it = self.streams.valueIterator();
        while (it.next()) |ep| {
            ep.*.abort();
            ep.*.destroy();
        }
        self.streams.deinit();
        self.ctrl_in.deinit();
        self.ctrl_out.deinit();
    }

    fn processControlIn(self: *H2State) void {
        while (self.ctrl_in.items.len > 0) {
            var dec = capnp.decodeRpcMessage(self.allocator, self.ctrl_in.items) catch |err| switch (err) {
                error.NeedMoreData => return,
                else => {
                    std.log.err("[h2] invalid control RPC message: {any}", .{err});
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
                            std.log.err("[h2] failed to decode RegisterConnection response", .{});
                            self.failed = true;
                            return;
                        };
                        if (capnp.encodeFinish(self.allocator, 2)) |b| {
                            self.ctrl_out.appendSlice(b) catch {};
                            self.allocator.free(b);
                        } else |_| {}
                        switch (reg_res) {
                            .ok => |ok| {
                                self.registered = true;
                                if (self.params.registered_flag) |rf| rf.store(true, .release);
                                self.remotely_managed = ok.remotely_managed;
                                const conn_uuid = config.formatUuid(ok.uuid);
                                std.log.info("[conn {d}] Registered HTTP/2 tunnel connection connID={s} location={s} remotelyManaged={}", .{
                                    self.params.conn_index,
                                    conn_uuid,
                                    ok.location_name,
                                    ok.remotely_managed,
                                });
                                if (self.params.conn_index == 0 and !ok.remotely_managed and !self.params.skip_local_config_push) {
                                    if (capnp.encodeUpdateLocalConfiguration(self.allocator, 3, 1, self.params.local_ingress_json)) |b| {
                                        self.ctrl_out.appendSlice(b) catch {};
                                        self.allocator.free(b);
                                    } else |_| {}
                                }
                            },
                            .err => |e| {
                                std.log.err("[conn {d}] edge rejected HTTP/2 registration: {s}", .{ self.params.conn_index, e.cause });
                                self.failed = true;
                            },
                        }
                    } else if (rr.answer_id == 3 or rr.answer_id == 4) {
                        if (capnp.encodeFinish(self.allocator, rr.answer_id)) |b| {
                            self.ctrl_out.appendSlice(b) catch {};
                            self.allocator.free(b);
                        } else |_| {}
                        if (rr.answer_id == 4) {
                            self.unreg_done = true;
                            std.log.info("[conn {d}] Unregistered HTTP/2 tunnel connection", .{self.params.conn_index});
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
                        std.log.info("[conn {d}] Unregistered HTTP/2 tunnel connection", .{self.params.conn_index});
                    }
                },
                else => {},
            }
            const rem = self.ctrl_in.items.len - consumed;
            if (rem > 0) std.mem.copyForwards(u8, self.ctrl_in.items[0..rem], self.ctrl_in.items[consumed..]);
            self.ctrl_in.shrinkRetainingCapacity(rem);
        }
        if (self.h2) |h2| {
            if (self.ctrl_stream_id >= 0 and (self.ctrl_out_pos < self.ctrl_out.items.len or self.unreg_done or self.failed)) {
                _ = c.cf_h2_resume_data(h2, self.ctrl_stream_id);
            }
        }
    }

    fn handleConfigUpdate(self: *H2State, entry: *H2StreamEntry) void {
        var applied: i32 = self.params.ingress.version;
        var err_str: ?[]const u8 = null;

        const parsed = std.json.parseFromSlice(std.json.Value, self.allocator, entry.in_buf.items, .{}) catch |err| {
            err_str = @errorName(err);
            return self.sendConfigUpdateResp(entry, applied, err_str);
        };
        defer parsed.deinit();

        if (parsed.value != .object) {
            return self.sendConfigUpdateResp(entry, applied, "invalid config update JSON");
        }
        const obj = parsed.value.object;
        const ver: i32 = if (obj.get("version")) |v| switch (v) {
            .integer => |iv| @intCast(iv),
            else => 0,
        } else 0;

        if (obj.get("config")) |cfg_val| {
            const cfg_bytes = std.json.stringifyAlloc(self.allocator, cfg_val, .{}) catch |err| {
                return self.sendConfigUpdateResp(entry, applied, @errorName(err));
            };
            defer self.allocator.free(cfg_bytes);
            if (self.params.ingress.applyRemoteJson(ver, cfg_bytes)) |v| {
                applied = v;
                std.log.info("[conn {d}] Updated remote configuration version={d}", .{ self.params.conn_index, v });
            } else |err| {
                err_str = @errorName(err);
            }
        } else {
            applied = ver;
        }
        self.sendConfigUpdateResp(entry, applied, err_str);
    }

    fn sendConfigUpdateResp(self: *H2State, entry: *H2StreamEntry, applied: i32, err_opt: ?[]const u8) void {
        const body = if (err_opt) |es|
            std.fmt.allocPrint(self.allocator, "{{\"lastAppliedVersion\":{d},\"err\":\"{s}\"}}", .{ applied, es }) catch return
        else
            std.fmt.allocPrint(self.allocator, "{{\"lastAppliedVersion\":{d}}}", .{applied}) catch return;
        defer self.allocator.free(body);

        const empty: []u8 = &.{};
        const cl_s: []u8 = std.fmt.allocPrint(self.allocator, "{d}", .{body.len}) catch empty;
        if (entry.setResponseHead(200, &.{}, cl_s, "application/json", "", false, true)) {
            _ = entry.queueOut(body);
        }
        entry.finishOut();
    }
};

fn h2OnBeginHeaders(ud: ?*anyopaque, stream_id: i32) callconv(.C) c_int {
    const st: *H2State = @ptrCast(@alignCast(ud.?));
    const gop = st.streams.getOrPut(stream_id) catch return 0;
    if (!gop.found_existing) {
        gop.value_ptr.* = H2StreamEntry.create(st.allocator, stream_id, st.wake) catch {
            _ = st.streams.remove(stream_id);
            return 0;
        };
    }
    return 0;
}

fn h2OnHeader(
    ud: ?*anyopaque,
    stream_id: i32,
    name_ptr: [*c]const u8,
    namelen: usize,
    val_ptr: [*c]const u8,
    valuelen: usize,
) callconv(.C) c_int {
    const st: *H2State = @ptrCast(@alignCast(ud.?));
    const entry = st.streams.get(stream_id) orelse return 0;
    if (entry.kind != .pending) return 0; // ignore trailers
    const name: []const u8 = if (namelen > 0) name_ptr[0..namelen] else &.{};
    const val: []const u8 = if (valuelen > 0) val_ptr[0..valuelen] else &.{};

    if (std.mem.eql(u8, name, ":method")) {
        if (entry.method.len > 0) st.allocator.free(entry.method);
        entry.method = st.allocator.dupe(u8, val) catch &.{};
    } else if (std.mem.eql(u8, name, ":path")) {
        if (entry.path.len > 0) st.allocator.free(entry.path);
        entry.path = st.allocator.dupe(u8, val) catch &.{};
    } else if (std.mem.eql(u8, name, ":authority") or std.ascii.eqlIgnoreCase(name, "host")) {
        if (entry.req_host.len == 0 or std.mem.eql(u8, name, ":authority")) {
            if (entry.req_host.len > 0) st.allocator.free(entry.req_host);
            entry.req_host = st.allocator.dupe(u8, val) catch &.{};
        }
    } else if (std.ascii.eqlIgnoreCase(name, UPGRADE_HDR)) {
        if (entry.upgrade.len > 0) st.allocator.free(entry.upgrade);
        entry.upgrade = st.allocator.dupe(u8, val) catch &.{};
    } else if (name.len > 0 and name[0] != ':') {
        const nk = st.allocator.dupe(u8, name) catch return 0;
        const nv = st.allocator.dupe(u8, val) catch {
            st.allocator.free(nk);
            return 0;
        };
        entry.req_headers.append(.{ .name = nk, .val = nv }) catch {
            st.allocator.free(nk);
            st.allocator.free(nv);
        };
    }
    return 0;
}

fn h2OnHeadersDone(ud: ?*anyopaque, stream_id: i32, _: u8) callconv(.C) c_int {
    const st: *H2State = @ptrCast(@alignCast(ud.?));
    const entry = st.streams.get(stream_id) orelse return 0;
    if (entry.kind != .pending) return 0;

    if (std.ascii.eqlIgnoreCase(entry.upgrade, "control-stream")) {
        entry.kind = .control;
        st.ctrl_stream_id = stream_id;
        const nva = [_]c.cf_h2_nv{
            .{ .name = ":status", .namelen = 7, .value = "200", .valuelen = 3 },
        };
        if (st.h2) |h2| {
            _ = c.cf_h2_submit_response(h2, stream_id, &nva, nva.len, 1);
        }
        const boot = capnp.encodeBootstrap(st.allocator, 1) catch {
            st.failed = true;
            return 0;
        };
        defer st.allocator.free(boot);
        st.ctrl_out.appendSlice(boot) catch {
            st.failed = true;
            return 0;
        };

        var ip_buf: [16]u8 = undefined;
        var local_ip: []const u8 = &.{};
        if (st.params.edge_addr.any.family == std.posix.AF.INET) {
            local_ip = &[_]u8{ 0, 0, 0, 0 };
        } else {
            _ = &ip_buf;
        }
        const arch = if (net_os.is_windows) "windows_amd64" else "linux_amd64";
        const reg = capnp.encodeRegisterConnection(
            st.allocator,
            2,
            1,
            st.params.creds.account_tag,
            st.params.creds.secret,
            st.params.creds.tunnel_id,
            st.params.conn_index,
            st.params.client_id,
            local_ip,
            config.VERSION,
            arch,
            st.params.prev_attempts,
        ) catch {
            st.failed = true;
            return 0;
        };
        defer st.allocator.free(reg);
        st.ctrl_out.appendSlice(reg) catch {
            st.failed = true;
            return 0;
        };
        if (st.h2) |h2| {
            _ = c.cf_h2_resume_data(h2, stream_id);
        }
        return 0;
    }

    if (std.ascii.eqlIgnoreCase(entry.upgrade, "update-configuration")) {
        entry.kind = .config_update;
        return 0;
    }

    const is_ws = std.ascii.eqlIgnoreCase(entry.upgrade, "websocket");
    entry.kind = .proxy;
    const wargs = st.allocator.create(H2WorkerArgs) catch {
        _ = entry.setResponseHead(502, &.{}, &.{}, "", META_CLOUDFLARED, false, false);
        return 0;
    };
    wargs.* = .{
        .entry = entry,
        .params = st.params,
        .is_websocket = is_ws,
    };
    entry.worker_done.store(false, .release);
    entry.worker_thread = std.Thread.spawn(.{}, proxyWorker, .{wargs}) catch {
        st.allocator.destroy(wargs);
        entry.worker_done.store(true, .release);
        _ = entry.setResponseHead(502, &.{}, &.{}, "", META_CLOUDFLARED, false, false);
        return 0;
    };
    return 0;
}

fn h2OnDataChunk(ud: ?*anyopaque, stream_id: i32, data_ptr: [*c]const u8, len: usize) callconv(.C) c_int {
    if (len == 0) return 0;
    const st: *H2State = @ptrCast(@alignCast(ud.?));
    const data = data_ptr[0..len];
    if (stream_id == st.ctrl_stream_id) {
        st.ctrl_in.appendSlice(data) catch return 0;
        st.processControlIn();
        return 0;
    }
    const entry = st.streams.get(stream_id) orelse return 0;
    switch (entry.kind) {
        .config_update => {
            if (entry.in_buf.items.len + len <= MAX_CONFIG_BODY) {
                entry.in_buf.appendSlice(data) catch {};
            }
        },
        .proxy => {
            _ = entry.req_pipe.push(data);
        },
        else => {},
    }
    return 0;
}

fn h2OnEndStream(ud: ?*anyopaque, stream_id: i32) callconv(.C) c_int {
    const st: *H2State = @ptrCast(@alignCast(ud.?));
    if (stream_id == st.ctrl_stream_id) {
        if (!st.unreg_sent) st.failed = true;
        return 0;
    }
    const entry = st.streams.get(stream_id) orelse return 0;
    switch (entry.kind) {
        .config_update => st.handleConfigUpdate(entry),
        .proxy => entry.req_pipe.finishWrite(),
        else => {},
    }
    return 0;
}

fn h2OnStreamClose(ud: ?*anyopaque, stream_id: i32, _: u32) callconv(.C) c_int {
    const st: *H2State = @ptrCast(@alignCast(ud.?));
    if (stream_id == st.ctrl_stream_id) {
        if (!st.unreg_sent) st.failed = true;
        return 0;
    }
    if (st.streams.get(stream_id)) |entry| {
        entry.remote_closed = true;
        entry.out_stream_ended = true;
        entry.abort();
    }
    return 0;
}

fn h2OnReadResponse(ud: ?*anyopaque, stream_id: i32, buf_ptr: [*c]u8, cap: usize, out_eof: [*c]u32) callconv(.C) i64 {
    const st: *H2State = @ptrCast(@alignCast(ud.?));
    out_eof.* = 0;

    if (stream_id == st.ctrl_stream_id) {
        const rem = st.ctrl_out.items.len - st.ctrl_out_pos;
        if (rem == 0) {
            if (st.unreg_done or st.failed) {
                out_eof.* = 1;
                return 0;
            }
            return -1; // DEFERRED
        }
        const take = @min(rem, cap);
        @memcpy(buf_ptr[0..take], st.ctrl_out.items[st.ctrl_out_pos .. st.ctrl_out_pos + take]);
        st.ctrl_out_pos += take;
        if (st.ctrl_out_pos == st.ctrl_out.items.len) {
            st.ctrl_out.clearRetainingCapacity();
            st.ctrl_out_pos = 0;
            if (st.unreg_done or st.failed) out_eof.* = 1;
        }
        return @intCast(take);
    }

    const entry = st.streams.get(stream_id) orelse {
        out_eof.* = 1;
        return 0;
    };

    entry.out_mu.lock();
    defer entry.out_mu.unlock();
    const rem = entry.out_buf.items.len - entry.out_pos;
    if (rem == 0) {
        if (entry.out_eof or entry.out_aborted) {
            out_eof.* = 1;
            entry.out_stream_ended = true;
            entry.out_deferred = false;
            return 0;
        }
        entry.out_deferred = true;
        return -1; // DEFERRED
    }
    const take = @min(rem, cap);
    @memcpy(buf_ptr[0..take], entry.out_buf.items[entry.out_pos .. entry.out_pos + take]);
    entry.out_pos += take;
    entry.out_deferred = false;
    if (entry.out_pos == entry.out_buf.items.len) {
        entry.out_buf.clearRetainingCapacity();
        entry.out_pos = 0;
        if (entry.out_eof or entry.out_aborted) {
            out_eof.* = 1;
            entry.out_stream_ended = true;
        }
    }
    entry.out_cv.broadcast();
    return @intCast(take);
}

fn submitEntryHeaders(h2: *c.cf_h2, entry: *H2StreamEntry) void {
    entry.out_mu.lock();
    if (!entry.headers_ready or entry.headers_submitted) {
        entry.out_mu.unlock();
        return;
    }
    entry.headers_submitted = true;
    const status = entry.resp_status;
    const b64 = entry.resp_b64_headers;
    const cl = entry.resp_cl;
    const ctype = entry.resp_content_type;
    const meta = entry.resp_meta;
    const incl_uh = entry.resp_include_user_hdrs;
    const has_body: c_int = if (entry.resp_has_body) 1 else 0;
    entry.out_mu.unlock();

    var sbuf: [8]u8 = undefined;
    const sstr = std.fmt.bufPrint(&sbuf, "{d}", .{status}) catch "502";

    var nva: [5]c.cf_h2_nv = undefined;
    var nvlen: usize = 0;
    nva[nvlen] = .{ .name = ":status", .namelen = 7, .value = sstr.ptr, .valuelen = sstr.len };
    nvlen += 1;
    if (ctype.len > 0) {
        nva[nvlen] = .{ .name = "content-type", .namelen = 12, .value = ctype.ptr, .valuelen = ctype.len };
        nvlen += 1;
    }
    if (cl.len > 0) {
        nva[nvlen] = .{ .name = "content-length", .namelen = 14, .value = cl.ptr, .valuelen = cl.len };
        nvlen += 1;
    }
    if (incl_uh) {
        const val_ptr: [*]const u8 = if (b64.len > 0) b64.ptr else "";
        nva[nvlen] = .{ .name = RESP_HEADERS_HDR, .namelen = RESP_HEADERS_HDR.len, .value = val_ptr, .valuelen = b64.len };
        nvlen += 1;
    }
    if (meta.len > 0) {
        nva[nvlen] = .{ .name = RESP_META_HDR, .namelen = RESP_META_HDR.len, .value = meta.ptr, .valuelen = meta.len };
        nvlen += 1;
    }
    _ = c.cf_h2_submit_response(h2, entry.id, &nva, nvlen, has_body);
}

fn flushH2Outbound(h2: *c.cf_h2, tls: *c.cf_tls_conn, out_wire: *std.ArrayList(u8), out_pos: *usize) bool {
    while (true) {
        if (out_pos.* == out_wire.items.len) {
            out_wire.clearRetainingCapacity();
            out_pos.* = 0;
            while (true) {
                var out_ptr: [*c]const u8 = null;
                const n = c.cf_h2_mem_send(h2, &out_ptr);
                if (n < 0) return false;
                if (n == 0) break;
                out_wire.appendSlice(out_ptr[0..@intCast(n)]) catch return false;
                if (out_wire.items.len >= 64 * 1024) break;
            }
            if (out_wire.items.len == 0) return true;
        }
        const rem = out_wire.items[out_pos.*..];
        const wn = c.cf_tls_write(tls, rem.ptr, rem.len);
        if (wn > 0) {
            out_pos.* += @intCast(wn);
            if (out_pos.* == out_wire.items.len) {
                out_wire.clearRetainingCapacity();
                out_pos.* = 0;
            }
            continue;
        }
        if (wn == -2 or wn == -3) return true;
        return false;
    }
}

pub fn runOnce(params: *const TunnelParams) RunResult {
    const a = params.allocator;
    var wake = net_os.WakePair.init() catch return .{ .outcome = .retry, .registered = false };
    defer wake.deinit();

    std.log.info("[conn {d}] Dialing Cloudflare edge (HTTP/2 nghttp2+wolfSSL)", .{params.conn_index});

    const fd = net_os.connectWithTimeout(params.edge_addr, 15_000) catch |err| {
        std.log.warn("[conn {d}] HTTP/2 TCP connect error: {any}", .{ params.conn_index, err });
        return .{ .outcome = .retry, .registered = false };
    };
    defer net_os.closeSocket(fd);

    const tls = c.cf_tls_new(params.h2_tls_ctx, net_os.fdToCInt(fd), params.sni.ptr) orelse
        return .{ .outcome = .retry, .registered = false };
    defer c.cf_tls_free(tls);
    defer c.cf_tls_shutdown(tls);

    // Non-blocking TLS 1.3 handshake (15s timeout).
    const hs_deadline = net_os.nowNs() + 15 * std.time.ns_per_s;
    var hs_ok = false;
    while (net_os.nowNs() < hs_deadline and !isStopped(params)) {
        var want: c_int = 0;
        const rc = c.cf_tls_handshake(tls, &want);
        if (rc == 1) {
            hs_ok = true;
            break;
        }
        if (rc < 0) {
            var ebuf: [128]u8 = undefined;
            c.cf_tls_error_string(c.cf_tls_last_error(tls), &ebuf, ebuf.len);
            std.log.warn("[conn {d}] HTTP/2 TLS handshake failed: {s}", .{ params.conn_index, std.mem.sliceTo(&ebuf, 0) });
            return .{ .outcome = .retry, .registered = false };
        }
        var pfd = [1]net_os.PollFd{.{
            .fd = fd,
            .events = if (want == 2) net_os.POLLOUT else net_os.POLLIN,
            .revents = 0,
        }};
        _ = net_os.poll(&pfd, 50) catch return .{ .outcome = .retry, .registered = false };
    }
    if (!hs_ok) {
        return .{
            .outcome = if (isStopped(params)) .graceful else .retry,
            .registered = false,
        };
    }

    var st = H2State{
        .allocator = a,
        .params = params,
        .wake = &wake,
        .streams = std.AutoHashMap(i32, *H2StreamEntry).init(a),
        .ctrl_in = std.ArrayList(u8).init(a),
        .ctrl_out = std.ArrayList(u8).init(a),
    };
    defer st.deinit();

    const cbs = c.cf_h2_callbacks{
        .on_begin_headers = h2OnBeginHeaders,
        .on_header = h2OnHeader,
        .on_headers_done = h2OnHeadersDone,
        .on_data_chunk = h2OnDataChunk,
        .on_end_stream = h2OnEndStream,
        .on_stream_close = h2OnStreamClose,
        .on_ping_ack = null,
        .on_read_response = h2OnReadResponse,
    };

    const h2 = c.cf_h2_server_new(&cbs, &st) orelse return .{ .outcome = .retry, .registered = false };
    defer c.cf_h2_free(h2);
    st.h2 = h2;

    if (c.cf_h2_send_server_settings(h2, 1000) != 0) {
        return .{ .outcome = .retry, .registered = false };
    }

    var out_wire = std.ArrayList(u8).init(a);
    defer out_wire.deinit();
    var out_wire_pos: usize = 0;
    var rbuf: [32768]u8 = undefined;
    var to_remove = std.ArrayList(i32).init(a);
    defer to_remove.deinit();

    while (true) {
        const now = net_os.nowNs();

        // Handle graceful shutdown via UnregisterConnection + GOAWAY.
        if (isStopped(params) and !st.unreg_sent) {
            if (!st.registered or st.ctrl_stream_id < 0) {
                _ = c.cf_h2_submit_goaway(h2);
                _ = flushH2Outbound(h2, tls, &out_wire, &out_wire_pos);
                return .{ .outcome = .graceful, .registered = st.registered };
            }
            if (capnp.encodeUnregisterConnection(a, 4, 1)) |b| {
                st.ctrl_out.appendSlice(b) catch {};
                a.free(b);
            } else |_| {}
            _ = c.cf_h2_resume_data(h2, st.ctrl_stream_id);
            st.unreg_sent = true;
            const deadline_s: u64 = if (params.stop_flag != null) 3 else 5;
            st.unreg_deadline_ns = now + deadline_s * std.time.ns_per_s;
        }
        if (st.unreg_sent and (st.unreg_done or now >= st.unreg_deadline_ns)) {
            _ = c.cf_h2_submit_goaway(h2);
            _ = flushH2Outbound(h2, tls, &out_wire, &out_wire_pos);
            return .{ .outcome = .graceful, .registered = st.registered };
        }

        // Submit queued response headers and resume deferred streams.
        to_remove.clearRetainingCapacity();
        var it = st.streams.iterator();
        while (it.next()) |kv| {
            const entry = kv.value_ptr.*;
            if (entry.kind == .control) continue;
            submitEntryHeaders(h2, entry);

            entry.out_mu.lock();
            const need_resume = entry.headers_submitted and entry.out_deferred and
                (entry.out_buf.items.len > entry.out_pos or entry.out_eof or entry.out_aborted);
            entry.out_mu.unlock();
            if (need_resume) {
                _ = c.cf_h2_resume_data(h2, entry.id);
            }

            if (entry.worker_done.load(.acquire) and (entry.remote_closed or entry.out_stream_ended)) {
                to_remove.append(entry.id) catch {};
            }
        }
        for (to_remove.items) |sid| {
            if (st.streams.fetchRemove(sid)) |kv| {
                kv.value.destroy();
            }
        }

        if (st.ctrl_stream_id >= 0 and st.ctrl_out_pos < st.ctrl_out.items.len) {
            _ = c.cf_h2_resume_data(h2, st.ctrl_stream_id);
        }

        if (!flushH2Outbound(h2, tls, &out_wire, &out_wire_pos)) {
            return .{
                .outcome = if (isStopped(params)) .graceful else .retry,
                .registered = st.registered,
            };
        }

        if (st.failed) {
            _ = c.cf_h2_submit_goaway(h2);
            _ = flushH2Outbound(h2, tls, &out_wire, &out_wire_pos);
            return .{
                .outcome = if (isStopped(params)) .graceful else .retry,
                .registered = st.registered,
            };
        }

        const want_w = out_wire_pos < out_wire.items.len or c.cf_h2_want_write(h2) != 0;
        const want_r = c.cf_h2_want_read(h2) != 0;
        if (!want_r and !want_w) {
            return .{
                .outcome = if (isStopped(params)) .graceful else .retry,
                .registered = st.registered,
            };
        }

        if (c.cf_tls_pending(tls) == 0) {
            var pfds = [2]net_os.PollFd{
                .{ .fd = fd, .events = net_os.POLLIN | (if (want_w) net_os.POLLOUT else 0), .revents = 0 },
                .{ .fd = wake.read_fd, .events = net_os.POLLIN, .revents = 0 },
            };
            const ready = net_os.poll(&pfds, 100) catch {
                return .{ .outcome = .retry, .registered = st.registered };
            };
            if (ready > 0 and (pfds[1].revents & net_os.POLLIN) != 0) {
                wake.drain();
            }
        }

        while (true) {
            const rn = c.cf_tls_read(tls, &rbuf, rbuf.len);
            if (rn > 0) {
                if (c.cf_h2_mem_recv(h2, &rbuf, @intCast(rn)) < 0) {
                    return .{
                        .outcome = if (isStopped(params)) .graceful else .retry,
                        .registered = st.registered,
                    };
                }
                continue;
            }
            if (rn == -2 or rn == -3) break;
            // EOF or error
            return .{
                .outcome = if (isStopped(params)) .graceful else .retry,
                .registered = st.registered,
            };
        }
    }
}

test "h2_tunnel mock edge e2e" {
    const a = std.heap.c_allocator;
    const port_str = std.process.getEnvVarOwned(a, "CF_MOCK_EDGE_PORT") catch return;
    defer a.free(port_str);
    const port = try std.fmt.parseInt(u16, std.mem.trim(u8, port_str, " \t\r\n"), 10);

    try net_os.initNetworking();
    defer net_os.cleanupNetworking();
    _ = c.cf_tls_init();
    defer c.cf_tls_cleanup();

    const insecure = c.cf_tls_ctx_new_client(null, 0, 0, 1, 1, null, 0) orelse return error.TlsCtxFailed;
    defer c.cf_tls_ctx_free(insecure);

    var origin_url = try config.parseOriginUrl(a, "http://127.0.0.1:8080");
    defer origin_url.deinit(a);
    var ingress = config.IngressStore.init(a);
    defer ingress.deinit();

    const creds = config.TunnelCreds{
        .account_tag = try a.dupe(u8, "acct"),
        .tunnel_id = [_]u8{1} ** 16,
        .secret = try a.dupe(u8, "secret"),
        .endpoint = try a.dupe(u8, ""),
    };
    var creds_mut = creds;
    defer creds_mut.deinit(a);

    const params = TunnelParams{
        .allocator = a,
        .edge_addr = try std.net.Address.parseIp4("127.0.0.1", port),
        .sni = "h2.cftunnel.com",
        .h2_tls_ctx = insecure,
        .origin_tls_verify = insecure,
        .origin_tls_insecure = insecure,
        .creds = &creds_mut,
        .client_id = [_]u8{2} ** 16,
        .conn_index = 0,
        .prev_attempts = 0,
        .origin_url = &origin_url,
        .url_explicit = true,
        .host_header = "",
        .no_tls_verify = false,
        .ingress = &ingress,
        .local_ingress_json = "{\"ingress\":[{\"service\":\"http://127.0.0.1:8080\"}],\"warp-routing\":{\"enabled\":false}}",
    };

    const shutdown_thread = try std.Thread.spawn(.{}, struct {
        fn trigger() void {
            std.Thread.sleep(2500 * std.time.ns_per_ms);
            net_os.shutdown_requested.store(true, .release);
        }
    }.trigger, .{});
    defer shutdown_thread.join();

    const res = runOnce(&params);
    try std.testing.expect(res.registered);
    try std.testing.expectEqual(RunOutcome.graceful, res.outcome);
}
