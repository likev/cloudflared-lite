const std = @import("std");
const net_os = @import("net_os.zig");
const dns = @import("dns.zig");
const config = @import("config.zig");
const c = @cImport({
    @cInclude("c_shim.h");
});

pub const WS_HALF_CLOSE_GRACE_NS: u64 = 250 * std.time.ns_per_ms;

pub const StreamPipe = struct {
    allocator: std.mem.Allocator,
    mu: std.Thread.Mutex = .{},
    cv_read: std.Thread.Condition = .{},
    buf: std.ArrayList(u8),
    read_pos: usize = 0,
    eof: bool = false,
    closed: bool = false,
    consumed: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    wake: ?*net_os.WakePair = null,

    pub fn init(allocator: std.mem.Allocator, wake: ?*net_os.WakePair) StreamPipe {
        return .{
            .allocator = allocator,
            .buf = std.ArrayList(u8).init(allocator),
            .wake = wake,
        };
    }

    pub fn deinit(self: *StreamPipe) void {
        self.buf.deinit();
    }

    pub fn push(self: *StreamPipe, data: []const u8) bool {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.closed) return false;
        if (data.len > 0) {
            if (self.read_pos > 0 and (self.read_pos == self.buf.items.len or self.read_pos >= 65536)) {
                const rem = self.buf.items.len - self.read_pos;
                if (rem > 0) std.mem.copyForwards(u8, self.buf.items[0..rem], self.buf.items[self.read_pos..]);
                self.buf.shrinkRetainingCapacity(rem);
                self.read_pos = 0;
            }
            self.buf.appendSlice(data) catch return false;
            self.cv_read.signal();
        }
        return true;
    }

    pub fn finishWrite(self: *StreamPipe) void {
        self.mu.lock();
        self.eof = true;
        self.cv_read.broadcast();
        self.mu.unlock();
    }

    pub fn close(self: *StreamPipe) void {
        self.mu.lock();
        self.closed = true;
        self.eof = true;
        self.cv_read.broadcast();
        self.mu.unlock();
    }

    pub fn isClosed(self: *StreamPipe) bool {
        self.mu.lock();
        defer self.mu.unlock();
        return self.closed;
    }

    /// Blocks until at least 1 byte is available, or returns 0 on EOF/closed.
    pub fn read(self: *StreamPipe, out: []u8) usize {
        self.mu.lock();
        defer self.mu.unlock();
        while (self.read_pos >= self.buf.items.len and !self.eof and !self.closed) {
            self.cv_read.wait(&self.mu);
        }
        if (self.closed) return 0;
        const avail = self.buf.items.len - self.read_pos;
        if (avail == 0) return 0;
        const n = @min(avail, out.len);
        @memcpy(out[0..n], self.buf.items[self.read_pos .. self.read_pos + n]);
        self.read_pos += n;
        if (self.read_pos == self.buf.items.len) {
            self.buf.clearRetainingCapacity();
            self.read_pos = 0;
        }
        _ = self.consumed.fetchAdd(n, .release);
        if (self.wake) |w| w.signal();
        return n;
    }

    pub fn takeConsumed(self: *StreamPipe) usize {
        return self.consumed.swap(0, .acq_rel);
    }

    pub fn unreadBytes(self: *StreamPipe) usize {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.read_pos >= self.buf.items.len) return 0;
        return self.buf.items.len - self.read_pos;
    }

    /// Non-blocking drain up to out.len bytes; sets out_eof if closed/eof and empty.
    pub fn tryRead(self: *StreamPipe, out: []u8, out_eof: *bool) usize {
        self.mu.lock();
        defer self.mu.unlock();
        const avail = self.buf.items.len - self.read_pos;
        if (avail == 0) {
            out_eof.* = self.eof or self.closed;
            return 0;
        }
        const n = @min(avail, out.len);
        @memcpy(out[0..n], self.buf.items[self.read_pos .. self.read_pos + n]);
        self.read_pos += n;
        if (self.read_pos == self.buf.items.len) {
            self.buf.clearRetainingCapacity();
            self.read_pos = 0;
        }
        out_eof.* = (self.eof or self.closed) and self.read_pos >= self.buf.items.len;
        return n;
    }
};

pub const OriginTarget = struct {
    scheme: []const u8,
    host: []const u8,
    host_header: []const u8,
    port: u16,
    is_tls: bool,
    no_tls_verify: bool,
};

pub const ProxyRequest = struct {
    method: []const u8,
    path: []const u8,
    req_host: []const u8,
    is_websocket: bool,
    headers: []const config.HeaderPair,
    req_body: *StreamPipe,
};

pub const ResponseSink = struct {
    ctx: *anyopaque,
    on_headers: *const fn (ctx: *anyopaque, status: u16, headers: []const config.HeaderPair, has_body: bool) bool,
    on_body: *const fn (ctx: *anyopaque, data: []const u8) bool,
    on_done: *const fn (ctx: *anyopaque) void,
};

const OriginConn = struct {
    fd: net_os.Socket,
    tls: ?*c.cf_tls_conn,
    tls_mu: std.Thread.Mutex = .{},

    fn read(self: *OriginConn, buf: []u8) i32 {
        if (self.tls) |t| {
            self.tls_mu.lock();
            defer self.tls_mu.unlock();
            return c.cf_tls_read(t, buf.ptr, buf.len);
        }
        const n = net_os.recvSome(self.fd, buf) catch |err| switch (err) {
            error.WouldBlock => return -2,
            else => return -1,
        };
        return @intCast(n);
    }

    fn readBlocking(self: *OriginConn, buf: []u8) i32 {
        while (true) {
            const n = self.read(buf);
            if (n == -2 or n == -3) {
                std.Thread.sleep(1 * std.time.ns_per_ms);
                continue;
            }
            return n;
        }
    }

    fn writeAll(self: *OriginConn, data: []const u8) bool {
        var off: usize = 0;
        while (off < data.len) {
            if (self.tls) |t| {
                self.tls_mu.lock();
                const n = c.cf_tls_write(t, data[off..].ptr, data.len - off);
                self.tls_mu.unlock();
                if (n <= 0) {
                    if (n == -2 or n == -3) {
                        std.Thread.sleep(1 * std.time.ns_per_ms);
                        continue;
                    }
                    return false;
                }
                off += @intCast(n);
            } else {
                const n = net_os.sendSome(self.fd, data[off..]) catch |err| switch (err) {
                    error.WouldBlock => {
                        std.Thread.sleep(1 * std.time.ns_per_ms);
                        continue;
                    },
                    else => return false,
                };
                if (n == 0) return false;
                off += n;
            }
        }
        return true;
    }

    fn pendingTls(self: *OriginConn) bool {
        if (self.tls) |t| {
            self.tls_mu.lock();
            defer self.tls_mu.unlock();
            return c.cf_tls_pending(t) > 0;
        }
        return false;
    }

    fn close(self: *OriginConn) void {
        if (self.tls) |t| {
            c.cf_tls_shutdown(t);
            c.cf_tls_free(t);
            self.tls = null;
        }
        net_os.closeSocket(self.fd);
        self.fd = net_os.INVALID_SOCKET;
    }
};

fn isSkippedReqHeader(name: []const u8, is_ws: bool) bool {
    if (name.len == 0 or name[0] == ':') return true;
    if (std.ascii.eqlIgnoreCase(name, "host") or
        std.ascii.eqlIgnoreCase(name, "connection") or
        std.ascii.eqlIgnoreCase(name, "keep-alive") or
        std.ascii.eqlIgnoreCase(name, "transfer-encoding") or
        std.ascii.eqlIgnoreCase(name, "proxy-connection") or
        std.ascii.startsWithIgnoreCase(name, "cf-cloudflared-") or
        std.ascii.startsWithIgnoreCase(name, "cf-int-") or
        std.ascii.startsWithIgnoreCase(name, "cf-proxy-"))
    {
        return true;
    }
    if (!is_ws and std.ascii.eqlIgnoreCase(name, "upgrade")) return true;
    return false;
}

pub fn proxyToOrigin(
    allocator: std.mem.Allocator,
    tls_ctx_verify: *c.cf_tls_ctx,
    tls_ctx_insecure: *c.cf_tls_ctx,
    target: OriginTarget,
    host_header_override: []const u8,
    req: ProxyRequest,
    sink: ResponseSink,
) void {
    defer sink.on_done(sink.ctx);

    const addrs = dns.resolveHost(allocator, target.host, target.port) catch |err| {
        std.log.warn("origin resolve failed {s}:{d}: {any}", .{ target.host, target.port, err });
        _ = sink.on_headers(sink.ctx, 502, &.{}, false);
        return;
    };
    defer allocator.free(addrs);

    var fd = net_os.INVALID_SOCKET;
    for (addrs) |a| {
        fd = net_os.connectWithTimeout(a, 10_000) catch continue;
        break;
    }
    if (fd == net_os.INVALID_SOCKET) {
        std.log.warn("origin connect failed {s}:{d}", .{ target.host, target.port });
        _ = sink.on_headers(sink.ctx, 502, &.{}, false);
        return;
    }
    net_os.setNonBlocking(fd, false);

    var oc = OriginConn{ .fd = fd, .tls = null };
    defer oc.close();

    if (target.is_tls) {
        const ctx = if (target.no_tls_verify) tls_ctx_insecure else tls_ctx_verify;
        const sni_z = allocator.dupeZ(u8, target.host) catch {
            _ = sink.on_headers(sink.ctx, 502, &.{}, false);
            return;
        };
        defer allocator.free(sni_z);
        oc.tls = c.cf_tls_new(ctx, net_os.fdToCInt(fd), sni_z.ptr) orelse {
            _ = sink.on_headers(sink.ctx, 502, &.{}, false);
            return;
        };
        var want: c_int = 0;
        while (true) {
            const rc = c.cf_tls_handshake(oc.tls, &want);
            if (rc == 1) break;
            if (rc < 0) {
                std.log.warn("origin TLS handshake failed {s}:{d}", .{ target.host, target.port });
                _ = sink.on_headers(sink.ctx, 502, &.{}, false);
                return;
            }
        }
    }

    // Build HTTP/1.1 request head.
    var req_buf = std.ArrayList(u8).init(allocator);
    defer req_buf.deinit();
    const w = req_buf.writer();
    const req_path = if (req.path.len > 0) req.path else "/";
    w.print("{s} {s} HTTP/1.1\r\n", .{ req.method, req_path }) catch {
        _ = sink.on_headers(sink.ctx, 502, &.{}, false);
        return;
    };

    const effective_host = if (host_header_override.len > 0)
        host_header_override
    else if (req.req_host.len > 0)
        req.req_host
    else
        target.host_header;
    w.print("Host: {s}\r\n", .{effective_host}) catch return;
    if (host_header_override.len > 0 and req.req_host.len > 0) {
        w.print("X-Forwarded-Host: {s}\r\n", .{req.req_host}) catch return;
    }

    var req_content_len: ?usize = null;
    var req_chunked = false;
    for (req.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
            req_content_len = std.fmt.parseInt(usize, std.mem.trim(u8, h.val, " \t"), 10) catch null;
        }
        if (std.ascii.eqlIgnoreCase(h.name, "transfer-encoding") and
            std.ascii.indexOfIgnoreCase(h.val, "chunked") != null)
        {
            req_chunked = true;
        }
        if (isSkippedReqHeader(h.name, req.is_websocket)) continue;
        if (req.is_websocket and (std.ascii.eqlIgnoreCase(h.name, "upgrade") or std.ascii.eqlIgnoreCase(h.name, "sec-websocket-version"))) {
            continue;
        }
        w.print("{s}: {s}\r\n", .{ h.name, h.val }) catch return;
    }

    const may_have_body = std.ascii.eqlIgnoreCase(req.method, "POST") or
        std.ascii.eqlIgnoreCase(req.method, "PUT") or
        std.ascii.eqlIgnoreCase(req.method, "PATCH") or
        std.ascii.eqlIgnoreCase(req.method, "DELETE");

    if (req.is_websocket) {
        w.writeAll("Connection: Upgrade\r\nUpgrade: websocket\r\nSec-Websocket-Version: 13\r\n\r\n") catch return;
    } else {
        if (req_content_len == null and (req_chunked or may_have_body)) {
            w.writeAll("Transfer-Encoding: chunked\r\n") catch return;
            req_chunked = true;
        }
        w.writeAll("Connection: close\r\n\r\n") catch return;
    }

    if (!oc.writeAll(req_buf.items)) {
        _ = sink.on_headers(sink.ctx, 502, &.{}, false);
        return;
    }

    // Stream request body for non-WebSocket HTTP requests.
    if (!req.is_websocket) {
        var bbuf: [16384]u8 = undefined;
        if (req_content_len) |cl| {
            var rem = cl;
            while (rem > 0) {
                const want_n = @min(rem, bbuf.len);
                const n = req.req_body.read(bbuf[0..want_n]);
                if (n == 0) break;
                if (!oc.writeAll(bbuf[0..n])) {
                    _ = sink.on_headers(sink.ctx, 502, &.{}, false);
                    return;
                }
                rem -= n;
            }
        } else if (req_chunked) {
            while (true) {
                const n = req.req_body.read(&bbuf);
                if (n == 0) break;
                var chdr: [32]u8 = undefined;
                const s = std.fmt.bufPrint(&chdr, "{x}\r\n", .{n}) catch break;
                if (!oc.writeAll(s) or !oc.writeAll(bbuf[0..n]) or !oc.writeAll("\r\n")) {
                    _ = sink.on_headers(sink.ctx, 502, &.{}, false);
                    return;
                }
            }
            _ = oc.writeAll("0\r\n\r\n");
        }
    }

    // Read HTTP/1.1 response head.
    var resp_buf = std.ArrayList(u8).init(allocator);
    defer resp_buf.deinit();
    var rtmp: [8192]u8 = undefined;
    var header_end: ?usize = null;
    while (resp_buf.items.len < 128 * 1024) {
        const n = oc.readBlocking(&rtmp);
        if (n <= 0) break;
        resp_buf.appendSlice(rtmp[0..@intCast(n)]) catch {
            _ = sink.on_headers(sink.ctx, 502, &.{}, false);
            return;
        };
        if (std.mem.indexOf(u8, resp_buf.items, "\r\n\r\n")) |p| {
            header_end = p;
            break;
        }
    }
    const hend = header_end orelse {
        _ = sink.on_headers(sink.ctx, 502, &.{}, false);
        return;
    };

    const head = resp_buf.items[0..hend];
    const leftover = resp_buf.items[hend + 4 ..];

    var line_it = std.mem.splitSequence(u8, head, "\r\n");
    const status_line = line_it.next() orelse {
        _ = sink.on_headers(sink.ctx, 502, &.{}, false);
        return;
    };
    const sp1 = std.mem.indexOfScalar(u8, status_line, ' ') orelse {
        _ = sink.on_headers(sink.ctx, 502, &.{}, false);
        return;
    };
    const after_sp1 = std.mem.trimLeft(u8, status_line[sp1 + 1 ..], " ");
    const sp2 = std.mem.indexOfScalar(u8, after_sp1, ' ') orelse after_sp1.len;
    const status_code = std.fmt.parseInt(u16, after_sp1[0..sp2], 10) catch {
        _ = sink.on_headers(sink.ctx, 502, &.{}, false);
        return;
    };

    var resp_headers = std.ArrayList(config.HeaderPair).init(allocator);
    defer resp_headers.deinit();
    var resp_chunked = false;
    var resp_cl: ?usize = null;

    while (line_it.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding") and
            std.ascii.indexOfIgnoreCase(val, "chunked") != null)
        {
            resp_chunked = true;
            continue; // we dechunk before sending to HTTP/2 or QUIC
        }
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            resp_cl = std.fmt.parseInt(usize, val, 10) catch null;
        }
        resp_headers.append(.{ .name = name, .val = val }) catch break;
    }

    const is_101 = (status_code == 101);
    const bodyless = !is_101 and (std.ascii.eqlIgnoreCase(req.method, "HEAD") or
        status_code == 204 or status_code == 304 or
        (status_code >= 100 and status_code < 200));

    if (!sink.on_headers(sink.ctx, status_code, resp_headers.items, !bodyless)) return;
    if (bodyless) return;

    if (is_101) {
        pumpWebSocket(&oc, req.req_body, leftover, sink);
        return;
    }

    if (resp_chunked) {
        streamDechunked(&oc, leftover, sink);
    } else if (resp_cl) |cl| {
        var rem = cl;
        if (leftover.len > 0) {
            const take = @min(leftover.len, rem);
            if (!sink.on_body(sink.ctx, leftover[0..take])) return;
            rem -= take;
        }
        while (rem > 0) {
            const want_n = @min(rem, rtmp.len);
            const n = oc.readBlocking(rtmp[0..want_n]);
            if (n <= 0) break;
            if (!sink.on_body(sink.ctx, rtmp[0..@intCast(n)])) return;
            rem -= @intCast(n);
        }
    } else {
        if (leftover.len > 0) {
            if (!sink.on_body(sink.ctx, leftover)) return;
        }
        while (true) {
            const n = oc.readBlocking(&rtmp);
            if (n <= 0) break;
            if (!sink.on_body(sink.ctx, rtmp[0..@intCast(n)])) return;
        }
    }
}

fn streamDechunked(oc: *OriginConn, initial: []const u8, sink: ResponseSink) void {
    const gpa = std.heap.page_allocator;
    var buf = std.ArrayList(u8).init(gpa);
    defer buf.deinit();
    buf.appendSlice(initial) catch return;
    var pos: usize = 0;
    var rtmp: [8192]u8 = undefined;

    while (true) {
        // Need chunk size line ending in \r\n.
        const line_end = while (true) {
            if (std.mem.indexOfPos(u8, buf.items, pos, "\r\n")) |p| break p;
            const n = oc.readBlocking(&rtmp);
            if (n <= 0) return;
            buf.appendSlice(rtmp[0..@intCast(n)]) catch return;
        };
        const size_line = std.mem.trim(u8, buf.items[pos..line_end], " \t");
        const semi = std.mem.indexOfScalar(u8, size_line, ';') orelse size_line.len;
        const sz = std.fmt.parseInt(usize, size_line[0..semi], 16) catch return;
        pos = line_end + 2;
        if (sz == 0) return;

        var rem = sz;
        while (rem > 0) {
            const avail = buf.items.len - pos;
            if (avail > 0) {
                const take = @min(avail, rem);
                if (!sink.on_body(sink.ctx, buf.items[pos .. pos + take])) return;
                pos += take;
                rem -= take;
                continue;
            }
            buf.clearRetainingCapacity();
            pos = 0;
            const n = oc.readBlocking(&rtmp);
            if (n <= 0) return;
            buf.appendSlice(rtmp[0..@intCast(n)]) catch return;
        }
        // Consume trailing \r\n after chunk data.
        while (buf.items.len - pos < 2) {
            const n = oc.readBlocking(&rtmp);
            if (n <= 0) return;
            buf.appendSlice(rtmp[0..@intCast(n)]) catch return;
        }
        pos += 2;
        if (pos >= 65536) {
            const left = buf.items.len - pos;
            if (left > 0) std.mem.copyForwards(u8, buf.items[0..left], buf.items[pos..]);
            buf.shrinkRetainingCapacity(left);
            pos = 0;
        }
    }
}

const WsInboundCtx = struct {
    oc: *OriginConn,
    pipe: *StreamPipe,
    done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    write_failed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
};

fn wsInboundWorker(ctx: *WsInboundCtx) void {
    var buf: [16384]u8 = undefined;
    while (true) {
        const n = ctx.pipe.read(&buf);
        if (n == 0) break;
        if (!ctx.oc.writeAll(buf[0..n])) {
            ctx.write_failed.store(true, .release);
            break;
        }
    }
    ctx.done.store(true, .release);
}

fn pumpWebSocket(oc: *OriginConn, req_body: *StreamPipe, leftover: []const u8, sink: ResponseSink) void {
    if (leftover.len > 0) {
        if (!sink.on_body(sink.ctx, leftover)) {
            req_body.close();
            return;
        }
    }

    net_os.setNonBlocking(oc.fd, true);

    var in_ctx = WsInboundCtx{ .oc = oc, .pipe = req_body };
    const in_thread = std.Thread.spawn(.{}, wsInboundWorker, .{&in_ctx}) catch {
        req_body.close();
        return;
    };
    defer {
        req_body.close();
        in_thread.join();
    }

    var rtmp: [16384]u8 = undefined;
    var grace_deadline: ?u64 = null;

    while (true) {
        if (in_ctx.write_failed.load(.acquire)) break;
        if (in_ctx.done.load(.acquire)) {
            const now = net_os.nowNs();
            if (grace_deadline == null) {
                grace_deadline = now + WS_HALF_CLOSE_GRACE_NS;
            } else if (now >= grace_deadline.?) {
                break;
            }
        }

        if (!oc.pendingTls()) {
            var pfd = [1]net_os.PollFd{.{ .fd = oc.fd, .events = net_os.POLLIN, .revents = 0 }};
            const wait_ms: i32 = if (grace_deadline != null) 25 else 50;
            const ready = net_os.poll(&pfd, wait_ms) catch break;
            if (ready == 0) continue;
        }

        const n = oc.read(&rtmp);
        if (n > 0) {
            if (!sink.on_body(sink.ctx, rtmp[0..@intCast(n)])) break;
            continue;
        }
        if (n == -2 or n == -3) continue; // want_read / want_write
        break; // EOF or error
    }
}
