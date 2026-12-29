const std = @import("std");
const net_os = @import("net_os.zig");

pub const BENCH_PATH_PREFIX = "/__cfzig_bench/";
pub const DEFAULT_BENCH_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_BENCH_BYTES: u64 = 64 * 1024 * 1024;
const PAYLOAD_CHUNK_SIZE: usize = 64 * 1024;

pub const BenchServer = struct {
    allocator: std.mem.Allocator,
    listener: net_os.Socket,
    port: u16,
    stop_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    active_workers: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    bytes_served: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    nonce_mu: std.Thread.Mutex = .{},
    active_nonce: [32]u8 = [_]u8{0} ** 32,
    active_nonce_len: usize = 0,
    payload: [PAYLOAD_CHUNK_SIZE]u8 = undefined,
    thread: ?std.Thread = null,

    pub fn start(allocator: std.mem.Allocator, initial_nonce: []const u8) !*BenchServer {
        const bound = try net_os.listenLoopback();
        errdefer net_os.closeSocket(bound.fd);

        const self = try allocator.create(BenchServer);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .listener = bound.fd,
            .port = bound.port,
        };
        // Fill once with deterministic pseudo-random non-compressible bytes.
        var state: u64 = 0x9e3779b97f4a7c15;
        for (&self.payload) |*b| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            b.* = @truncate(state >> 24);
        }
        self.setNonce(initial_nonce);
        self.thread = try std.Thread.spawn(.{}, acceptLoop, .{self});
        return self;
    }

    pub fn setNonce(self: *BenchServer, nonce: []const u8) void {
        self.nonce_mu.lock();
        defer self.nonce_mu.unlock();
        const n = @min(nonce.len, self.active_nonce.len);
        if (n > 0) @memcpy(self.active_nonce[0..n], nonce[0..n]);
        self.active_nonce_len = n;
        self.bytes_served.store(0, .release);
    }

    fn getNonceCopy(self: *BenchServer, out: *[32]u8) []const u8 {
        self.nonce_mu.lock();
        defer self.nonce_mu.unlock();
        const n = self.active_nonce_len;
        if (n > 0) @memcpy(out[0..n], self.active_nonce[0..n]);
        return out[0..n];
    }

    pub fn stop(self: *BenchServer) void {
        self.stop_flag.store(true, .release);
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        while (self.active_workers.load(.acquire) > 0) {
            std.Thread.sleep(5 * std.time.ns_per_ms);
        }
        net_os.closeSocket(self.listener);
        self.listener = net_os.INVALID_SOCKET;
        self.allocator.destroy(self);
    }

    fn acceptLoop(self: *BenchServer) void {
        while (!self.stop_flag.load(.acquire)) {
            var pfd = [1]net_os.PollFd{.{
                .fd = self.listener,
                .events = net_os.POLLIN,
                .revents = 0,
            }};
            const ready = net_os.poll(&pfd, 50) catch continue;
            if (ready == 0) continue;

            while (!self.stop_flag.load(.acquire)) {
                const sock_opt = net_os.acceptNonBlocking(self.listener) catch break;
                const sock = sock_opt orelse break;
                _ = self.active_workers.fetchAdd(1, .acq_rel);
                const wargs = self.allocator.create(WorkerArgs) catch {
                    _ = self.active_workers.fetchSub(1, .acq_rel);
                    net_os.closeSocket(sock);
                    continue;
                };
                wargs.* = .{ .srv = self, .sock = sock };
                const th = std.Thread.spawn(.{}, workerEntry, .{wargs}) catch {
                    self.allocator.destroy(wargs);
                    _ = self.active_workers.fetchSub(1, .acq_rel);
                    net_os.closeSocket(sock);
                    continue;
                };
                th.detach();
            }
        }
    }
};

const WorkerArgs = struct {
    srv: *BenchServer,
    sock: net_os.Socket,
};

fn workerEntry(args: *WorkerArgs) void {
    const srv = args.srv;
    const sock = args.sock;
    srv.allocator.destroy(args);
    defer {
        net_os.closeSocket(sock);
        _ = srv.active_workers.fetchSub(1, .acq_rel);
    }
    handleConn(srv, sock);
}

fn sendAllNonBlock(srv: *BenchServer, sock: net_os.Socket, data: []const u8) bool {
    var off: usize = 0;
    const deadline = net_os.nowNs() + 10 * std.time.ns_per_s;
    while (off < data.len and !srv.stop_flag.load(.acquire)) {
        const n = net_os.sendSome(sock, data[off..]) catch |err| switch (err) {
            error.WouldBlock => {
                if (net_os.nowNs() >= deadline) return false;
                var pfd = [1]net_os.PollFd{.{ .fd = sock, .events = net_os.POLLOUT, .revents = 0 }};
                _ = net_os.poll(&pfd, 50) catch return false;
                continue;
            },
            else => return false,
        };
        if (n == 0) return false;
        off += n;
    }
    return off == data.len;
}

fn send503(srv: *BenchServer, sock: net_os.Socket) void {
    const resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    _ = sendAllNonBlock(srv, sock, resp);
}

fn parseBytesQuery(query: []const u8) u64 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |kv| {
        if (std.mem.startsWith(u8, kv, "bytes=")) {
            const raw = kv["bytes=".len..];
            const parsed = std.fmt.parseInt(u64, raw, 10) catch return DEFAULT_BENCH_BYTES;
            return std.math.clamp(parsed, 1, MAX_BENCH_BYTES);
        }
    }
    return DEFAULT_BENCH_BYTES;
}

fn handleConn(srv: *BenchServer, sock: net_os.Socket) void {
    var req_buf: [8192]u8 = undefined;
    var used: usize = 0;
    const deadline = net_os.nowNs() + 5 * std.time.ns_per_s;

    while (used < req_buf.len and !srv.stop_flag.load(.acquire) and net_os.nowNs() < deadline) {
        if (std.mem.indexOf(u8, req_buf[0..used], "\r\n\r\n") != null) break;
        const n = net_os.recvSome(sock, req_buf[used..]) catch |err| switch (err) {
            error.WouldBlock => {
                var pfd = [1]net_os.PollFd{.{ .fd = sock, .events = net_os.POLLIN, .revents = 0 }};
                _ = net_os.poll(&pfd, 50) catch return;
                continue;
            },
            else => return,
        };
        if (n == 0) return;
        used += n;
    }

    if (std.mem.indexOf(u8, req_buf[0..used], "\r\n\r\n") == null) return;
    const line_end = std.mem.indexOf(u8, req_buf[0..used], "\r\n") orelse {
        send503(srv, sock);
        return;
    };
    const req_line = req_buf[0..line_end];
    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse {
        send503(srv, sock);
        return;
    };
    const target = parts.next() orelse {
        send503(srv, sock);
        return;
    };

    if (!std.mem.eql(u8, method, "GET") or !std.mem.startsWith(u8, target, BENCH_PATH_PREFIX)) {
        send503(srv, sock);
        return;
    }

    const after_prefix = target[BENCH_PATH_PREFIX.len..];
    const qpos = std.mem.indexOfScalar(u8, after_prefix, '?');
    const path_nonce = if (qpos) |p| after_prefix[0..p] else after_prefix;
    const query = if (qpos) |p| after_prefix[p + 1 ..] else "";

    var nonce_buf: [32]u8 = undefined;
    const active = srv.getNonceCopy(&nonce_buf);
    if (active.len == 0 or !std.mem.eql(u8, path_nonce, active)) {
        send503(srv, sock);
        return;
    }

    const total_bytes = parseBytesQuery(query);
    var hdr_buf: [512]u8 = undefined;
    const hdr = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 200 OK\r\n" ++
            "Content-Type: application/octet-stream\r\n" ++
            "Content-Length: {d}\r\n" ++
            "Cache-Control: no-store, no-transform\r\n" ++
            "X-Cfzig-Bench: {s}\r\n" ++
            "Connection: close\r\n\r\n",
        .{ total_bytes, active },
    ) catch {
        send503(srv, sock);
        return;
    };

    if (!sendAllNonBlock(srv, sock, hdr)) return;

    var remaining = total_bytes;
    while (remaining > 0 and !srv.stop_flag.load(.acquire)) {
        const chunk_len: usize = @intCast(@min(remaining, srv.payload.len));
        if (!sendAllNonBlock(srv, sock, srv.payload[0..chunk_len])) return;
        remaining -= chunk_len;
        _ = srv.bytes_served.fetchAdd(chunk_len, .release);
    }
}

// === Tests ===

fn testHttpGet(allocator: std.mem.Allocator, port: u16, path: []const u8) ![]u8 {
    const addr = try std.net.Address.parseIp4("127.0.0.1", port);
    const fd = try net_os.connectWithTimeout(addr, 2000);
    defer net_os.closeSocket(fd);
    net_os.setNonBlocking(fd, false);

    const req = try std.fmt.allocPrint(allocator, "GET {s} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", .{path});
    defer allocator.free(req);
    try net_os.sendAllBlocking(fd, req);

    var out = std.ArrayList(u8).init(allocator);
    errdefer out.deinit();
    var buf: [16384]u8 = undefined;
    while (true) {
        const n = net_os.recvSome(fd, &buf) catch break;
        if (n == 0) break;
        try out.appendSlice(buf[0..n]);
    }
    return out.toOwnedSlice();
}

test "BenchServer serves exact non-compressible bytes and rejects invalid path/nonce" {
    const a = std.testing.allocator;
    try net_os.initNetworking();
    defer net_os.cleanupNetworking();

    const srv = try BenchServer.start(a, "deadbeef01234567");
    defer srv.stop();

    // Valid request
    const ok_resp = try testHttpGet(a, srv.port, "/__cfzig_bench/deadbeef01234567?bytes=131072");
    defer a.free(ok_resp);
    const sep = std.mem.indexOf(u8, ok_resp, "\r\n\r\n").?;
    const head = ok_resp[0..sep];
    const body = ok_resp[sep + 4 ..];
    try std.testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, head, "X-Cfzig-Bench: deadbeef01234567") != null);
    try std.testing.expect(std.mem.indexOf(u8, head, "Cache-Control: no-store, no-transform") != null);
    try std.testing.expectEqual(@as(usize, 131072), body.len);

    // Wrong path
    const r_root = try testHttpGet(a, srv.port, "/");
    defer a.free(r_root);
    try std.testing.expect(std.mem.startsWith(u8, r_root, "HTTP/1.1 503 "));

    // Wrong nonce
    const r_bad = try testHttpGet(a, srv.port, "/__cfzig_bench/wrong");
    defer a.free(r_bad);
    try std.testing.expect(std.mem.startsWith(u8, r_bad, "HTTP/1.1 503 "));

    // Rotate nonce
    srv.setNonce("cafebabe99990000");
    const r_old = try testHttpGet(a, srv.port, "/__cfzig_bench/deadbeef01234567?bytes=1024");
    defer a.free(r_old);
    try std.testing.expect(std.mem.startsWith(u8, r_old, "HTTP/1.1 503 "));

    const r_new = try testHttpGet(a, srv.port, "/__cfzig_bench/cafebabe99990000?bytes=1024");
    defer a.free(r_new);
    const sep2 = std.mem.indexOf(u8, r_new, "\r\n\r\n").?;
    try std.testing.expect(std.mem.startsWith(u8, r_new[0..sep2], "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, r_new[0..sep2], "X-Cfzig-Bench: cafebabe99990000") != null);
    try std.testing.expectEqual(@as(usize, 1024), r_new[sep2 + 4 ..].len);
}
