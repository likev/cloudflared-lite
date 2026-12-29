const std = @import("std");
const builtin = @import("builtin");

pub const is_windows = builtin.os.tag == .windows;
pub const Socket = if (is_windows) std.os.windows.ws2_32.SOCKET else std.posix.fd_t;
pub const INVALID_SOCKET: Socket = if (is_windows) std.os.windows.ws2_32.INVALID_SOCKET else -1;

pub var shutdown_requested = std.atomic.Value(bool).init(false);

pub const PollFd = if (is_windows) extern struct {
    fd: Socket,
    events: i16,
    revents: i16,
} else std.posix.pollfd;

pub const POLLIN: i16 = if (is_windows) 0x0300 else std.posix.POLL.IN;
pub const POLLOUT: i16 = if (is_windows) 0x0010 else std.posix.POLL.OUT;
pub const POLLERR: i16 = if (is_windows) 0x0001 else std.posix.POLL.ERR;
pub const POLLHUP: i16 = if (is_windows) 0x0002 else std.posix.POLL.HUP;

extern "ws2_32" fn WSAPoll(fdArray: [*]PollFd, fds: c_ulong, timeout: c_int) callconv(.winapi) c_int;
extern "kernel32" fn SetConsoleCtrlHandler(handler: ?*const fn (ctrl_type: u32) callconv(.winapi) i32, add: i32) callconv(.winapi) i32;
extern "kernel32" fn QueryPerformanceFrequency(lpFrequency: *i64) callconv(.winapi) i32;
extern "kernel32" fn QueryPerformanceCounter(lpPerformanceCount: *i64) callconv(.winapi) i32;

pub fn initNetworking() !void {
    if (is_windows) {
        _ = try std.os.windows.WSAStartup(2, 2);
    }
}

pub fn cleanupNetworking() void {
    if (is_windows) {
        std.os.windows.WSACleanup() catch {};
    }
}

pub fn fdToCInt(fd: Socket) c_int {
    if (is_windows) {
        return @intCast(@intFromPtr(fd));
    }
    return @intCast(fd);
}

var qpc_freq: u64 = 0;

pub fn nowNs() u64 {
    if (is_windows) {
        if (qpc_freq == 0) {
            var freq: i64 = 0;
            _ = QueryPerformanceFrequency(&freq);
            qpc_freq = if (freq > 0) @intCast(freq) else 1;
        }
        var cnt: i64 = 0;
        _ = QueryPerformanceCounter(&cnt);
        const c: u128 = @intCast(if (cnt > 0) cnt else 0);
        return @intCast((c * std.time.ns_per_s) / qpc_freq);
    } else {
        const ts = std.posix.clock_gettime(std.posix.CLOCK.MONOTONIC) catch return 0;
        const sec: u64 = @intCast(if (ts.sec > 0) ts.sec else 0);
        const nsec: u64 = @intCast(if (ts.nsec > 0) ts.nsec else 0);
        return sec * std.time.ns_per_s + nsec;
    }
}

pub fn closeSocket(fd: Socket) void {
    if (fd == INVALID_SOCKET) return;
    if (is_windows) {
        _ = std.os.windows.ws2_32.closesocket(fd);
    } else {
        std.posix.close(fd);
    }
}

pub fn setNonBlocking(fd: Socket, nb: bool) void {
    if (is_windows) {
        var mode: u32 = if (nb) 1 else 0;
        _ = std.os.windows.ws2_32.ioctlsocket(fd, @bitCast(@as(u32, 0x8004667e)), &mode);
    } else {
        const flags = std.posix.fcntl(fd, std.posix.F.GETFL, 0) catch return;
        const nonblock: usize = @bitCast(@as(isize, @as(u32, @bitCast(std.posix.O{ .NONBLOCK = true }))));
        const new_flags = if (nb) (flags | nonblock) else (flags & ~nonblock);
        _ = std.posix.fcntl(fd, std.posix.F.SETFL, new_flags) catch {};
    }
}

pub fn setTcpNoDelay(fd: Socket) void {
    const one: i32 = 1;
    std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
}

pub fn setSocketBuffers(fd: Socket, buf_size: i32) void {
    std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, std.mem.asBytes(&buf_size)) catch {};
    std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, std.mem.asBytes(&buf_size)) catch {};
}

pub fn createSocket(family: u32, sock_type: u32, proto: u32) !Socket {
    if (is_windows) {
        const s = std.os.windows.ws2_32.socket(@intCast(family), @intCast(sock_type), @intCast(proto));
        if (s == INVALID_SOCKET) return error.SocketFailed;
        return s;
    } else {
        return std.posix.socket(family, sock_type, proto);
    }
}

pub fn poll(fds: []PollFd, timeout_ms: i32) !usize {
    if (is_windows) {
        const rc = WSAPoll(fds.ptr, @intCast(fds.len), timeout_ms);
        if (rc < 0) return error.PollFailed;
        return @intCast(rc);
    } else {
        return std.posix.poll(fds, timeout_ms);
    }
}

pub fn connectWithTimeout(addr: std.net.Address, timeout_ms: i32) !Socket {
    const sock = try createSocket(addr.any.family, std.posix.SOCK.STREAM, std.posix.IPPROTO.TCP);
    errdefer closeSocket(sock);
    setTcpNoDelay(sock);
    setNonBlocking(sock, true);

    var conn_err: bool = false;
    if (is_windows) {
        const rc = std.os.windows.ws2_32.connect(sock, &addr.any, @intCast(addr.getOsSockLen()));
        if (rc == 0) return sock;
        const werr = std.os.windows.ws2_32.WSAGetLastError();
        if (werr != .WSAEWOULDBLOCK and werr != .WSAEINPROGRESS) {
            return error.ConnectionFailed;
        }
        conn_err = true;
    } else {
        std.posix.connect(sock, &addr.any, addr.getOsSockLen()) catch |err| switch (err) {
            error.WouldBlock, error.ConnectionPending => conn_err = true,
            else => return err,
        };
        if (!conn_err) return sock;
    }

    var pfd = [1]PollFd{.{ .fd = sock, .events = POLLOUT, .revents = 0 }};
    const ready = try poll(&pfd, timeout_ms);
    if (ready == 0) return error.ConnectionTimedOut;
    if (is_windows) {
        var so_err: i32 = 0;
        var opt_len: i32 = @sizeOf(i32);
        const rc = std.os.windows.ws2_32.getsockopt(sock, std.posix.SOL.SOCKET, std.posix.SO.ERROR, @ptrCast(&so_err), &opt_len);
        if (rc != 0 or so_err != 0) return error.ConnectionFailed;
    } else {
        try std.posix.getsockoptError(sock);
    }
    return sock;
}

pub fn openConnectedUdp(remote: std.net.Address) !struct { fd: Socket, local: std.net.Address } {
    const sock = try createSocket(remote.any.family, std.posix.SOCK.DGRAM, std.posix.IPPROTO.UDP);
    errdefer closeSocket(sock);
    setSocketBuffers(sock, 4 * 1024 * 1024);
    setNonBlocking(sock, true);

    if (is_windows) {
        const rc = std.os.windows.ws2_32.connect(sock, &remote.any, @intCast(remote.getOsSockLen()));
        if (rc != 0) return error.ConnectionFailed;
    } else {
        try std.posix.connect(sock, &remote.any, remote.getOsSockLen());
    }

    var local_addr: std.net.Address = undefined;
    var len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
    if (is_windows) {
        var slen: i32 = @intCast(len);
        if (std.os.windows.ws2_32.getsockname(sock, &local_addr.any, &slen) != 0) {
            local_addr = try std.net.Address.parseIp("0.0.0.0", 0);
        }
    } else {
        std.posix.getsockname(sock, &local_addr.any, &len) catch {
            local_addr = try std.net.Address.parseIp("0.0.0.0", 0);
        };
    }
    return .{ .fd = sock, .local = local_addr };
}

pub fn sendAllBlocking(fd: Socket, data: []const u8) !void {
    setNonBlocking(fd, false);
    var off: usize = 0;
    while (off < data.len) {
        const n = try sendSome(fd, data[off..]);
        if (n == 0) return error.ConnectionReset;
        off += n;
    }
}

pub fn sendSome(fd: Socket, data: []const u8) !usize {
    if (is_windows) {
        const rc = std.os.windows.ws2_32.send(fd, data.ptr, @intCast(@min(data.len, 1024 * 1024)), 0);
        if (rc < 0) {
            const werr = std.os.windows.ws2_32.WSAGetLastError();
            if (werr == .WSAEWOULDBLOCK) return error.WouldBlock;
            return error.SendFailed;
        }
        return @intCast(rc);
    } else {
        return std.posix.send(fd, data, 0) catch |err| switch (err) {
            error.WouldBlock => return error.WouldBlock,
            else => return err,
        };
    }
}

pub fn recvSome(fd: Socket, buf: []u8) !usize {
    if (is_windows) {
        const rc = std.os.windows.ws2_32.recv(fd, buf.ptr, @intCast(@min(buf.len, 1024 * 1024)), 0);
        if (rc < 0) {
            const werr = std.os.windows.ws2_32.WSAGetLastError();
            if (werr == .WSAEWOULDBLOCK) return error.WouldBlock;
            return error.RecvFailed;
        }
        return @intCast(rc);
    } else {
        return std.posix.recv(fd, buf, 0) catch |err| switch (err) {
            error.WouldBlock => return error.WouldBlock,
            else => return err,
        };
    }
}

pub fn sendUdp(fd: Socket, data: []const u8) !void {
    if (is_windows) {
        const rc = std.os.windows.ws2_32.send(fd, data.ptr, @intCast(data.len), 0);
        if (rc < 0) {
            const werr = std.os.windows.ws2_32.WSAGetLastError();
            if (werr == .WSAEWOULDBLOCK) return error.WouldBlock;
            return error.SendFailed;
        }
    } else {
        _ = std.posix.send(fd, data, 0) catch |err| switch (err) {
            error.WouldBlock => return error.WouldBlock,
            else => return err,
        };
    }
}

pub fn recvUdp(fd: Socket, buf: []u8) !usize {
    return recvSome(fd, buf);
}

pub fn localIpBytes(addr: std.net.Address, out: *[16]u8) []const u8 {
    switch (addr.any.family) {
        std.posix.AF.INET => {
            const raw: *const [4]u8 = @ptrCast(&addr.in.sa.addr);
            @memcpy(out[0..4], raw);
            return out[0..4];
        },
        std.posix.AF.INET6 => {
            @memcpy(out[0..16], &addr.in6.sa.addr);
            return out[0..16];
        },
        else => return &.{},
    }
}

// Cross-platform wakeup pair using loopback TCP socketpair (works identically on Linux and Windows).
pub const WakePair = struct {
    read_fd: Socket,
    write_fd: Socket,
    mu: std.Thread.Mutex = .{},
    signaled: bool = false,

    pub fn init() !WakePair {
        const bind_addr = try std.net.Address.parseIp4("127.0.0.1", 0);
        const listener = try createSocket(bind_addr.any.family, std.posix.SOCK.STREAM, std.posix.IPPROTO.TCP);
        defer closeSocket(listener);

        var actual_addr = bind_addr;
        var len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
        if (is_windows) {
            if (std.os.windows.ws2_32.bind(listener, &bind_addr.any, @intCast(bind_addr.getOsSockLen())) != 0) return error.BindFailed;
            if (std.os.windows.ws2_32.listen(listener, 1) != 0) return error.ListenFailed;
            var slen: i32 = @intCast(len);
            if (std.os.windows.ws2_32.getsockname(listener, &actual_addr.any, &slen) != 0) return error.GetSockNameFailed;
        } else {
            try std.posix.bind(listener, &bind_addr.any, bind_addr.getOsSockLen());
            try std.posix.listen(listener, 1);
            try std.posix.getsockname(listener, &actual_addr.any, &len);
        }

        const wfd = try createSocket(actual_addr.any.family, std.posix.SOCK.STREAM, std.posix.IPPROTO.TCP);
        errdefer closeSocket(wfd);
        setTcpNoDelay(wfd);
        if (is_windows) {
            if (std.os.windows.ws2_32.connect(wfd, &actual_addr.any, @intCast(actual_addr.getOsSockLen())) != 0) return error.ConnectFailed;
        } else {
            try std.posix.connect(wfd, &actual_addr.any, actual_addr.getOsSockLen());
        }

        var peer: std.posix.sockaddr = undefined;
        var plen: std.posix.socklen_t = @sizeOf(std.posix.sockaddr);
        const rfd: Socket = if (is_windows) blk: {
            var slen: i32 = @intCast(plen);
            const s = std.os.windows.ws2_32.accept(listener, &peer, &slen);
            if (s == INVALID_SOCKET) return error.AcceptFailed;
            break :blk s;
        } else try std.posix.accept(listener, &peer, &plen, 0);

        setTcpNoDelay(rfd);
        setNonBlocking(rfd, true);
        setNonBlocking(wfd, true);
        return .{ .read_fd = rfd, .write_fd = wfd };
    }

    pub fn deinit(self: *WakePair) void {
        closeSocket(self.read_fd);
        closeSocket(self.write_fd);
    }

    pub fn signal(self: *WakePair) void {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.signaled) return;
        self.signaled = true;
        const b = [1]u8{1};
        _ = sendSome(self.write_fd, &b) catch {};
    }

    pub fn drain(self: *WakePair) void {
        var buf: [64]u8 = undefined;
        while (true) {
            const n = recvSome(self.read_fd, &buf) catch break;
            if (n == 0) break;
        }
        self.mu.lock();
        self.signaled = false;
        self.mu.unlock();
    }
};

fn posixSignalHandler(_: c_int) callconv(.C) void {
    shutdown_requested.store(true, .release);
}

fn winCtrlHandler(ctrl_type: u32) callconv(.winapi) i32 {
    if (ctrl_type == 0 or ctrl_type == 1 or ctrl_type == 2) {
        shutdown_requested.store(true, .release);
        return 1;
    }
    return 0;
}

pub fn installSignalHandler() void {
    if (is_windows) {
        _ = SetConsoleCtrlHandler(winCtrlHandler, 1);
    } else {
        const act = std.posix.Sigaction{
            .handler = .{ .handler = posixSignalHandler },
            .mask = std.posix.empty_sigset,
            .flags = 0,
        };
        std.posix.sigaction(std.posix.SIG.INT, &act, null);
        std.posix.sigaction(std.posix.SIG.TERM, &act, null);
        const ign = std.posix.Sigaction{
            .handler = .{ .handler = std.posix.SIG.IGN },
            .mask = std.posix.empty_sigset,
            .flags = 0,
        };
        std.posix.sigaction(std.posix.SIG.PIPE, &ign, null);
    }
}

pub fn listenLoopback() !struct { fd: Socket, port: u16 } {
    const bind_addr = try std.net.Address.parseIp4("127.0.0.1", 0);
    const listener = try createSocket(bind_addr.any.family, std.posix.SOCK.STREAM, std.posix.IPPROTO.TCP);
    errdefer closeSocket(listener);

    var actual_addr = bind_addr;
    var len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    if (is_windows) {
        if (std.os.windows.ws2_32.bind(listener, &bind_addr.any, @intCast(bind_addr.getOsSockLen())) != 0) return error.BindFailed;
        if (std.os.windows.ws2_32.listen(listener, 16) != 0) return error.ListenFailed;
        var slen: i32 = @intCast(len);
        if (std.os.windows.ws2_32.getsockname(listener, &actual_addr.any, &slen) != 0) return error.GetSockNameFailed;
    } else {
        try std.posix.bind(listener, &bind_addr.any, bind_addr.getOsSockLen());
        try std.posix.listen(listener, 16);
        try std.posix.getsockname(listener, &actual_addr.any, &len);
    }
    setNonBlocking(listener, true);
    return .{ .fd = listener, .port = actual_addr.getPort() };
}

pub fn acceptNonBlocking(listener: Socket) !?Socket {
    var peer: std.posix.sockaddr = undefined;
    var plen: std.posix.socklen_t = @sizeOf(std.posix.sockaddr);
    const sock: Socket = if (is_windows) blk: {
        var slen: i32 = @intCast(plen);
        const s = std.os.windows.ws2_32.accept(listener, &peer, &slen);
        if (s == INVALID_SOCKET) {
            const werr = std.os.windows.ws2_32.WSAGetLastError();
            if (werr == .WSAEWOULDBLOCK) return null;
            return error.AcceptFailed;
        }
        break :blk s;
    } else std.posix.accept(listener, &peer, &plen, 0) catch |err| switch (err) {
        error.WouldBlock => return null,
        else => return err,
    };
    setTcpNoDelay(sock);
    setNonBlocking(sock, true);
    return sock;
}
