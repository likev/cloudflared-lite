const std = @import("std");
const net_os = @import("net_os.zig");
const c = @cImport({
    @cInclude("c_shim.h");
});

pub const SrvRecord = struct {
    priority: u16,
    weight: u16,
    port: u16,
    target: []u8,
};

fn freeSrvRecords(allocator: std.mem.Allocator, srvs: []SrvRecord) void {
    for (srvs) |s| allocator.free(s.target);
    allocator.free(srvs);
}

pub fn resolveHost(allocator: std.mem.Allocator, host: []const u8, port: u16) ![]std.net.Address {
    // Try literal IP first.
    if (std.net.Address.parseIp(host, port)) |ip| {
        const list = try allocator.alloc(std.net.Address, 1);
        list[0] = ip;
        return list;
    } else |_| {}

    const list = try std.net.getAddressList(allocator, host, port);
    defer list.deinit();
    if (list.addrs.len == 0) return error.NoAddressesFound;

    // Prefer IPv4 first, then IPv6.
    var out = std.ArrayList(std.net.Address).init(allocator);
    errdefer out.deinit();
    for (list.addrs) |a| {
        if (a.any.family == std.posix.AF.INET) try out.append(a);
    }
    for (list.addrs) |a| {
        if (a.any.family == std.posix.AF.INET6) try out.append(a);
    }
    if (out.items.len == 0) return error.NoAddressesFound;
    return out.toOwnedSlice();
}

fn querySrvWithFallbacks(allocator: std.mem.Allocator, tls_ctx: *c.cf_tls_ctx, qname: []const u8) ![]SrvRecord {
    // 1. OS DNS SRV (Windows DnsQuery_A or POSIX /etc/resolv.conf UDP:53)
    if (querySrvSystem(allocator, qname)) |srvs| {
        if (srvs.len > 0) return srvs;
        freeSrvRecords(allocator, srvs);
    } else |err| {
        std.log.debug("System SRV lookup failed ({s}): {any}", .{ qname, err });
    }

    // 2. DoH via Google Public DNS (8.8.8.8:443)
    if (queryDnsDoH(allocator, tls_ctx, "8.8.8.8", "dns.google", qname, 33)) |msg| {
        defer allocator.free(msg);
        if (parseSrvResponse(allocator, msg)) |srvs| {
            if (srvs.len > 0) return srvs;
            freeSrvRecords(allocator, srvs);
        } else |_| {}
    } else |err| {
        std.log.debug("DoH (8.8.8.8) SRV lookup failed ({s}): {any}", .{ qname, err });
    }

    // 3. DoH via Cloudflare DNS (1.1.1.1:443)
    if (queryDnsDoH(allocator, tls_ctx, "1.1.1.1", "cloudflare-dns.com", qname, 33)) |msg| {
        defer allocator.free(msg);
        if (parseSrvResponse(allocator, msg)) |srvs| {
            if (srvs.len > 0) return srvs;
            freeSrvRecords(allocator, srvs);
        } else |_| {}
    } else |err| {
        std.log.debug("DoH (1.1.1.1) SRV lookup failed ({s}): {any}", .{ qname, err });
    }

    // 4. DoT via Cloudflare DNS (1.1.1.1:853)
    const dot_msg = try queryDnsDoT(allocator, tls_ctx, qname, 33);
    defer allocator.free(dot_msg);
    const srvs = try parseSrvResponse(allocator, dot_msg);
    if (srvs.len == 0) {
        freeSrvRecords(allocator, srvs);
        return error.NoSrvRecords;
    }
    return srvs;
}

pub fn discoverEdgeAddrs(allocator: std.mem.Allocator, tls_ctx: *c.cf_tls_ctx, endpoint: []const u8) ![]std.net.Address {
    const qname = if (endpoint.len > 0)
        try std.fmt.allocPrint(allocator, "_{s}-v2-origintunneld._tcp.argotunnel.com", .{endpoint})
    else
        try allocator.dupe(u8, "_v2-origintunneld._tcp.argotunnel.com");
    defer allocator.free(qname);

    const srvs = querySrvWithFallbacks(allocator, tls_ctx, qname) catch |err| {
        std.log.warn("SRV lookup failed ({s}): {any}; falling back to known edge hosts", .{ qname, err });
        return fallbackEdgeAddrs(allocator);
    };
    defer freeSrvRecords(allocator, srvs);

    var v4 = std.ArrayList(std.net.Address).init(allocator);
    defer v4.deinit();
    var v6 = std.ArrayList(std.net.Address).init(allocator);
    defer v6.deinit();

    for (srvs) |s| {
        const addrs = resolveHost(allocator, s.target, s.port) catch continue;
        defer allocator.free(addrs);
        for (addrs) |a| {
            if (a.any.family == std.posix.AF.INET) {
                try v4.append(a);
            } else {
                try v6.append(a);
            }
        }
    }

    if (v4.items.len == 0 and v6.items.len == 0) {
        return fallbackEdgeAddrs(allocator);
    }

    var out = std.ArrayList(std.net.Address).init(allocator);
    errdefer out.deinit();
    try out.appendSlice(v4.items);
    try out.appendSlice(v6.items);
    return out.toOwnedSlice();
}

fn fallbackEdgeAddrs(allocator: std.mem.Allocator) ![]std.net.Address {
    const hosts = [_][]const u8{
        "region1.v2.argotunnel.com",
        "region2.v2.argotunnel.com",
    };
    var out = std.ArrayList(std.net.Address).init(allocator);
    errdefer out.deinit();
    for (hosts) |h| {
        const addrs = resolveHost(allocator, h, 7844) catch continue;
        defer allocator.free(addrs);
        try out.appendSlice(addrs);
    }
    if (out.items.len == 0) return error.NoEdgeAddresses;
    return out.toOwnedSlice();
}

fn encodeDnsQuery(allocator: std.mem.Allocator, qname: []const u8, qtype: u16, txid: u16) ![]u8 {
    var buf = std.ArrayList(u8).init(allocator);
    errdefer buf.deinit();
    try buf.appendNTimes(0, 2); // 2-byte TCP length prefix placeholder
    try buf.appendNTimes(0, 12); // DNS header
    std.mem.writeInt(u16, buf.items[2..4], txid, .big);
    std.mem.writeInt(u16, buf.items[4..6], 0x0100, .big); // RD=1
    std.mem.writeInt(u16, buf.items[6..8], 1, .big); // QDCOUNT=1

    var it = std.mem.splitScalar(u8, qname, '.');
    while (it.next()) |lbl| {
        if (lbl.len == 0) continue;
        if (lbl.len > 63) return error.InvalidDnsName;
        try buf.append(@intCast(lbl.len));
        try buf.appendSlice(lbl);
    }
    try buf.append(0);
    var tail: [4]u8 = undefined;
    std.mem.writeInt(u16, tail[0..2], qtype, .big);
    std.mem.writeInt(u16, tail[2..4], 1, .big); // IN
    try buf.appendSlice(&tail);

    const msg_len: u16 = @intCast(buf.items.len - 2);
    std.mem.writeInt(u16, buf.items[0..2], msg_len, .big);
    return buf.toOwnedSlice();
}

fn readDnsName(allocator: std.mem.Allocator, msg: []const u8, start_off: usize) !struct { name: []u8, next_off: usize } {
    var name = std.ArrayList(u8).init(allocator);
    errdefer name.deinit();
    var off = start_off;
    var jumped = false;
    var next_off: usize = start_off;
    var jumps: usize = 0;

    while (off < msg.len) {
        const len_byte = msg[off];
        if (len_byte == 0) {
            if (!jumped) next_off = off + 1;
            break;
        }
        if ((len_byte & 0xc0) == 0xc0) {
            if (off + 1 >= msg.len) return error.InvalidDnsPacket;
            const ptr: usize = (@as(usize, len_byte & 0x3f) << 8) | msg[off + 1];
            if (!jumped) next_off = off + 2;
            jumped = true;
            off = ptr;
            jumps += 1;
            if (jumps > 16) return error.InvalidDnsPacket;
            continue;
        }
        const l: usize = len_byte;
        off += 1;
        if (off + l > msg.len) return error.InvalidDnsPacket;
        if (name.items.len > 0) try name.append('.');
        try name.appendSlice(msg[off .. off + l]);
        off += l;
    }
    return .{ .name = try name.toOwnedSlice(), .next_off = next_off };
}

fn parseSrvResponse(allocator: std.mem.Allocator, msg: []const u8) ![]SrvRecord {
    if (msg.len < 12) return error.InvalidDnsPacket;
    if ((msg[3] & 0x0f) != 0) return error.DnsErrorStatus;

    const qdcount = std.mem.readInt(u16, msg[4..6], .big);
    const ancount = std.mem.readInt(u16, msg[6..8], .big);

    var off: usize = 12;
    var i: usize = 0;
    while (i < qdcount) : (i += 1) {
        const q = try readDnsName(allocator, msg, off);
        allocator.free(q.name);
        off = q.next_off + 4;
        if (off > msg.len) return error.InvalidDnsPacket;
    }

    var out = std.ArrayList(SrvRecord).init(allocator);
    errdefer {
        for (out.items) |s| allocator.free(s.target);
        out.deinit();
    }

    i = 0;
    while (i < ancount) : (i += 1) {
        const nm = try readDnsName(allocator, msg, off);
        allocator.free(nm.name);
        off = nm.next_off;
        if (off + 10 > msg.len) break;
        const rtype = std.mem.readInt(u16, msg[off .. off + 2][0..2], .big);
        const rdlen: usize = std.mem.readInt(u16, msg[off + 8 .. off + 10][0..2], .big);
        off += 10;
        if (off + rdlen > msg.len) break;
        if (rtype == 33 and rdlen >= 6) {
            const prio = std.mem.readInt(u16, msg[off .. off + 2][0..2], .big);
            const weight = std.mem.readInt(u16, msg[off + 2 .. off + 4][0..2], .big);
            const port = std.mem.readInt(u16, msg[off + 4 .. off + 6][0..2], .big);
            const tgt = try readDnsName(allocator, msg, off + 6);
            try out.append(.{ .priority = prio, .weight = weight, .port = port, .target = tgt.name });
        }
        off += rdlen;
    }
    return out.toOwnedSlice();
}

fn parseAResponse(allocator: std.mem.Allocator, msg: []const u8, port: u16) ![]std.net.Address {
    if (msg.len < 12) return error.InvalidDnsPacket;
    if ((msg[3] & 0x0f) != 0) return error.DnsErrorStatus;

    const qdcount = std.mem.readInt(u16, msg[4..6], .big);
    const ancount = std.mem.readInt(u16, msg[6..8], .big);

    var off: usize = 12;
    var i: usize = 0;
    while (i < qdcount) : (i += 1) {
        const q = try readDnsName(allocator, msg, off);
        allocator.free(q.name);
        off = q.next_off + 4;
        if (off > msg.len) return error.InvalidDnsPacket;
    }

    var out = std.ArrayList(std.net.Address).init(allocator);
    errdefer out.deinit();

    i = 0;
    while (i < ancount) : (i += 1) {
        const nm = try readDnsName(allocator, msg, off);
        allocator.free(nm.name);
        off = nm.next_off;
        if (off + 10 > msg.len) break;
        const rtype = std.mem.readInt(u16, msg[off .. off + 2][0..2], .big);
        const rdlen: usize = std.mem.readInt(u16, msg[off + 8 .. off + 10][0..2], .big);
        off += 10;
        if (off + rdlen > msg.len) break;
        if (rtype == 1 and rdlen == 4) {
            const ip4: [4]u8 = msg[off .. off + 4][0..4].*;
            try out.append(std.net.Address.initIp4(ip4, port));
        }
        off += rdlen;
    }
    if (out.items.len == 0) return error.NoAddressesFound;
    return out.toOwnedSlice();
}

fn querySrvSystem(allocator: std.mem.Allocator, qname: []const u8) ![]SrvRecord {
    if (net_os.is_windows) {
        const qname_z = try allocator.dupeZ(u8, qname);
        defer allocator.free(qname_z);
        var recs: [16]c.cf_srv_record = undefined;
        const count = c.cf_win_query_srv(qname_z.ptr, &recs, recs.len);
        if (count <= 0) return error.SystemSrvFailed;
        var out = std.ArrayList(SrvRecord).init(allocator);
        errdefer {
            for (out.items) |s| allocator.free(s.target);
            out.deinit();
        }
        const n: usize = @intCast(count);
        for (recs[0..n]) |r| {
            const tgt_slice = std.mem.sliceTo(&r.target, 0);
            if (tgt_slice.len == 0) continue;
            try out.append(.{
                .priority = r.priority,
                .weight = r.weight,
                .port = r.port,
                .target = try allocator.dupe(u8, tgt_slice),
            });
        }
        if (out.items.len == 0) return error.NoSrvRecords;
        return out.toOwnedSlice();
    } else {
        const data = std.fs.cwd().readFileAlloc(allocator, "/etc/resolv.conf", 64 * 1024) catch return error.SystemSrvFailed;
        defer allocator.free(data);

        var servers: [3]std.net.Address = undefined;
        var ns_count: usize = 0;
        var lines = std.mem.splitScalar(u8, data, '\n');
        while (lines.next()) |raw_line| {
            if (ns_count >= servers.len) break;
            const line = std.mem.trim(u8, raw_line, " \t\r");
            if (line.len == 0 or line[0] == '#' or line[0] == ';') continue;
            if (!std.mem.startsWith(u8, line, "nameserver")) continue;
            const rest = std.mem.trim(u8, line["nameserver".len..], " \t");
            if (rest.len == 0) continue;
            var tok_it = std.mem.tokenizeAny(u8, rest, " \t");
            const ip_str = tok_it.next() orelse continue;
            const addr = std.net.Address.parseIp4(ip_str, 53) catch continue;
            servers[ns_count] = addr;
            ns_count += 1;
        }
        if (ns_count == 0) return error.NoNameservers;

        var tx_bytes: [2]u8 = undefined;
        _ = c.cf_rand_bytes(&tx_bytes, 2);
        const txid = std.mem.readInt(u16, &tx_bytes, .big);

        const query = try encodeDnsQuery(allocator, qname, 33, txid); // SRV=33
        defer allocator.free(query);
        const wire = query[2..];

        var last_err: anyerror = error.SystemSrvFailed;
        for (servers[0..ns_count]) |ns| {
            const udp = net_os.openConnectedUdp(ns) catch |err| {
                last_err = err;
                continue;
            };
            defer net_os.closeSocket(udp.fd);

            net_os.sendUdp(udp.fd, wire) catch |err| {
                last_err = err;
                continue;
            };

            const deadline = net_os.nowNs() + 2 * std.time.ns_per_s;
            var resp_buf: [2048]u8 = undefined;
            while (net_os.nowNs() < deadline and !net_os.shutdown_requested.load(.acquire)) {
                const rem_ns = deadline -| net_os.nowNs();
                const wait_ms: i32 = @intCast(@min(@max(rem_ns / std.time.ns_per_ms, 1), 200));
                var pfd = [1]net_os.PollFd{.{ .fd = udp.fd, .events = net_os.POLLIN, .revents = 0 }};
                const ready = net_os.poll(&pfd, wait_ms) catch {
                    last_err = error.PollFailed;
                    break;
                };
                if (ready == 0) continue;
                const rn = net_os.recvUdp(udp.fd, &resp_buf) catch |err| {
                    if (err == error.WouldBlock) continue;
                    last_err = err;
                    break;
                };
                if (rn < 12) continue;
                if (std.mem.readInt(u16, resp_buf[0..2], .big) != txid) continue;
                const srvs = parseSrvResponse(allocator, resp_buf[0..rn]) catch |err| {
                    last_err = err;
                    break;
                };
                if (srvs.len > 0) return srvs;
                freeSrvRecords(allocator, srvs);
                last_err = error.NoSrvRecords;
                break;
            }
        }
        return last_err;
    }
}

fn tlsHandshakeWithDeadline(tls: *c.cf_tls_conn, fd: net_os.Socket, sni: []const u8, timeout_ms: u64) !void {
    const deadline = net_os.nowNs() + timeout_ms * std.time.ns_per_ms;
    while (net_os.nowNs() < deadline and !net_os.shutdown_requested.load(.acquire)) {
        var want: c_int = 0;
        const rc = c.cf_tls_handshake(tls, &want);
        if (rc == 1) return;
        if (rc < 0) {
            var ebuf: [128]u8 = undefined;
            c.cf_tls_error_string(c.cf_tls_last_error(tls), &ebuf, ebuf.len);
            std.log.debug("DNS TLS handshake failed ({s}): {s}", .{ sni, std.mem.sliceTo(&ebuf, 0) });
            return error.TlsHandshakeFailed;
        }
        const rem_ns = deadline -| net_os.nowNs();
        const wait_ms: i32 = @intCast(@min(@max(rem_ns / std.time.ns_per_ms, 1), 100));
        var pfd = [1]net_os.PollFd{.{
            .fd = fd,
            .events = if (want == 2) net_os.POLLOUT else net_os.POLLIN,
            .revents = 0,
        }};
        _ = net_os.poll(&pfd, wait_ms) catch return error.TlsHandshakeFailed;
    }
    return error.TlsHandshakeTimedOut;
}

fn tlsWriteAllWithDeadline(tls: *c.cf_tls_conn, fd: net_os.Socket, data: []const u8, deadline_ns: u64) !void {
    var off: usize = 0;
    while (off < data.len and net_os.nowNs() < deadline_ns and !net_os.shutdown_requested.load(.acquire)) {
        const n = c.cf_tls_write(tls, data[off..].ptr, data.len - off);
        if (n > 0) {
            off += @intCast(n);
            continue;
        }
        if (n == -2 or n == -3) {
            const rem_ns = deadline_ns -| net_os.nowNs();
            const wait_ms: i32 = @intCast(@min(@max(rem_ns / std.time.ns_per_ms, 1), 100));
            var pfd = [1]net_os.PollFd{.{
                .fd = fd,
                .events = if (n == -3) net_os.POLLOUT else net_os.POLLIN,
                .revents = 0,
            }};
            _ = net_os.poll(&pfd, wait_ms) catch return error.TlsWriteFailed;
            continue;
        }
        return error.TlsWriteFailed;
    }
    if (off < data.len) return error.TlsWriteTimedOut;
}

fn tlsReadSomeWithDeadline(tls: *c.cf_tls_conn, fd: net_os.Socket, buf: []u8, deadline_ns: u64) !i32 {
    while (net_os.nowNs() < deadline_ns and !net_os.shutdown_requested.load(.acquire)) {
        const n = c.cf_tls_read(tls, buf.ptr, buf.len);
        if (n >= 0) return n;
        if (n == -2 or n == -3) {
            const rem_ns = deadline_ns -| net_os.nowNs();
            const wait_ms: i32 = @intCast(@min(@max(rem_ns / std.time.ns_per_ms, 1), 100));
            var pfd = [1]net_os.PollFd{.{
                .fd = fd,
                .events = if (n == -3) net_os.POLLOUT else net_os.POLLIN,
                .revents = 0,
            }};
            _ = net_os.poll(&pfd, wait_ms) catch return error.TlsReadFailed;
            continue;
        }
        return n;
    }
    return error.TlsReadTimedOut;
}

fn readTlsExactWithDeadline(tls: *c.cf_tls_conn, fd: net_os.Socket, out: []u8, deadline_ns: u64) !void {
    var got: usize = 0;
    while (got < out.len) {
        const n = try tlsReadSomeWithDeadline(tls, fd, out[got..], deadline_ns);
        if (n <= 0) return error.TlsReadFailed;
        got += @intCast(n);
    }
}

fn decodeChunkedLocal(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    var out = std.ArrayList(u8).init(allocator);
    errdefer out.deinit();
    var pos: usize = 0;
    while (pos < raw.len) {
        const line_end = std.mem.indexOfPos(u8, raw, pos, "\r\n") orelse break;
        const size_line = std.mem.trim(u8, raw[pos..line_end], " \t");
        const semi = std.mem.indexOfScalar(u8, size_line, ';') orelse size_line.len;
        const sz = std.fmt.parseInt(usize, size_line[0..semi], 16) catch return error.InvalidChunked;
        pos = line_end + 2;
        if (sz == 0) break;
        if (pos + sz > raw.len) return error.InvalidChunked;
        try out.appendSlice(raw[pos .. pos + sz]);
        pos += sz;
        if (pos + 2 <= raw.len and raw[pos] == '\r' and raw[pos + 1] == '\n') {
            pos += 2;
        }
    }
    return out.toOwnedSlice();
}

fn queryDnsDoH(
    allocator: std.mem.Allocator,
    tls_ctx: *c.cf_tls_ctx,
    server_ip: []const u8,
    sni: [:0]const u8,
    qname: []const u8,
    qtype: u16,
) ![]u8 {
    const addr = try std.net.Address.parseIp4(server_ip, 443);
    const fd = try net_os.connectWithTimeout(addr, 3000);
    defer net_os.closeSocket(fd);

    const tls = c.cf_tls_new(tls_ctx, net_os.fdToCInt(fd), sni.ptr) orelse return error.TlsCreateFailed;
    defer c.cf_tls_free(tls);
    defer c.cf_tls_shutdown(tls);

    try tlsHandshakeWithDeadline(tls, fd, sni, 4000);

    var tx_bytes: [2]u8 = undefined;
    _ = c.cf_rand_bytes(&tx_bytes, 2);
    const txid = std.mem.readInt(u16, &tx_bytes, .big);

    const query = try encodeDnsQuery(allocator, qname, qtype, txid);
    defer allocator.free(query);
    const wire = query[2..];

    const head_req = try std.fmt.allocPrint(
        allocator,
        "POST /dns-query HTTP/1.1\r\nHost: {s}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ sni, wire.len },
    );
    defer allocator.free(head_req);

    const deadline = net_os.nowNs() + 4 * std.time.ns_per_s;
    try tlsWriteAllWithDeadline(tls, fd, head_req, deadline);
    try tlsWriteAllWithDeadline(tls, fd, wire, deadline);

    var resp = std.ArrayList(u8).init(allocator);
    defer resp.deinit();
    var buf: [4096]u8 = undefined;
    while (resp.items.len < 65536) {
        const n = tlsReadSomeWithDeadline(tls, fd, &buf, deadline) catch |err| {
            if (resp.items.len > 0) break;
            return err;
        };
        if (n == 0) break;
        if (n < 0) {
            if (resp.items.len > 0) break;
            return error.TlsReadFailed;
        }
        try resp.appendSlice(buf[0..@intCast(n)]);
    }

    const sep = std.mem.indexOf(u8, resp.items, "\r\n\r\n") orelse return error.BadDohResponse;
    const hdr = resp.items[0..sep];
    const raw_body = resp.items[sep + 4 ..];

    const sline_end = std.mem.indexOf(u8, hdr, "\r\n") orelse hdr.len;
    const sline = hdr[0..sline_end];
    const sp1 = std.mem.indexOfScalar(u8, sline, ' ') orelse return error.BadDohResponse;
    const after = std.mem.trimLeft(u8, sline[sp1 + 1 ..], " ");
    const sp2 = std.mem.indexOfScalar(u8, after, ' ') orelse after.len;
    const status = std.fmt.parseInt(u16, after[0..sp2], 10) catch return error.BadDohResponse;
    if (status != 200) return error.DohHttpError;

    const body = if (std.ascii.indexOfIgnoreCase(hdr, "transfer-encoding: chunked") != null)
        try decodeChunkedLocal(allocator, raw_body)
    else
        try allocator.dupe(u8, raw_body);
    errdefer allocator.free(body);

    if (body.len < 12) return error.InvalidDnsPacket;
    if (std.mem.readInt(u16, body[0..2], .big) != txid) return error.DnsTxidMismatch;
    return body;
}

fn queryDnsDoT(allocator: std.mem.Allocator, tls_ctx: *c.cf_tls_ctx, qname: []const u8, qtype: u16) ![]u8 {
    const dot_addr = try std.net.Address.parseIp4("1.1.1.1", 853);
    const fd = try net_os.connectWithTimeout(dot_addr, 3000);
    defer net_os.closeSocket(fd);

    const tls = c.cf_tls_new(tls_ctx, net_os.fdToCInt(fd), "cloudflare-dns.com") orelse return error.TlsCreateFailed;
    defer c.cf_tls_free(tls);
    defer c.cf_tls_shutdown(tls);

    try tlsHandshakeWithDeadline(tls, fd, "cloudflare-dns.com", 3000);

    var tx_bytes: [2]u8 = undefined;
    _ = c.cf_rand_bytes(&tx_bytes, 2);
    const txid = std.mem.readInt(u16, &tx_bytes, .big);

    const query = try encodeDnsQuery(allocator, qname, qtype, txid);
    defer allocator.free(query);

    const deadline = net_os.nowNs() + 3 * std.time.ns_per_s;
    try tlsWriteAllWithDeadline(tls, fd, query, deadline);

    var len_buf: [2]u8 = undefined;
    try readTlsExactWithDeadline(tls, fd, &len_buf, deadline);
    const resp_len: usize = std.mem.readInt(u16, &len_buf, .big);
    if (resp_len < 12 or resp_len > 65535) return error.InvalidDnsPacket;

    const msg = try allocator.alloc(u8, resp_len);
    errdefer allocator.free(msg);
    try readTlsExactWithDeadline(tls, fd, msg, deadline);
    if (std.mem.readInt(u16, msg[0..2], .big) != txid) return error.DnsTxidMismatch;
    return msg;
}

pub fn resolveAWithDoT(allocator: std.mem.Allocator, tls_ctx: *c.cf_tls_ctx, host: []const u8, port: u16) ![]std.net.Address {
    // 1. DoH via Google Public DNS (8.8.8.8:443)
    if (queryDnsDoH(allocator, tls_ctx, "8.8.8.8", "dns.google", host, 1)) |msg| {
        defer allocator.free(msg);
        if (parseAResponse(allocator, msg, port)) |addrs| {
            return addrs;
        } else |_| {}
    } else |err| {
        std.log.debug("DoH (8.8.8.8) A lookup failed ({s}): {any}", .{ host, err });
    }

    // 2. DoH via Cloudflare DNS (1.1.1.1:443)
    if (queryDnsDoH(allocator, tls_ctx, "1.1.1.1", "cloudflare-dns.com", host, 1)) |msg| {
        defer allocator.free(msg);
        if (parseAResponse(allocator, msg, port)) |addrs| {
            return addrs;
        } else |_| {}
    } else |err| {
        std.log.debug("DoH (1.1.1.1) A lookup failed ({s}): {any}", .{ host, err });
    }

    // 3. DoT via Cloudflare DNS (1.1.1.1:853)
    const msg = try queryDnsDoT(allocator, tls_ctx, host, 1);
    defer allocator.free(msg);
    return parseAResponse(allocator, msg, port);
}

// === Unit Tests ===

test "encodeDnsQuery formats length-prefixed wire query" {
    const a = std.testing.allocator;
    const q = try encodeDnsQuery(a, "_v2-origintunneld._tcp.argotunnel.com", 33, 0x1234);
    defer a.free(q);
    try std.testing.expectEqual(@as(usize, q.len - 2), std.mem.readInt(u16, q[0..2], .big));
    try std.testing.expectEqual(@as(u16, 0x1234), std.mem.readInt(u16, q[2..4], .big));
    try std.testing.expectEqual(@as(u16, 0x0100), std.mem.readInt(u16, q[4..6], .big));
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, q[6..8], .big));
    // Trailing QTYPE=33 (SRV), QCLASS=1 (IN).
    try std.testing.expectEqual(@as(u16, 33), std.mem.readInt(u16, q[q.len - 4 .. q.len - 2][0..2], .big));
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, q[q.len - 2 .. q.len][0..2], .big));
}

test "parseSrvResponse decodes compressed SRV records" {
    const a = std.testing.allocator;
    const msg = [_]u8{
        // Header (txid=0xabcd, QR=1/NOERROR, QD=1, AN=1)
        0xab, 0xcd, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        // Question (offset 12): _t._tcp.example.com SRV IN
        0x02, '_', 't', 0x04, '_', 't', 'c', 'p', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
        0x00, 0x21, 0x00, 0x01,
        // Answer: name ptr->12, type=SRV(33), class=IN(1), ttl=60, rdlen=16
        0xc0, 0x0c, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10,
        // prio=1, weight=2, port=7844 (0x1ea4), target: "region1." + ptr->20 (example.com)
        0x00, 0x01, 0x00, 0x02, 0x1e, 0xa4,
        0x07, 'r', 'e', 'g', 'i', 'o', 'n', '1', 0xc0, 0x14,
    };
    const srvs = try parseSrvResponse(a, &msg);
    defer freeSrvRecords(a, srvs);
    try std.testing.expectEqual(@as(usize, 1), srvs.len);
    try std.testing.expectEqual(@as(u16, 1), srvs[0].priority);
    try std.testing.expectEqual(@as(u16, 2), srvs[0].weight);
    try std.testing.expectEqual(@as(u16, 7844), srvs[0].port);
    try std.testing.expectEqualStrings("region1.example.com", srvs[0].target);
}

test "parseAResponse decodes IPv4 A records" {
    const a = std.testing.allocator;
    const msg = [_]u8{
        // Header (QD=1, AN=2, NOERROR)
        0x11, 0x22, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        // Question (offset 12): a.test A IN
        0x01, 'a', 0x04, 't', 'e', 's', 't', 0x00, 0x00, 0x01, 0x00, 0x01,
        // Answer 1: A 198.41.192.7
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 198, 41, 192, 7,
        // Answer 2: A 198.41.200.13
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 198, 41, 200, 13,
    };
    const addrs = try parseAResponse(a, &msg, 443);
    defer a.free(addrs);
    try std.testing.expectEqual(@as(usize, 2), addrs.len);
    const e1 = try std.net.Address.parseIp4("198.41.192.7", 443);
    const e2 = try std.net.Address.parseIp4("198.41.200.13", 443);
    try std.testing.expect(addrs[0].eql(e1));
    try std.testing.expect(addrs[1].eql(e2));
}
