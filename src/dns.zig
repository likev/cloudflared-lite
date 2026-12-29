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

pub fn discoverEdgeAddrs(allocator: std.mem.Allocator, tls_ctx: *c.cf_tls_ctx, endpoint: []const u8) ![]std.net.Address {
    const qname = if (endpoint.len > 0)
        try std.fmt.allocPrint(allocator, "_{s}-v2-origintunneld._tcp.argotunnel.com", .{endpoint})
    else
        try allocator.dupe(u8, "_v2-origintunneld._tcp.argotunnel.com");
    defer allocator.free(qname);

    const srvs = querySrvDoT(allocator, tls_ctx, qname) catch |err| {
        std.log.warn("DoT SRV lookup failed ({s}): {any}; falling back to known edge hosts", .{ qname, err });
        return fallbackEdgeAddrs(allocator);
    };
    defer {
        for (srvs) |s| allocator.free(s.target);
        allocator.free(srvs);
    }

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

fn querySrvDoT(allocator: std.mem.Allocator, tls_ctx: *c.cf_tls_ctx, qname: []const u8) ![]SrvRecord {
    const dot_addr = try std.net.Address.parseIp4("1.1.1.1", 853);
    const fd = try net_os.connectWithTimeout(dot_addr, 5000);
    defer net_os.closeSocket(fd);
    net_os.setNonBlocking(fd, false);

    const tls = c.cf_tls_new(tls_ctx, net_os.fdToCInt(fd), "cloudflare-dns.com") orelse return error.TlsCreateFailed;
    defer c.cf_tls_free(tls);
    defer c.cf_tls_shutdown(tls);

    var want: c_int = 0;
    while (true) {
        const rc = c.cf_tls_handshake(tls, &want);
        if (rc == 1) break;
        if (rc < 0) return error.TlsHandshakeFailed;
    }

    var tx_bytes: [2]u8 = undefined;
    _ = c.cf_rand_bytes(&tx_bytes, 2);
    const txid = std.mem.readInt(u16, &tx_bytes, .big);

    const query = try encodeDnsQuery(allocator, qname, 33, txid); // SRV=33
    defer allocator.free(query);

    var sent: usize = 0;
    while (sent < query.len) {
        const n = c.cf_tls_write(tls, query[sent..].ptr, query.len - sent);
        if (n <= 0) return error.TlsWriteFailed;
        sent += @intCast(n);
    }

    var len_buf: [2]u8 = undefined;
    try readTlsExact(tls, &len_buf);
    const resp_len: usize = std.mem.readInt(u16, &len_buf, .big);
    if (resp_len < 12 or resp_len > 65535) return error.InvalidDnsPacket;

    const msg = try allocator.alloc(u8, resp_len);
    defer allocator.free(msg);
    try readTlsExact(tls, msg);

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

fn readTlsExact(tls: *c.cf_tls_conn, out: []u8) !void {
    var got: usize = 0;
    while (got < out.len) {
        const n = c.cf_tls_read(tls, out[got..].ptr, out.len - got);
        if (n == -2 or n == -3) continue;
        if (n <= 0) return error.TlsReadFailed;
        got += @intCast(n);
    }
}

pub fn resolveAWithDoT(allocator: std.mem.Allocator, tls_ctx: *c.cf_tls_ctx, host: []const u8, port: u16) ![]std.net.Address {
    const dot_addr = try std.net.Address.parseIp4("1.1.1.1", 853);
    const fd = try net_os.connectWithTimeout(dot_addr, 5000);
    defer net_os.closeSocket(fd);
    net_os.setNonBlocking(fd, false);

    const tls = c.cf_tls_new(tls_ctx, net_os.fdToCInt(fd), "cloudflare-dns.com") orelse return error.TlsCreateFailed;
    defer c.cf_tls_free(tls);
    defer c.cf_tls_shutdown(tls);

    var want: c_int = 0;
    while (true) {
        const rc = c.cf_tls_handshake(tls, &want);
        if (rc == 1) break;
        if (rc < 0) return error.TlsHandshakeFailed;
    }

    var tx_bytes: [2]u8 = undefined;
    _ = c.cf_rand_bytes(&tx_bytes, 2);
    const txid = std.mem.readInt(u16, &tx_bytes, .big);

    const query = try encodeDnsQuery(allocator, host, 1, txid); // A=1
    defer allocator.free(query);

    var sent: usize = 0;
    while (sent < query.len) {
        const n = c.cf_tls_write(tls, query[sent..].ptr, query.len - sent);
        if (n <= 0) return error.TlsWriteFailed;
        sent += @intCast(n);
    }

    var len_buf: [2]u8 = undefined;
    try readTlsExact(tls, &len_buf);
    const resp_len: usize = std.mem.readInt(u16, &len_buf, .big);
    if (resp_len < 12 or resp_len > 65535) return error.InvalidDnsPacket;

    const msg = try allocator.alloc(u8, resp_len);
    defer allocator.free(msg);
    try readTlsExact(tls, msg);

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
