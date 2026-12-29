const std = @import("std");
const net_os = @import("net_os.zig");
const dns = @import("dns.zig");
const config = @import("config.zig");
const bench_server = @import("bench_server.zig");
const quic_tunnel = @import("quic_tunnel.zig");
const h2_tunnel = @import("h2_tunnel.zig");
const c = @cImport({
    @cInclude("c_shim.h");
});

pub const Protocol = enum {
    auto,
    quic,
    http2,
};

pub const BenchResult = struct {
    chosen: Protocol, // .quic or .http2
    quic_edge_ok: bool = false,
    h2_edge_ok: bool = false,
    quic_edge_rtt_ms: f64 = 0,
    h2_edge_rtt_ms: f64 = 0,
    quic_mbps: f64 = 0,
    h2_mbps: f64 = 0,
    quic_bytes: u64 = 0,
    h2_bytes: u64 = 0,
    quic_rtt_ms: f64 = 0,
    h2_rtt_ms: f64 = 0,
};

const ALPN_ARGOTUNNEL = "\x0aargotunnel";
const ALPN_H3 = "\x02h3";
const ALPN_H2 = "\x02h2";
const BENCH_HOST = "cdnjs.cloudflare.com";
const BENCH_PATH = "/ajax/libs/three.js/r128/three.js";

fn encodeSockaddr(addr: std.net.Address, out: *[128]u8) u32 {
    const slen: usize = addr.getOsSockLen();
    const src: [*]const u8 = @ptrCast(&addr.any);
    @memcpy(out[0..slen], src[0..slen]);
    return @intCast(slen);
}

pub fn runBenchmark(
    allocator: std.mem.Allocator,
    edge_addr: std.net.Address,
    quic_sni: [:0]const u8,
    h2_sni: [:0]const u8,
    quic_ctx_edge: *c.cf_tls_ctx,
    quic_ctx_h3: *c.cf_tls_ctx,
    h2_ctx_probe: *c.cf_tls_ctx,
    h2_ctx_bench: *c.cf_tls_ctx,
    total_seconds: u32,
) BenchResult {
    const start_ns = net_os.nowNs();
    const deadline_ns = start_ns + @as(u64, total_seconds) * std.time.ns_per_s;
    var res = BenchResult{ .chosen = .http2 };

    std.log.info("Running {d}s QUIC vs HTTP/2 speed test against Cloudflare Edge...", .{total_seconds});

    // Step 1: Probe edge:7844 reachability and TLS handshake RTT for both protocols.
    const quic_probe = probeQuicEdge(edge_addr, quic_sni, quic_ctx_edge, 1800);
    res.quic_edge_ok = quic_probe.ok;
    res.quic_edge_rtt_ms = quic_probe.rtt_ms;

    const h2_probe = probeH2Edge(edge_addr, h2_sni, h2_ctx_probe, 1800);
    res.h2_edge_ok = h2_probe.ok;
    res.h2_edge_rtt_ms = h2_probe.rtt_ms;

    std.log.info("  Edge:7844 probe: QUIC={s} ({d:.1} ms) | HTTP/2={s} ({d:.1} ms)", .{
        if (res.quic_edge_ok) "ok" else "fail",
        res.quic_edge_rtt_ms,
        if (res.h2_edge_ok) "ok" else "fail",
        res.h2_edge_rtt_ms,
    });

    if (res.quic_edge_ok and !res.h2_edge_ok) {
        res.chosen = .quic;
        std.log.info("Selected QUIC (HTTP/2 unreachable on edge:7844)", .{});
        return res;
    }
    if (res.h2_edge_ok and !res.quic_edge_ok) {
        res.chosen = .http2;
        std.log.info("Selected HTTP/2 (QUIC/UDP unreachable on edge:7844)", .{});
        return res;
    }
    if (!res.quic_edge_ok and !res.h2_edge_ok) {
        res.chosen = .http2;
        std.log.warn("Neither QUIC nor HTTP/2 probe succeeded on edge:7844; defaulting to HTTP/2", .{});
        return res;
    }

    // Step 2: Throughput race against cdnjs.cloudflare.com:443 splitting remaining budget 50/50.
    const cf_addrs = dns.resolveHost(allocator, BENCH_HOST, 443) catch {
        res.chosen = if (res.quic_edge_rtt_ms <= res.h2_edge_rtt_ms) .quic else .http2;
        std.log.info("{s} unreachable; selected {s} by lower edge RTT", .{ BENCH_HOST, @tagName(res.chosen) });
        return res;
    };
    defer allocator.free(cf_addrs);

    const now1 = net_os.nowNs();
    const rem_ns = if (deadline_ns > now1) deadline_ns - now1 else 2 * std.time.ns_per_s;
    const half_ns = @max(rem_ns / 2, 1 * std.time.ns_per_s);

    const q_res = benchQuicH3(cf_addrs[0], quic_ctx_h3, half_ns);
    res.quic_bytes = q_res.bytes;
    res.quic_mbps = q_res.mbps;
    res.quic_rtt_ms = if (q_res.rtt_ms > 0) q_res.rtt_ms else res.quic_edge_rtt_ms;

    if (!net_os.shutdown_requested.load(.acquire)) {
        const now2 = net_os.nowNs();
        const h2_budget = if (deadline_ns > now2) @max(deadline_ns - now2, 1 * std.time.ns_per_s) else half_ns;
        const h_res = benchH2(cf_addrs[0], h2_ctx_bench, h2_budget);
        res.h2_bytes = h_res.bytes;
        res.h2_mbps = h_res.mbps;
        res.h2_rtt_ms = if (h_res.rtt_ms > 0) h_res.rtt_ms else res.h2_edge_rtt_ms;
    }

    if (res.quic_mbps > res.h2_mbps) {
        res.chosen = .quic;
    } else if (res.h2_mbps > res.quic_mbps) {
        res.chosen = .http2;
    } else {
        res.chosen = if (res.quic_edge_rtt_ms <= res.h2_edge_rtt_ms) .quic else .http2;
    }

    std.log.info("Benchmark results:", .{});
    std.log.info("  QUIC   (ngtcp2+wolfSSL): {d:.2} Mbps ({d} bytes), RTT {d:.1} ms", .{ res.quic_mbps, res.quic_bytes, res.quic_rtt_ms });
    std.log.info("  HTTP/2 (nghttp2+wolfSSL): {d:.2} Mbps ({d} bytes), RTT {d:.1} ms", .{ res.h2_mbps, res.h2_bytes, res.h2_rtt_ms });
    std.log.info("Selected protocol: {s}", .{if (res.chosen == .quic) "QUIC" else "HTTP/2"});
    return res;
}

fn probeQuicEdge(edge_addr: std.net.Address, sni: [:0]const u8, ctx: *c.cf_tls_ctx, timeout_ms: u32) struct { ok: bool, rtt_ms: f64 } {
    const udp = net_os.openConnectedUdp(edge_addr) catch return .{ .ok = false, .rtt_ms = 0 };
    defer net_os.closeSocket(udp.fd);

    var lbuf: [128]u8 = undefined;
    var rbuf: [128]u8 = undefined;
    const llen = encodeSockaddr(udp.local, &lbuf);
    const rlen = encodeSockaddr(edge_addr, &rbuf);

    const t0 = net_os.nowNs();
    const deadline = t0 + @as(u64, timeout_ms) * std.time.ns_per_ms;

    const q = c.cf_quic_client_new(ctx, &lbuf, llen, &rbuf, rlen, sni.ptr, ALPN_ARGOTUNNEL.ptr, ALPN_ARGOTUNNEL.len, t0, null, null) orelse
        return .{ .ok = false, .rtt_ms = 0 };
    defer c.cf_quic_free(q);

    var pkt: [1500]u8 = undefined;
    while (net_os.nowNs() < deadline and !net_os.shutdown_requested.load(.acquire)) {
        const now = net_os.nowNs();
        while (true) {
            const wn = c.cf_quic_write_pkt(q, &pkt, pkt.len, now);
            if (wn <= 0) break;
            net_os.sendUdp(udp.fd, pkt[0..@intCast(wn)]) catch break;
        }
        if (c.cf_quic_is_handshake_completed(q) != 0) {
            const rtt_ns = c.cf_quic_get_rtt_ns(q);
            const hs_ns = net_os.nowNs() - t0;
            const cn = c.cf_quic_write_close(q, 0, &pkt, pkt.len, net_os.nowNs());
            if (cn > 0) net_os.sendUdp(udp.fd, pkt[0..@intCast(cn)]) catch {};
            const used_ns = if (rtt_ns > 0) rtt_ns else hs_ns;
            return .{ .ok = true, .rtt_ms = @as(f64, @floatFromInt(used_ns)) / 1_000_000.0 };
        }
        if (c.cf_quic_is_draining_or_closing(q) != 0) break;

        var wait_ms: i32 = 20;
        const exp = c.cf_quic_get_expiry(q);
        if (exp > now) {
            const diff_ms = (exp - now) / std.time.ns_per_ms;
            wait_ms = @intCast(@min(@max(diff_ms, 1), 50));
        }
        var pfd = [1]net_os.PollFd{.{ .fd = udp.fd, .events = net_os.POLLIN, .revents = 0 }};
        const ready = net_os.poll(&pfd, wait_ms) catch break;
        const rnow = net_os.nowNs();
        if (ready > 0) {
            while (true) {
                const rn = net_os.recvUdp(udp.fd, &pkt) catch break;
                if (rn == 0) break;
                _ = c.cf_quic_read_pkt(q, &lbuf, llen, &rbuf, rlen, pkt[0..rn].ptr, rn, rnow);
            }
        }
        if (rnow >= c.cf_quic_get_expiry(q)) {
            if (c.cf_quic_handle_expiry(q, rnow) != 0) break;
        }
    }
    return .{ .ok = false, .rtt_ms = 0 };
}

fn probeH2Edge(edge_addr: std.net.Address, sni: [:0]const u8, ctx: *c.cf_tls_ctx, timeout_ms: u32) struct { ok: bool, rtt_ms: f64 } {
    const t0 = net_os.nowNs();
    const deadline = t0 + @as(u64, timeout_ms) * std.time.ns_per_ms;
    const fd = net_os.connectWithTimeout(edge_addr, @intCast(timeout_ms)) catch return .{ .ok = false, .rtt_ms = 0 };
    defer net_os.closeSocket(fd);

    const tls = c.cf_tls_new(ctx, net_os.fdToCInt(fd), sni.ptr) orelse return .{ .ok = false, .rtt_ms = 0 };
    defer c.cf_tls_free(tls);
    defer c.cf_tls_shutdown(tls);

    while (net_os.nowNs() < deadline and !net_os.shutdown_requested.load(.acquire)) {
        var want: c_int = 0;
        const rc = c.cf_tls_handshake(tls, &want);
        if (rc == 1) {
            const elapsed_ms = @as(f64, @floatFromInt(net_os.nowNs() - t0)) / 1_000_000.0;
            return .{ .ok = true, .rtt_ms = elapsed_ms };
        }
        if (rc < 0) return .{ .ok = false, .rtt_ms = 0 };
        var pfd = [1]net_os.PollFd{.{
            .fd = fd,
            .events = if (want == 2) net_os.POLLOUT else net_os.POLLIN,
            .revents = 0,
        }};
        _ = net_os.poll(&pfd, 30) catch break;
    }
    return .{ .ok = false, .rtt_ms = 0 };
}

// === HTTP/3 Download Benchmark (ngtcp2 + wolfSSL) ===

const H3FrameState = struct {
    mode: enum { frame_type, frame_len, payload } = .frame_type,
    varint_buf: [8]u8 = undefined,
    varint_len: usize = 0,
    varint_need: usize = 0,
    cur_type: u64 = 0,
    cur_rem: u64 = 0,
};

const H3BenchCtx = struct {
    q: ?*c.cf_quic = null,
    handshake_done: bool = false,
    uni_sent: bool = false,
    active_stream_closed: bool = true,
    active_stream_id: i64 = -1,
    req_sent_ns: u64 = 0,
    data_bytes: u64 = 0,
    frame_state: H3FrameState = .{},
};

fn feedH3Data(ctx: *H3BenchCtx, data: []const u8) void {
    var i: usize = 0;
    const st = &ctx.frame_state;
    while (i < data.len) {
        switch (st.mode) {
            .frame_type, .frame_len => {
                if (st.varint_len == 0) {
                    const first = data[i];
                    st.varint_need = @as(usize, 1) << @intCast(first >> 6);
                }
                st.varint_buf[st.varint_len] = data[i];
                st.varint_len += 1;
                i += 1;
                if (st.varint_len == st.varint_need) {
                    var v: u64 = st.varint_buf[0] & 0x3f;
                    var j: usize = 1;
                    while (j < st.varint_need) : (j += 1) {
                        v = (v << 8) | st.varint_buf[j];
                    }
                    st.varint_len = 0;
                    if (st.mode == .frame_type) {
                        st.cur_type = v;
                        st.mode = .frame_len;
                    } else {
                        st.cur_rem = v;
                        st.mode = if (v == 0) .frame_type else .payload;
                    }
                }
            },
            .payload => {
                const take: usize = @intCast(@min(st.cur_rem, data.len - i));
                if (st.cur_type == 0) { // HTTP/3 DATA frame
                    ctx.data_bytes += take;
                }
                st.cur_rem -= take;
                i += take;
                if (st.cur_rem == 0) st.mode = .frame_type;
            },
        }
    }
}

fn h3OnRecvStreamData(ud: ?*anyopaque, stream_id: i64, flags: u32, data: [*c]const u8, datalen: usize) callconv(.C) void {
    const ctx: *H3BenchCtx = @ptrCast(@alignCast(ud.?));
    if (datalen > 0) {
        if (stream_id == ctx.active_stream_id) {
            feedH3Data(ctx, data[0..datalen]);
        }
        if (ctx.q) |q| {
            c.cf_quic_extend_stream_offset(q, stream_id, datalen);
            c.cf_quic_extend_conn_offset(q, datalen);
        }
    }
    if ((flags & 1) != 0 and stream_id == ctx.active_stream_id) {
        ctx.active_stream_closed = true;
    }
}

fn h3OnStreamClose(ud: ?*anyopaque, stream_id: i64, _: u64) callconv(.C) void {
    const ctx: *H3BenchCtx = @ptrCast(@alignCast(ud.?));
    if (stream_id == ctx.active_stream_id) {
        ctx.active_stream_closed = true;
    }
}

fn h3OnHandshakeCompleted(ud: ?*anyopaque) callconv(.C) void {
    const ctx: *H3BenchCtx = @ptrCast(@alignCast(ud.?));
    ctx.handshake_done = true;
}

fn buildH3GetRequest(out: *[128]u8) []const u8 {
    // QPACK prefix (0x00, 0x00) + :method GET (0xd1) + :scheme https (0xd7)
    // + :authority speed.cloudflare.com (0x50, len, bytes) + :path /__down?bytes=50000000 (0x51, len, bytes)
    var pos: usize = 2; // reserve frame type (0x01) + length
    out[pos] = 0x00;
    pos += 1;
    out[pos] = 0x00;
    pos += 1;
    out[pos] = 0xd1; // :method GET (static 17)
    pos += 1;
    out[pos] = 0xd7; // :scheme https (static 23)
    pos += 1;
    out[pos] = 0x50; // :authority literal (static 0)
    pos += 1;
    out[pos] = @intCast(BENCH_HOST.len);
    pos += 1;
    @memcpy(out[pos .. pos + BENCH_HOST.len], BENCH_HOST);
    pos += BENCH_HOST.len;
    out[pos] = 0x51; // :path literal (static 1)
    pos += 1;
    out[pos] = @intCast(BENCH_PATH.len);
    pos += 1;
    @memcpy(out[pos .. pos + BENCH_PATH.len], BENCH_PATH);
    pos += BENCH_PATH.len;

    const payload_len = pos - 2;
    out[0] = 0x01; // HEADERS frame
    out[1] = @intCast(payload_len);
    return out[0..pos];
}

fn benchQuicH3(addr: std.net.Address, ctx: *c.cf_tls_ctx, budget_ns: u64) struct { bytes: u64, mbps: f64, rtt_ms: f64 } {
    const udp = net_os.openConnectedUdp(addr) catch return .{ .bytes = 0, .mbps = 0, .rtt_ms = 0 };
    defer net_os.closeSocket(udp.fd);

    var lbuf: [128]u8 = undefined;
    var rbuf: [128]u8 = undefined;
    const llen = encodeSockaddr(udp.local, &lbuf);
    const rlen = encodeSockaddr(addr, &rbuf);

    var bctx = H3BenchCtx{};
    const cbs = c.cf_quic_callbacks{
        .on_recv_stream_data = h3OnRecvStreamData,
        .on_stream_close = h3OnStreamClose,
        .on_stream_open = null,
        .on_handshake_completed = h3OnHandshakeCompleted,
        .on_acked_stream_data_offset = null,
    };

    const start_ns = net_os.nowNs();
    const deadline = start_ns + budget_ns;
    const q = c.cf_quic_client_new(ctx, &lbuf, llen, &rbuf, rlen, BENCH_HOST, ALPN_H3.ptr, ALPN_H3.len, start_ns, &cbs, &bctx) orelse
        return .{ .bytes = 0, .mbps = 0, .rtt_ms = 0 };
    defer c.cf_quic_free(q);
    bctx.q = q;

    var pkt: [1500]u8 = undefined;
    var h3_req_buf: [128]u8 = undefined;
    const h3_req = buildH3GetRequest(&h3_req_buf);
    const h3_ctrl = [_]u8{ 0x00, 0x04, 0x00 }; // Uni Control Stream + empty SETTINGS frame

    while (net_os.nowNs() < deadline and !net_os.shutdown_requested.load(.acquire)) {
        const now = net_os.nowNs();

        if (bctx.handshake_done and !bctx.uni_sent) {
            var uid: i64 = 0;
            if (c.cf_quic_open_uni_stream(q, &uid) == 0) {
                var consumed: u64 = 0;
                const wn = c.cf_quic_write_stream(q, uid, 0, &h3_ctrl, h3_ctrl.len, &consumed, &pkt, pkt.len, now);
                if (wn > 0) net_os.sendUdp(udp.fd, pkt[0..@intCast(wn)]) catch {};
                if (consumed == h3_ctrl.len) bctx.uni_sent = true;
            }
        }
        if (bctx.handshake_done and bctx.uni_sent and bctx.active_stream_closed) {
            var bid: i64 = 0;
            if (c.cf_quic_open_bidi_stream(q, &bid) == 0) {
                var consumed: u64 = 0;
                const wn = c.cf_quic_write_stream(q, bid, 2, h3_req.ptr, h3_req.len, &consumed, &pkt, pkt.len, now);
                if (wn > 0) net_os.sendUdp(udp.fd, pkt[0..@intCast(wn)]) catch {};
                if (consumed == h3_req.len) {
                    bctx.active_stream_id = bid;
                    bctx.active_stream_closed = false;
                    bctx.frame_state = .{};
                    if (bctx.req_sent_ns == 0) bctx.req_sent_ns = now;
                }
            }
        }

        while (true) {
            const wn = c.cf_quic_write_pkt(q, &pkt, pkt.len, now);
            if (wn <= 0) break;
            net_os.sendUdp(udp.fd, pkt[0..@intCast(wn)]) catch break;
        }
        if (c.cf_quic_is_draining_or_closing(q) != 0) break;

        var wait_ms: i32 = 20;
        const exp = c.cf_quic_get_expiry(q);
        if (exp > now) {
            const diff_ms = (exp - now) / std.time.ns_per_ms;
            wait_ms = @intCast(@min(@max(diff_ms, 1), 25));
        }
        var pfd = [1]net_os.PollFd{.{ .fd = udp.fd, .events = net_os.POLLIN, .revents = 0 }};
        const ready = net_os.poll(&pfd, wait_ms) catch break;
        const rnow = net_os.nowNs();
        if (ready > 0) {
            while (true) {
                const rn = net_os.recvUdp(udp.fd, &pkt) catch break;
                if (rn == 0) break;
                _ = c.cf_quic_read_pkt(q, &lbuf, llen, &rbuf, rlen, pkt[0..rn].ptr, rn, rnow);
            }
        }
        if (rnow >= c.cf_quic_get_expiry(q)) {
            if (c.cf_quic_handle_expiry(q, rnow) != 0) break;
        }
    }

    const end_ns = net_os.nowNs();
    const rtt_ms = @as(f64, @floatFromInt(c.cf_quic_get_rtt_ns(q))) / 1_000_000.0;
    const cn = c.cf_quic_write_close(q, 0, &pkt, pkt.len, end_ns);
    if (cn > 0) net_os.sendUdp(udp.fd, pkt[0..@intCast(cn)]) catch {};

    const dur_ns = if (bctx.req_sent_ns > 0 and end_ns > bctx.req_sent_ns) end_ns - bctx.req_sent_ns else 1;
    const mbps = (@as(f64, @floatFromInt(bctx.data_bytes)) * 8.0) / (@as(f64, @floatFromInt(dur_ns)) / 1e3);
    return .{ .bytes = bctx.data_bytes, .mbps = mbps, .rtt_ms = rtt_ms };
}

// === HTTP/2 Download Benchmark (nghttp2 + wolfSSL) ===

const H2BenchCtx = struct {
    data_bytes: u64 = 0,
    active_stream_closed: bool = true,
    ping_sent_ns: u64 = 0,
    rtt_ms: f64 = 0,
};

fn h2BenchDataChunk(ud: ?*anyopaque, _: i32, _: [*c]const u8, len: usize) callconv(.C) c_int {
    const ctx: *H2BenchCtx = @ptrCast(@alignCast(ud.?));
    ctx.data_bytes += len;
    return 0;
}

fn h2BenchStreamClose(ud: ?*anyopaque, _: i32, _: u32) callconv(.C) c_int {
    const ctx: *H2BenchCtx = @ptrCast(@alignCast(ud.?));
    ctx.active_stream_closed = true;
    return 0;
}

fn h2BenchPingAck(ud: ?*anyopaque, _: [*c]const u8) callconv(.C) c_int {
    const ctx: *H2BenchCtx = @ptrCast(@alignCast(ud.?));
    if (ctx.ping_sent_ns > 0 and ctx.rtt_ms == 0) {
        const dt = net_os.nowNs() - ctx.ping_sent_ns;
        ctx.rtt_ms = @as(f64, @floatFromInt(dt)) / 1_000_000.0;
    }
    return 0;
}

const BenchStats = struct { bytes: u64, mbps: f64, rtt_ms: f64 };

fn benchH2(addr: std.net.Address, ctx: *c.cf_tls_ctx, budget_ns: u64) BenchStats {
    const start_ns = net_os.nowNs();
    const deadline = start_ns + budget_ns;
    const fd = net_os.connectWithTimeout(addr, 3000) catch return .{ .bytes = 0, .mbps = 0, .rtt_ms = 0 };
    defer net_os.closeSocket(fd);

    const tls = c.cf_tls_new(ctx, net_os.fdToCInt(fd), BENCH_HOST) orelse return .{ .bytes = 0, .mbps = 0, .rtt_ms = 0 };
    defer c.cf_tls_free(tls);
    defer c.cf_tls_shutdown(tls);

    // Non-blocking TLS handshake.
    var hs_ok = false;
    while (net_os.nowNs() < deadline and !net_os.shutdown_requested.load(.acquire)) {
        var want: c_int = 0;
        const rc = c.cf_tls_handshake(tls, &want);
        if (rc == 1) {
            hs_ok = true;
            break;
        }
        if (rc < 0) return .{ .bytes = 0, .mbps = 0, .rtt_ms = 0 };
        var pfd = [1]net_os.PollFd{.{ .fd = fd, .events = if (want == 2) net_os.POLLOUT else net_os.POLLIN, .revents = 0 }};
        _ = net_os.poll(&pfd, 30) catch return .{ .bytes = 0, .mbps = 0, .rtt_ms = 0 };
    }
    if (!hs_ok) return .{ .bytes = 0, .mbps = 0, .rtt_ms = 0 };

    var bctx = H2BenchCtx{};
    const cbs = c.cf_h2_callbacks{
        .on_begin_headers = null,
        .on_header = null,
        .on_headers_done = null,
        .on_data_chunk = h2BenchDataChunk,
        .on_end_stream = null,
        .on_stream_close = h2BenchStreamClose,
        .on_ping_ack = h2BenchPingAck,
        .on_read_response = null,
    };
    const h2 = c.cf_h2_client_new(&cbs, &bctx) orelse return .{ .bytes = 0, .mbps = 0, .rtt_ms = 0 };
    defer c.cf_h2_free(h2);

    _ = c.cf_h2_send_client_settings(h2);
    const opaque_ping = [_]u8{ 'c', 'f', 'z', 'i', 'g', 'p', 'n', 'g' };
    bctx.ping_sent_ns = net_os.nowNs();
    _ = c.cf_h2_submit_ping(h2, &opaque_ping);

    const nva = [_]c.cf_h2_nv{
        .{ .name = ":method", .namelen = 7, .value = "GET", .valuelen = 3 },
        .{ .name = ":scheme", .namelen = 7, .value = "https", .valuelen = 5 },
        .{ .name = ":authority", .namelen = 10, .value = BENCH_HOST, .valuelen = BENCH_HOST.len },
        .{ .name = ":path", .namelen = 5, .value = BENCH_PATH, .valuelen = BENCH_PATH.len },
        .{ .name = "user-agent", .namelen = 10, .value = "cloudflared-zig", .valuelen = 15 },
    };

    const req_start_ns = net_os.nowNs();
    var rbuf: [32768]u8 = undefined;
    var pending_out: []const u8 = &.{};

    while (net_os.nowNs() < deadline and !net_os.shutdown_requested.load(.acquire)) {
        if (bctx.active_stream_closed) {
            if (c.cf_h2_submit_request(h2, &nva, nva.len) > 0) {
                bctx.active_stream_closed = false;
            }
        }

        // Flush outbound HTTP/2 frames.
        while (true) {
            if (pending_out.len == 0) {
                var out_ptr: [*c]const u8 = null;
                const n = c.cf_h2_mem_send(h2, &out_ptr);
                if (n <= 0) break;
                pending_out = out_ptr[0..@intCast(n)];
            }
            const wn = c.cf_tls_write(tls, pending_out.ptr, pending_out.len);
            if (wn > 0) {
                pending_out = pending_out[@intCast(wn)..];
                continue;
            }
            if (wn == -2 or wn == -3) break;
            return finalizeH2(bctx, req_start_ns);
        }

        const want_w = pending_out.len > 0 or c.cf_h2_want_write(h2) != 0;
        if (c.cf_tls_pending(tls) == 0) {
            var pfd = [1]net_os.PollFd{.{
                .fd = fd,
                .events = net_os.POLLIN | (if (want_w) net_os.POLLOUT else 0),
                .revents = 0,
            }};
            _ = net_os.poll(&pfd, 25) catch break;
        }

        while (true) {
            const rn = c.cf_tls_read(tls, &rbuf, rbuf.len);
            if (rn > 0) {
                if (c.cf_h2_mem_recv(h2, &rbuf, @intCast(rn)) < 0) return finalizeH2(bctx, req_start_ns);
                continue;
            }
            if (rn == -2 or rn == -3) break;
            return finalizeH2(bctx, req_start_ns);
        }
    }

    return finalizeH2(bctx, req_start_ns);
}

fn finalizeH2(bctx: H2BenchCtx, req_start_ns: u64) BenchStats {
    const end_ns = net_os.nowNs();
    const dur_ns = if (end_ns > req_start_ns) end_ns - req_start_ns else 1;
    const mbps = (@as(f64, @floatFromInt(bctx.data_bytes)) * 8.0) / (@as(f64, @floatFromInt(dur_ns)) / 1e3);
    return .{ .bytes = bctx.data_bytes, .mbps = mbps, .rtt_ms = bctx.rtt_ms };
}

// === Real-Path Tunnel Benchmark via Built-in Loopback HTTP Server ===

pub const RealPathBenchConfig = struct {
    allocator: std.mem.Allocator,
    edge_addrs: []const std.net.Address,
    quic_sni: [:0]const u8,
    h2_sni: [:0]const u8,
    quic_ctx_edge: *c.cf_tls_ctx,
    quic_ctx_h3: *c.cf_tls_ctx,
    h2_ctx_edge: *c.cf_tls_ctx,
    h2_ctx_bench: *c.cf_tls_ctx,
    client_tls_ctx: *c.cf_tls_ctx,
    origin_tls_verify: *c.cf_tls_ctx,
    origin_tls_insecure: *c.cf_tls_ctx,
    creds: *const config.TunnelCreds,
    ingress: *config.IngressStore,
    local_ingress_json: []const u8,
    public_host_hint: ?[]const u8,
    is_quick_tunnel: bool,
    total_seconds: u32,
    client_connect_override: ?std.net.Address = null,
    skip_fallback: bool = false,
    skip_quic: bool = false,
};

fn makeRandomNonceHex(out: *[16]u8) []const u8 {
    var raw: [8]u8 = undefined;
    _ = c.cf_rand_bytes(&raw, raw.len);
    const hex_chars = "0123456789abcdef";
    for (raw, 0..) |b, i| {
        out[i * 2] = hex_chars[b >> 4];
        out[i * 2 + 1] = hex_chars[b & 0x0f];
    }
    return out[0..16];
}

const QuicThreadCtx = struct {
    params: quic_tunnel.TunnelParams,
    done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
};

fn quicThreadMain(ctx: *QuicThreadCtx) void {
    _ = quic_tunnel.runOnce(&ctx.params);
    ctx.done.store(true, .release);
}

const H2ThreadCtx = struct {
    params: h2_tunnel.TunnelParams,
    done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
};

fn h2ThreadMain(ctx: *H2ThreadCtx) void {
    _ = h2_tunnel.runOnce(&ctx.params);
    ctx.done.store(true, .release);
}

fn waitForRegistered(reg: *std.atomic.Value(bool), done: *std.atomic.Value(bool), timeout_ms: u64) bool {
    const deadline = net_os.nowNs() + timeout_ms * std.time.ns_per_ms;
    while (net_os.nowNs() < deadline and !net_os.shutdown_requested.load(.acquire)) {
        if (reg.load(.acquire)) return true;
        if (done.load(.acquire)) return false;
        std.Thread.sleep(25 * std.time.ns_per_ms);
    }
    return reg.load(.acquire);
}

fn resolveBenchTarget(
    allocator: std.mem.Allocator,
    client_tls_ctx: *c.cf_tls_ctx,
    host: []const u8,
    is_quick: bool,
    override: ?std.net.Address,
) ?[]std.net.Address {
    if (override) |ov| {
        const one = allocator.alloc(std.net.Address, 1) catch return null;
        one[0] = ov;
        return one;
    }
    if (is_quick) {
        const deadline = net_os.nowNs() + 8 * std.time.ns_per_s;
        while (net_os.nowNs() < deadline and !net_os.shutdown_requested.load(.acquire)) {
            if (dns.resolveAWithDoT(allocator, client_tls_ctx, host, 443)) |addrs| {
                if (addrs.len > 0) return addrs;
                allocator.free(addrs);
            } else |_| {}
            std.Thread.sleep(500 * std.time.ns_per_ms);
        }
        if (dns.resolveHost(allocator, host, 443)) |addrs| {
            if (addrs.len > 0) return addrs;
            allocator.free(addrs);
        } else |_| {}
        return null;
    }
    if (dns.resolveHost(allocator, host, 443)) |addrs| {
        if (addrs.len > 0) return addrs;
        allocator.free(addrs);
    } else |_| {}
    if (dns.resolveAWithDoT(allocator, client_tls_ctx, host, 443)) |addrs| {
        if (addrs.len > 0) return addrs;
        allocator.free(addrs);
    } else |_| {}
    return null;
}

const RealPathMeasure = struct {
    bytes: u64 = 0,
    mbps: f64 = 0,
    rtt_ms: f64 = 0,
    blocked: bool = false,
    err_buf: [160]u8 = undefined,
    err_len: usize = 0,

    fn setErr(self: *RealPathMeasure, msg: []const u8) void {
        const n = @min(msg.len, self.err_buf.len);
        if (n > 0) @memcpy(self.err_buf[0..n], msg[0..n]);
        self.err_len = n;
    }

    fn errSlice(self: *const RealPathMeasure) []const u8 {
        if (self.err_len == 0) return "no response";
        return self.err_buf[0..self.err_len];
    }
};

const SingleGetOutcome = enum { ok, retryable, blocked };

const SingleGetResult = struct {
    outcome: SingleGetOutcome,
    body_bytes: u64 = 0,
    ttfb_ms: f64 = 0,
    err_buf: [160]u8 = undefined,
    err_len: usize = 0,

    fn errSlice(self: *const SingleGetResult) []const u8 {
        if (self.err_len == 0) return "";
        return self.err_buf[0..self.err_len];
    }
};

fn makeGetErr(outcome: SingleGetOutcome, ttfb_ms: f64, comptime fmt: []const u8, args: anytype) SingleGetResult {
    var r = SingleGetResult{ .outcome = outcome, .ttfb_ms = ttfb_ms };
    const s = std.fmt.bufPrint(&r.err_buf, fmt, args) catch "";
    r.err_len = s.len;
    return r;
}

fn headerEqualsValue(head: []const u8, header_name: []const u8, expected: []const u8) bool {
    var it = std.mem.splitSequence(u8, head, "\r\n");
    _ = it.next(); // status line
    while (it.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, header_name)) {
            return std.mem.eql(u8, val, expected);
        }
    }
    return false;
}

fn headerContains(head: []const u8, header_name: []const u8, needle: []const u8) bool {
    var it = std.mem.splitSequence(u8, head, "\r\n");
    _ = it.next();
    while (it.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, header_name)) {
            return std.ascii.indexOfIgnoreCase(val, needle) != null;
        }
    }
    return false;
}

fn parseContentLength(head: []const u8) ?u64 {
    var it = std.mem.splitSequence(u8, head, "\r\n");
    _ = it.next();
    while (it.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            return std.fmt.parseInt(u64, val, 10) catch null;
        }
    }
    return null;
}

fn tlsReadWithDeadline(tls: *c.cf_tls_conn, fd: net_os.Socket, buf: []u8, deadline_ns: u64) i32 {
    while (net_os.nowNs() < deadline_ns and !net_os.shutdown_requested.load(.acquire)) {
        const n = c.cf_tls_read(tls, buf.ptr, buf.len);
        if (n > 0 or n == 0) return n;
        if (n == -2 or n == -3) {
            var pfd = [1]net_os.PollFd{.{
                .fd = fd,
                .events = if (n == -3) net_os.POLLOUT else net_os.POLLIN,
                .revents = 0,
            }};
            _ = net_os.poll(&pfd, 30) catch return -1;
            continue;
        }
        return n;
    }
    return -4; // deadline exceeded
}

fn doVerifiedBenchGet(
    allocator: std.mem.Allocator,
    tls_ctx: *c.cf_tls_ctx,
    addr: std.net.Address,
    host: []const u8,
    nonce: []const u8,
    req_bytes: u64,
    deadline_ns: u64,
) SingleGetResult {
    const t0 = net_os.nowNs();
    const sni_z = allocator.dupeZ(u8, host) catch return makeGetErr(.retryable, 0, "OOM", .{});
    defer allocator.free(sni_z);

    const fd = net_os.connectWithTimeout(addr, 3000) catch |err| {
        return makeGetErr(.retryable, 0, "TCP connect failed: {any}", .{err});
    };
    defer net_os.closeSocket(fd);

    const tls = c.cf_tls_new(tls_ctx, net_os.fdToCInt(fd), sni_z.ptr) orelse
        return makeGetErr(.retryable, 0, "TLS init failed", .{});
    defer c.cf_tls_free(tls);
    defer c.cf_tls_shutdown(tls);

    var hs_ok = false;
    while (net_os.nowNs() < deadline_ns and !net_os.shutdown_requested.load(.acquire)) {
        var want: c_int = 0;
        const rc = c.cf_tls_handshake(tls, &want);
        if (rc == 1) {
            hs_ok = true;
            break;
        }
        if (rc < 0) {
            var ebuf: [128]u8 = undefined;
            c.cf_tls_error_string(c.cf_tls_last_error(tls), &ebuf, ebuf.len);
            return makeGetErr(.retryable, 0, "TLS handshake failed: {s}", .{std.mem.sliceTo(&ebuf, 0)});
        }
        var pfd = [1]net_os.PollFd{.{
            .fd = fd,
            .events = if (want == 2) net_os.POLLOUT else net_os.POLLIN,
            .revents = 0,
        }};
        _ = net_os.poll(&pfd, 30) catch return makeGetErr(.retryable, 0, "TLS handshake poll failed", .{});
    }
    if (!hs_ok) return makeGetErr(.retryable, 0, "TLS handshake timed out", .{});

    var req_buf: [512]u8 = undefined;
    const req = std.fmt.bufPrint(
        &req_buf,
        "GET {s}{s}?bytes={d} HTTP/1.1\r\nHost: {s}\r\nUser-Agent: cloudflared-zig-bench\r\nConnection: close\r\n\r\n",
        .{ bench_server.BENCH_PATH_PREFIX, nonce, req_bytes, host },
    ) catch return makeGetErr(.blocked, 0, "request buffer overflow", .{});

    var off: usize = 0;
    while (off < req.len and net_os.nowNs() < deadline_ns and !net_os.shutdown_requested.load(.acquire)) {
        const wn = c.cf_tls_write(tls, req[off..].ptr, req.len - off);
        if (wn > 0) {
            off += @intCast(wn);
            continue;
        }
        if (wn == -2 or wn == -3) {
            var pfd = [1]net_os.PollFd{.{
                .fd = fd,
                .events = if (wn == -3) net_os.POLLOUT else net_os.POLLIN,
                .revents = 0,
            }};
            _ = net_os.poll(&pfd, 30) catch return makeGetErr(.retryable, 0, "TLS write failed", .{});
            continue;
        }
        return makeGetErr(.retryable, 0, "TLS write failed", .{});
    }
    if (off < req.len) return makeGetErr(.retryable, 0, "TLS write failed", .{});

    var head_buf = std.ArrayList(u8).init(allocator);
    defer head_buf.deinit();
    var rtmp: [65536]u8 = undefined;
    var sep_opt: ?usize = null;
    var first_byte_ns: u64 = 0;

    while (head_buf.items.len < 64 * 1024) {
        const rn = tlsReadWithDeadline(tls, fd, rtmp[0..4096], deadline_ns);
        if (rn > 0) {
            if (first_byte_ns == 0) first_byte_ns = net_os.nowNs();
            head_buf.appendSlice(rtmp[0..@intCast(rn)]) catch
                return makeGetErr(.retryable, 0, "response header read failed/timed out", .{});
            if (std.mem.indexOf(u8, head_buf.items, "\r\n\r\n")) |p| {
                sep_opt = p;
                break;
            }
            continue;
        }
        if (rn == -1 and head_buf.items.len > 0) break;
        return makeGetErr(.retryable, 0, "response header read failed/timed out", .{});
    }
    const sep = sep_opt orelse return makeGetErr(.retryable, 0, "response header read failed/timed out", .{});
    const head = head_buf.items[0..sep];
    const leftover = head_buf.items[sep + 4 ..];
    const ttfb_ms = @as(f64, @floatFromInt(if (first_byte_ns > t0) first_byte_ns - t0 else 0)) / 1_000_000.0;

    const sline_end = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const sline = head[0..sline_end];
    const sp1 = std.mem.indexOfScalar(u8, sline, ' ') orelse
        return makeGetErr(.blocked, ttfb_ms, "malformed HTTP status line", .{});
    const after_sp = std.mem.trimLeft(u8, sline[sp1 + 1 ..], " ");
    const sp2 = std.mem.indexOfScalar(u8, after_sp, ' ') orelse after_sp.len;
    const status = std.fmt.parseInt(u16, after_sp[0..sp2], 10) catch
        return makeGetErr(.blocked, ttfb_ms, "invalid HTTP status code", .{});

    if (status == 502 or status == 503 or status == 521 or status == 522 or status == 530) {
        return makeGetErr(.retryable, ttfb_ms, "HTTP {d}", .{status});
    }
    if (status != 200) {
        return makeGetErr(.blocked, ttfb_ms, "HTTP {d}", .{status});
    }
    if (!headerEqualsValue(head, "x-cfzig-bench", nonce)) {
        return makeGetErr(.blocked, ttfb_ms, "HTTP 200 missing matching X-Cfzig-Bench header", .{});
    }

    const is_chunked = headerContains(head, "transfer-encoding", "chunked");
    const cl_opt = parseContentLength(head);
    var body_bytes: u64 = 0;

    if (is_chunked) {
        var cbuf = std.ArrayList(u8).init(allocator);
        defer cbuf.deinit();
        cbuf.appendSlice(leftover) catch return .{ .outcome = .ok, .body_bytes = 0, .ttfb_ms = ttfb_ms };
        var pos: usize = 0;
        while (net_os.nowNs() < deadline_ns and !net_os.shutdown_requested.load(.acquire)) {
            const le = while (true) {
                if (std.mem.indexOfPos(u8, cbuf.items, pos, "\r\n")) |p| break p;
                const rn = tlsReadWithDeadline(tls, fd, &rtmp, deadline_ns);
                if (rn <= 0) return .{ .outcome = .ok, .body_bytes = body_bytes, .ttfb_ms = ttfb_ms };
                cbuf.appendSlice(rtmp[0..@intCast(rn)]) catch return .{ .outcome = .ok, .body_bytes = body_bytes, .ttfb_ms = ttfb_ms };
            };
            const sz_line = std.mem.trim(u8, cbuf.items[pos..le], " \t");
            const semi = std.mem.indexOfScalar(u8, sz_line, ';') orelse sz_line.len;
            const sz = std.fmt.parseInt(u64, sz_line[0..semi], 16) catch break;
            pos = le + 2;
            if (sz == 0) break;
            var rem = sz;
            while (rem > 0 and net_os.nowNs() < deadline_ns and !net_os.shutdown_requested.load(.acquire)) {
                const avail = cbuf.items.len - pos;
                if (avail > 0) {
                    const take: usize = @intCast(@min(rem, avail));
                    body_bytes += take;
                    pos += take;
                    rem -= take;
                    continue;
                }
                cbuf.clearRetainingCapacity();
                pos = 0;
                const rn = tlsReadWithDeadline(tls, fd, &rtmp, deadline_ns);
                if (rn <= 0) return .{ .outcome = .ok, .body_bytes = body_bytes, .ttfb_ms = ttfb_ms };
                cbuf.appendSlice(rtmp[0..@intCast(rn)]) catch return .{ .outcome = .ok, .body_bytes = body_bytes, .ttfb_ms = ttfb_ms };
            }
            while (cbuf.items.len - pos < 2) {
                const rn = tlsReadWithDeadline(tls, fd, &rtmp, deadline_ns);
                if (rn <= 0) return .{ .outcome = .ok, .body_bytes = body_bytes, .ttfb_ms = ttfb_ms };
                cbuf.appendSlice(rtmp[0..@intCast(rn)]) catch return .{ .outcome = .ok, .body_bytes = body_bytes, .ttfb_ms = ttfb_ms };
            }
            pos += 2;
        }
    } else if (cl_opt) |cl| {
        body_bytes = @min(cl, leftover.len);
        while (body_bytes < cl and net_os.nowNs() < deadline_ns and !net_os.shutdown_requested.load(.acquire)) {
            const want: usize = @intCast(@min(cl - body_bytes, rtmp.len));
            const rn = tlsReadWithDeadline(tls, fd, rtmp[0..want], deadline_ns);
            if (rn > 0) {
                body_bytes += @intCast(rn);
                continue;
            }
            break;
        }
    } else {
        body_bytes = leftover.len;
        while (net_os.nowNs() < deadline_ns and !net_os.shutdown_requested.load(.acquire)) {
            const rn = tlsReadWithDeadline(tls, fd, &rtmp, deadline_ns);
            if (rn > 0) {
                body_bytes += @intCast(rn);
                continue;
            }
            break;
        }
    }

    return .{ .outcome = .ok, .body_bytes = body_bytes, .ttfb_ms = ttfb_ms };
}

fn measureRealPathHttps(
    allocator: std.mem.Allocator,
    client_tls_ctx: *c.cf_tls_ctx,
    addrs: []const std.net.Address,
    host: []const u8,
    nonce: []const u8,
    active_s: u32,
) RealPathMeasure {
    var out = RealPathMeasure{};
    const warmup_s: u64 = 10;
    const warmup_deadline = net_os.nowNs() + warmup_s * std.time.ns_per_s;

    // Warm-up + verification request (confirms route points to our built-in server via X-Cfzig-Bench).
    var verified = false;
    var attempt: usize = 0;
    while (net_os.nowNs() < warmup_deadline and !net_os.shutdown_requested.load(.acquire)) {
        const addr = addrs[attempt % addrs.len];
        attempt += 1;
        const wres = doVerifiedBenchGet(allocator, client_tls_ctx, addr, host, nonce, 65536, warmup_deadline);
        switch (wres.outcome) {
            .ok => {
                verified = true;
                out.rtt_ms = wres.ttfb_ms;
                out.err_len = 0;
                break;
            },
            .blocked => {
                out.blocked = true;
                out.setErr(wres.errSlice());
                return out;
            },
            .retryable => {
                out.setErr(wres.errSlice());
                std.Thread.sleep(300 * std.time.ns_per_ms);
            },
        }
    }
    if (!verified) return out;

    const start_ns = net_os.nowNs();
    const deadline_ns = start_ns + @as(u64, active_s) * std.time.ns_per_s;
    while (net_os.nowNs() < deadline_ns and !net_os.shutdown_requested.load(.acquire)) {
        const addr = addrs[attempt % addrs.len];
        attempt += 1;
        const r = doVerifiedBenchGet(allocator, client_tls_ctx, addr, host, nonce, bench_server.DEFAULT_BENCH_BYTES, deadline_ns);
        if (r.outcome == .ok) {
            out.bytes += r.body_bytes;
        } else if (r.outcome == .blocked) {
            out.blocked = true;
            out.setErr(r.errSlice());
            break;
        } else {
            if (out.bytes == 0) out.setErr(r.errSlice());
            std.Thread.sleep(100 * std.time.ns_per_ms);
        }
    }
    const end_ns = net_os.nowNs();
    const dur_ns = if (end_ns > start_ns) end_ns - start_ns else 1;
    out.mbps = (@as(f64, @floatFromInt(out.bytes)) * 8.0) / (@as(f64, @floatFromInt(dur_ns)) / 1e3);
    return out;
}

pub fn runRealPathBenchmark(cfg: RealPathBenchConfig) BenchResult {
    const a = cfg.allocator;
    const half_s: u32 = @max(cfg.total_seconds / 2, 2);

    var q_nonce_buf: [16]u8 = undefined;
    const q_nonce = makeRandomNonceHex(&q_nonce_buf);

    const bench_srv = bench_server.BenchServer.start(a, q_nonce) catch |err| {
        std.log.warn("Failed to start built-in benchmark HTTP server: {any}", .{err});
        if (cfg.skip_fallback) return .{ .chosen = .http2 };
        return runBenchmark(a, cfg.edge_addrs[0], cfg.quic_sni, cfg.h2_sni, cfg.quic_ctx_edge, cfg.quic_ctx_h3, cfg.h2_ctx_edge, cfg.h2_ctx_bench, cfg.total_seconds);
    };
    defer bench_srv.stop();

    const origin_str = std.fmt.allocPrint(a, "http://127.0.0.1:{d}", .{bench_srv.port}) catch {
        if (cfg.skip_fallback) return .{ .chosen = .http2 };
        return runBenchmark(a, cfg.edge_addrs[0], cfg.quic_sni, cfg.h2_sni, cfg.quic_ctx_edge, cfg.quic_ctx_h3, cfg.h2_ctx_edge, cfg.h2_ctx_bench, cfg.total_seconds);
    };
    defer a.free(origin_str);
    var bench_origin = config.parseOriginUrl(a, origin_str) catch {
        if (cfg.skip_fallback) return .{ .chosen = .http2 };
        return runBenchmark(a, cfg.edge_addrs[0], cfg.quic_sni, cfg.h2_sni, cfg.quic_ctx_edge, cfg.quic_ctx_h3, cfg.h2_ctx_edge, cfg.h2_ctx_bench, cfg.total_seconds);
    };
    defer bench_origin.deinit(a);

    std.log.info("Running {d}s real-path QUIC vs HTTP/2 tunnel benchmark via built-in HTTP server (127.0.0.1:{d})...", .{ cfg.total_seconds, bench_srv.port });

    var res = BenchResult{ .chosen = .http2 };
    var host_owned: ?[]u8 = if (cfg.public_host_hint) |h| (a.dupe(u8, h) catch null) else null;
    defer if (host_owned) |h| a.free(h);
    var target_addrs_opt: ?[]std.net.Address = null;
    defer if (target_addrs_opt) |s| a.free(s);
    var real_path_blocked = false;

    // Phase 1: QUIC real-path tunnel benchmark
    if (!cfg.skip_quic) {
        var q_stop = std.atomic.Value(bool).init(false);
        var q_reg = std.atomic.Value(bool).init(false);
        var q_ctx = QuicThreadCtx{
            .params = .{
                .allocator = a,
                .edge_addr = cfg.edge_addrs[0],
                .sni = cfg.quic_sni,
                .quic_tls_ctx = cfg.quic_ctx_edge,
                .origin_tls_verify = cfg.origin_tls_verify,
                .origin_tls_insecure = cfg.origin_tls_insecure,
                .creds = cfg.creds,
                .client_id = config.newRandomUuid(),
                .conn_index = 0,
                .prev_attempts = 0,
                .origin_url = &bench_origin,
                .url_explicit = true,
                .host_header = "",
                .no_tls_verify = false,
                .ingress = cfg.ingress,
                .local_ingress_json = cfg.local_ingress_json,
                .stop_flag = &q_stop,
                .registered_flag = &q_reg,
                .skip_local_config_push = true,
            },
        };
        const q_thread = std.Thread.spawn(.{}, quicThreadMain, .{&q_ctx}) catch null;
        if (q_thread) |qt| {
            const reg_ok = waitForRegistered(&q_reg, &q_ctx.done, 5000);
            res.quic_edge_ok = reg_ok;
            if (reg_ok) {
                if (host_owned == null) {
                    const h_deadline = net_os.nowNs() + 2500 * std.time.ns_per_ms;
                    while (net_os.nowNs() < h_deadline and !net_os.shutdown_requested.load(.acquire)) {
                        if (cfg.ingress.firstPublicHostname(a)) |hn| {
                            host_owned = hn;
                            break;
                        }
                        std.Thread.sleep(100 * std.time.ns_per_ms);
                    }
                }
                if (host_owned) |host| {
                    target_addrs_opt = resolveBenchTarget(a, cfg.client_tls_ctx, host, cfg.is_quick_tunnel, cfg.client_connect_override);
                    if (target_addrs_opt) |taddrs| {
                        const qm = measureRealPathHttps(a, cfg.client_tls_ctx, taddrs, host, q_nonce, half_s);
                        res.quic_bytes = qm.bytes;
                        res.quic_mbps = qm.mbps;
                        res.quic_rtt_ms = qm.rtt_ms;
                        real_path_blocked = qm.blocked;
                        if (qm.bytes == 0) {
                            std.log.warn("Real-path QUIC probe got 0 bytes on https://{s} ({s})", .{ host, qm.errSlice() });
                        }
                    } else {
                        std.log.warn("Real-path benchmark could not resolve target hostname https://{s}", .{host});
                    }
                }
            }
            q_stop.store(true, .release);
            qt.join();
        }
    }

    if (!cfg.skip_fallback and (real_path_blocked or (host_owned == null and !cfg.skip_quic))) {
        const reason: []const u8 = if (real_path_blocked)
            "tunnel hostname blocked/Access-protected or missing X-Cfzig-Bench header"
        else
            "no concrete public tunnel hostname available";
        std.log.warn("Real-path benchmark unavailable ({s}); falling back to edge probe + cdnjs.cloudflare.com", .{reason});
        return runBenchmark(a, cfg.edge_addrs[0], cfg.quic_sni, cfg.h2_sni, cfg.quic_ctx_edge, cfg.quic_ctx_h3, cfg.h2_ctx_edge, cfg.h2_ctx_bench, cfg.total_seconds);
    }

    // Phase 2: HTTP/2 real-path tunnel benchmark
    if (!net_os.shutdown_requested.load(.acquire)) {
        var h_nonce_buf: [16]u8 = undefined;
        const h_nonce = makeRandomNonceHex(&h_nonce_buf);
        bench_srv.setNonce(h_nonce);

        var h_stop = std.atomic.Value(bool).init(false);
        var h_reg = std.atomic.Value(bool).init(false);
        var h_ctx = H2ThreadCtx{
            .params = .{
                .allocator = a,
                .edge_addr = cfg.edge_addrs[0],
                .sni = cfg.h2_sni,
                .h2_tls_ctx = cfg.h2_ctx_edge,
                .origin_tls_verify = cfg.origin_tls_verify,
                .origin_tls_insecure = cfg.origin_tls_insecure,
                .creds = cfg.creds,
                .client_id = config.newRandomUuid(),
                .conn_index = 0,
                .prev_attempts = 0,
                .origin_url = &bench_origin,
                .url_explicit = true,
                .host_header = "",
                .no_tls_verify = false,
                .ingress = cfg.ingress,
                .local_ingress_json = cfg.local_ingress_json,
                .stop_flag = &h_stop,
                .registered_flag = &h_reg,
                .skip_local_config_push = true,
            },
        };
        const h_thread = std.Thread.spawn(.{}, h2ThreadMain, .{&h_ctx}) catch null;
        if (h_thread) |ht| {
            const reg_ok = waitForRegistered(&h_reg, &h_ctx.done, 5000);
            res.h2_edge_ok = reg_ok;
            if (reg_ok) {
                if (host_owned == null) {
                    const h_deadline = net_os.nowNs() + 2500 * std.time.ns_per_ms;
                    while (net_os.nowNs() < h_deadline and !net_os.shutdown_requested.load(.acquire)) {
                        if (cfg.ingress.firstPublicHostname(a)) |hn| {
                            host_owned = hn;
                            break;
                        }
                        std.Thread.sleep(100 * std.time.ns_per_ms);
                    }
                }
                if (host_owned) |host| {
                    if (target_addrs_opt == null) {
                        target_addrs_opt = resolveBenchTarget(a, cfg.client_tls_ctx, host, cfg.is_quick_tunnel, cfg.client_connect_override);
                    }
                    if (target_addrs_opt) |taddrs| {
                        const hm = measureRealPathHttps(a, cfg.client_tls_ctx, taddrs, host, h_nonce, half_s);
                        res.h2_bytes = hm.bytes;
                        res.h2_mbps = hm.mbps;
                        res.h2_rtt_ms = hm.rtt_ms;
                        if (hm.bytes == 0) {
                            std.log.warn("Real-path HTTP/2 probe got 0 bytes on https://{s} ({s})", .{ host, hm.errSlice() });
                        }
                    } else {
                        std.log.warn("Real-path benchmark could not resolve target hostname https://{s}", .{host});
                    }
                }
            }
            h_stop.store(true, .release);
            ht.join();
        }
    }

    if (res.quic_bytes == 0 and res.h2_bytes == 0) {
        if (!cfg.skip_fallback) {
            std.log.warn("Real-path benchmark got 0 bytes on both protocols; falling back to edge probe + cdnjs.cloudflare.com", .{});
            return runBenchmark(a, cfg.edge_addrs[0], cfg.quic_sni, cfg.h2_sni, cfg.quic_ctx_edge, cfg.quic_ctx_h3, cfg.h2_ctx_edge, cfg.h2_ctx_bench, cfg.total_seconds);
        }
        res.chosen = .http2;
        return res;
    }

    if (res.quic_bytes > 0 and res.h2_bytes == 0) {
        res.chosen = .quic;
    } else if (res.h2_bytes > 0 and res.quic_bytes == 0) {
        res.chosen = .http2;
    } else if (res.quic_mbps > res.h2_mbps) {
        res.chosen = .quic;
    } else if (res.h2_mbps > res.quic_mbps) {
        res.chosen = .http2;
    } else {
        res.chosen = if (res.quic_rtt_ms <= res.h2_rtt_ms) .quic else .http2;
    }

    const host_label = host_owned orelse "(unknown)";
    std.log.info("Real-path benchmark results (https://{s}):", .{host_label});
    std.log.info("  QUIC   (ngtcp2+wolfSSL): {d:.2} Mbps ({d} bytes), TTFB {d:.1} ms", .{ res.quic_mbps, res.quic_bytes, res.quic_rtt_ms });
    std.log.info("  HTTP/2 (nghttp2+wolfSSL): {d:.2} Mbps ({d} bytes), TTFB {d:.1} ms", .{ res.h2_mbps, res.h2_bytes, res.h2_rtt_ms });
    std.log.info("Selected protocol: {s}", .{if (res.chosen == .quic) "QUIC" else "HTTP/2"});
    return res;
}

test "real-path benchmark via mock edge" {
    const a = std.heap.c_allocator;
    const edge_port_str = std.process.getEnvVarOwned(a, "CF_MOCK_RP_EDGE_PORT") catch return;
    defer a.free(edge_port_str);
    const client_port_str = std.process.getEnvVarOwned(a, "CF_MOCK_RP_CLIENT_PORT") catch return;
    defer a.free(client_port_str);
    const edge_port = try std.fmt.parseInt(u16, std.mem.trim(u8, edge_port_str, " \t\r\n"), 10);
    const client_port = try std.fmt.parseInt(u16, std.mem.trim(u8, client_port_str, " \t\r\n"), 10);

    try net_os.initNetworking();
    defer net_os.cleanupNetworking();
    _ = c.cf_tls_init();
    defer c.cf_tls_cleanup();

    const insecure = c.cf_tls_ctx_new_client(null, 0, 0, 1, 1, null, 0) orelse return error.TlsCtxFailed;
    defer c.cf_tls_ctx_free(insecure);
    const q_insecure = c.cf_tls_ctx_new_quic(null, 0, 0, 1, ALPN_ARGOTUNNEL.ptr, ALPN_ARGOTUNNEL.len) orelse return error.TlsCtxFailed;
    defer c.cf_tls_ctx_free(q_insecure);

    var creds = config.TunnelCreds{
        .account_tag = try a.dupe(u8, "acct"),
        .tunnel_id = [_]u8{1} ** 16,
        .secret = try a.dupe(u8, "secret"),
        .endpoint = try a.dupe(u8, ""),
    };
    defer creds.deinit(a);
    var ingress = config.IngressStore.init(a);
    defer ingress.deinit();

    const edge_addrs = [_]std.net.Address{try std.net.Address.parseIp4("127.0.0.1", edge_port)};
    const client_addr = try std.net.Address.parseIp4("127.0.0.1", client_port);

    const bres = runRealPathBenchmark(.{
        .allocator = a,
        .edge_addrs = &edge_addrs,
        .quic_sni = "quic.cftunnel.com",
        .h2_sni = "h2.cftunnel.com",
        .quic_ctx_edge = q_insecure,
        .quic_ctx_h3 = q_insecure,
        .h2_ctx_edge = insecure,
        .h2_ctx_bench = insecure,
        .client_tls_ctx = insecure,
        .origin_tls_verify = insecure,
        .origin_tls_insecure = insecure,
        .creds = &creds,
        .ingress = &ingress,
        .local_ingress_json = "{\"ingress\":[{\"service\":\"http://127.0.0.1:8080\"}],\"warp-routing\":{\"enabled\":false}}",
        .public_host_hint = "bench.example.test",
        .is_quick_tunnel = false,
        .total_seconds = 4,
        .client_connect_override = client_addr,
        .skip_fallback = true,
        .skip_quic = true,
    });
    try std.testing.expect(bres.h2_edge_ok);
    try std.testing.expect(bres.h2_bytes > 0);
    try std.testing.expect(bres.h2_mbps > 0);
    try std.testing.expectEqual(Protocol.http2, bres.chosen);
}
