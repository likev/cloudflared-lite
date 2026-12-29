const std = @import("std");
const net_os = @import("net_os.zig");
const ca = @import("ca.zig");
const dns = @import("dns.zig");
const config = @import("config.zig");
const bench = @import("bench.zig");
const quic_tunnel = @import("quic_tunnel.zig");
const h2_tunnel = @import("h2_tunnel.zig");
const c = @cImport({
    @cInclude("c_shim.h");
});

pub const std_options: std.Options = .{
    .log_level = .info,
};

const ALPN_ARGOTUNNEL = "\x0aargotunnel";
const ALPN_H3 = "\x02h3";
const ALPN_H2 = "\x02h2";
const QUIC_SNI: [:0]const u8 = "quic.cftunnel.com";
const H2_SNI: [:0]const u8 = "h2.cftunnel.com";

const CliArgs = struct {
    url: ?[]const u8 = null,
    url_explicit: bool = false,
    config_path: ?[]const u8 = null,
    token: ?[]const u8 = null,
    token_file: ?[]const u8 = null,
    cred_file: ?[]const u8 = null,
    host_header: ?[]const u8 = null,
    no_tls_verify: bool = false,
    conns: u8 = 1,
    protocol: bench.Protocol = .auto,
    bench_seconds: u32 = 10,
    bench_only: bool = false,
    bench_host: ?[]const u8 = null,
    is_tunnel_run: bool = false,
    show_version: bool = false,
    show_help: bool = false,
};

fn printUsage() void {
    const stdout = std.io.getStdOut().writer();
    stdout.writeAll(
        \\cloudflared-zig - ultra-light Cloudflare Tunnel client (Zig + ngtcp2 + wolfSSL + nghttp2)
        \\
        \\Usage:
        \\  cloudflared-zig [tunnel [run]] [options] [URL]
        \\
        \\Options:
        \\  --url URL                Local web service URL (http/https/ws/wss, default http://localhost:8080)
        \\  --config PATH            Path to config.yml (auto-discovered on `tunnel run`)
        \\  --token TOKEN            Named Tunnel token (or env TUNNEL_TOKEN)
        \\  --token-file PATH        Read Named Tunnel token from file
        \\  --credentials-file PATH  Path to tunnel credentials JSON (or --cred-file, env TUNNEL_CRED_FILE)
        \\  --host-header HOST       Override Host header sent to local origin
        \\  --no-tls-verify          Skip TLS verification for HTTPS/WSS local origin
        \\  --conns N                Concurrent edge connections (1-4; Quick Tunnel forces 1)
        \\  --protocol MODE          auto | quic | http2 (default: auto)
        \\  --bench-seconds N        Startup QUIC vs HTTP/2 benchmark duration in seconds (default: 10; 0 skips)
        \\  --bench-host HOST        Public hostname to probe during startup real-path benchmark
        \\  --bench-only             Run the edge speed benchmark and exit without opening a tunnel
        \\  --version                Print version and exit
        \\  -h, --help               Show this help
        \\
    ) catch {};
}

fn parseProtocol(s: []const u8) !bench.Protocol {
    if (std.ascii.eqlIgnoreCase(s, "auto")) return .auto;
    if (std.ascii.eqlIgnoreCase(s, "quic")) return .quic;
    if (std.ascii.eqlIgnoreCase(s, "http2") or std.ascii.eqlIgnoreCase(s, "h2")) return .http2;
    return error.InvalidProtocol;
}

fn splitFlagVal(arg: []const u8, name: []const u8) ?[]const u8 {
    if (arg.len > name.len + 1 and std.mem.startsWith(u8, arg, name) and arg[name.len] == '=') {
        return arg[name.len + 1 ..];
    }
    return null;
}

fn parseArgs(raw_args: []const []const u8) !CliArgs {
    var out = CliArgs{};
    var i: usize = 0;
    if (i < raw_args.len and std.mem.eql(u8, raw_args[i], "tunnel")) {
        i += 1;
        out.is_tunnel_run = true;
    }
    if (i < raw_args.len and std.mem.eql(u8, raw_args[i], "run")) {
        i += 1;
        out.is_tunnel_run = true;
    }

    while (i < raw_args.len) : (i += 1) {
        const a = raw_args[i];
        if (std.mem.eql(u8, a, "--version") or std.mem.eql(u8, a, "-v")) {
            out.show_version = true;
        } else if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) {
            out.show_help = true;
        } else if (std.mem.eql(u8, a, "--no-tls-verify")) {
            out.no_tls_verify = true;
        } else if (std.mem.eql(u8, a, "--bench-only")) {
            out.bench_only = true;
        } else if (splitFlagVal(a, "--url")) |v| {
            out.url = v;
            out.url_explicit = true;
        } else if (std.mem.eql(u8, a, "--url")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingFlagValue;
            out.url = raw_args[i];
            out.url_explicit = true;
        } else if (splitFlagVal(a, "--config")) |v| {
            out.config_path = v;
        } else if (std.mem.eql(u8, a, "--config")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingFlagValue;
            out.config_path = raw_args[i];
        } else if (splitFlagVal(a, "--token")) |v| {
            out.token = v;
        } else if (std.mem.eql(u8, a, "--token")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingFlagValue;
            out.token = raw_args[i];
        } else if (splitFlagVal(a, "--token-file")) |v| {
            out.token_file = v;
        } else if (std.mem.eql(u8, a, "--token-file")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingFlagValue;
            out.token_file = raw_args[i];
        } else if (splitFlagVal(a, "--credentials-file")) |v| {
            out.cred_file = v;
        } else if (std.mem.eql(u8, a, "--credentials-file")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingFlagValue;
            out.cred_file = raw_args[i];
        } else if (splitFlagVal(a, "--cred-file")) |v| {
            out.cred_file = v;
        } else if (std.mem.eql(u8, a, "--cred-file")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingFlagValue;
            out.cred_file = raw_args[i];
        } else if (splitFlagVal(a, "--host-header")) |v| {
            out.host_header = v;
        } else if (std.mem.eql(u8, a, "--host-header")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingFlagValue;
            out.host_header = raw_args[i];
        } else if (splitFlagVal(a, "--http-host-header")) |v| {
            out.host_header = v;
        } else if (std.mem.eql(u8, a, "--http-host-header")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingFlagValue;
            out.host_header = raw_args[i];
        } else if (splitFlagVal(a, "--conns")) |v| {
            const n = try std.fmt.parseInt(u8, v, 10);
            out.conns = std.math.clamp(n, 1, 4);
        } else if (std.mem.eql(u8, a, "--conns")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingFlagValue;
            const n = try std.fmt.parseInt(u8, raw_args[i], 10);
            out.conns = std.math.clamp(n, 1, 4);
        } else if (splitFlagVal(a, "--protocol")) |v| {
            out.protocol = try parseProtocol(v);
        } else if (std.mem.eql(u8, a, "--protocol")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingFlagValue;
            out.protocol = try parseProtocol(raw_args[i]);
        } else if (splitFlagVal(a, "--bench-seconds")) |v| {
            out.bench_seconds = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, a, "--bench-seconds")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingFlagValue;
            out.bench_seconds = try std.fmt.parseInt(u32, raw_args[i], 10);
        } else if (splitFlagVal(a, "--bench-host")) |v| {
            out.bench_host = v;
        } else if (std.mem.eql(u8, a, "--bench-host")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingFlagValue;
            out.bench_host = raw_args[i];
        } else if (std.mem.startsWith(u8, a, "-")) {
            std.log.err("unknown flag: {s}", .{a});
            return error.UnknownFlag;
        } else if (out.url == null) {
            out.url = a;
            out.url_explicit = true;
        } else {
            std.log.err("unexpected extra argument: {s}", .{a});
            return error.UnexpectedArg;
        }
    }
    return out;
}

fn buildLocalIngressJson(
    allocator: std.mem.Allocator,
    raw_rules: []const config.RawIngressRule,
    origin_url: *const config.OriginUrl,
) ![]u8 {
    var out = std.ArrayList(u8).init(allocator);
    errdefer out.deinit();
    const w = out.writer();
    try w.writeAll("{\"ingress\":[");
    if (raw_rules.len > 0) {
        for (raw_rules, 0..) |r, idx| {
            if (idx > 0) try w.writeByte(',');
            try w.writeByte('{');
            var wrote = false;
            if (r.hostname.len > 0) {
                try w.writeAll("\"hostname\":");
                try std.json.encodeJsonString(r.hostname, .{}, w);
                wrote = true;
            }
            if (r.path.len > 0) {
                if (wrote) try w.writeByte(',');
                try w.writeAll("\"path\":");
                try std.json.encodeJsonString(r.path, .{}, w);
                wrote = true;
            }
            if (wrote) try w.writeByte(',');
            try w.writeAll("\"service\":");
            try std.json.encodeJsonString(r.service, .{}, w);
            try w.writeByte('}');
        }
    } else {
        const ustr = try origin_url.formatStr(allocator);
        defer allocator.free(ustr);
        try w.writeAll("{\"service\":");
        try std.json.encodeJsonString(ustr, .{}, w);
        try w.writeByte('}');
    }
    try w.writeAll("],\"warp-routing\":{\"enabled\":false}}");
    return out.toOwnedSlice();
}

const LoopCtx = struct {
    allocator: std.mem.Allocator,
    addrs: []const std.net.Address,
    initial_proto: bench.Protocol,
    allow_fallback: bool,
    quic_tls_ctx: *c.cf_tls_ctx,
    h2_tls_ctx: *c.cf_tls_ctx,
    origin_tls_verify: *c.cf_tls_ctx,
    origin_tls_insecure: *c.cf_tls_ctx,
    creds: *const config.TunnelCreds,
    client_id: [16]u8,
    conn_index: u8,
    origin_url: *const config.OriginUrl,
    url_explicit: bool,
    host_header: []const u8,
    no_tls_verify: bool,
    ingress: *config.IngressStore,
    local_ingress_json: []const u8,
};

fn sleepInterruptible(ns: u64) void {
    var rem = ns;
    const step: u64 = 100 * std.time.ns_per_ms;
    while (rem > 0 and !net_os.shutdown_requested.load(.acquire)) {
        const d = @min(rem, step);
        std.Thread.sleep(d);
        rem -= d;
    }
}

fn runConnLoop(ctx: *const LoopCtx) void {
    var proto = ctx.initial_proto;
    var addr_idx: usize = ctx.conn_index;
    var backoff_s: u64 = 1;
    var prev_attempts: u8 = 0;
    var unreg_failures: u32 = 0;
    var switched = false;

    while (!net_os.shutdown_requested.load(.acquire)) {
        const addr = ctx.addrs[addr_idx % ctx.addrs.len];
        const res: quic_tunnel.RunResult = switch (proto) {
            .quic => blk: {
                const qp = quic_tunnel.TunnelParams{
                    .allocator = ctx.allocator,
                    .edge_addr = addr,
                    .sni = QUIC_SNI,
                    .quic_tls_ctx = ctx.quic_tls_ctx,
                    .origin_tls_verify = ctx.origin_tls_verify,
                    .origin_tls_insecure = ctx.origin_tls_insecure,
                    .creds = ctx.creds,
                    .client_id = ctx.client_id,
                    .conn_index = ctx.conn_index,
                    .prev_attempts = prev_attempts,
                    .origin_url = ctx.origin_url,
                    .url_explicit = ctx.url_explicit,
                    .host_header = ctx.host_header,
                    .no_tls_verify = ctx.no_tls_verify,
                    .ingress = ctx.ingress,
                    .local_ingress_json = ctx.local_ingress_json,
                };
                break :blk quic_tunnel.runOnce(&qp);
            },
            else => blk: {
                const hp = h2_tunnel.TunnelParams{
                    .allocator = ctx.allocator,
                    .edge_addr = addr,
                    .sni = H2_SNI,
                    .h2_tls_ctx = ctx.h2_tls_ctx,
                    .origin_tls_verify = ctx.origin_tls_verify,
                    .origin_tls_insecure = ctx.origin_tls_insecure,
                    .creds = ctx.creds,
                    .client_id = ctx.client_id,
                    .conn_index = ctx.conn_index,
                    .prev_attempts = prev_attempts,
                    .origin_url = ctx.origin_url,
                    .url_explicit = ctx.url_explicit,
                    .host_header = ctx.host_header,
                    .no_tls_verify = ctx.no_tls_verify,
                    .ingress = ctx.ingress,
                    .local_ingress_json = ctx.local_ingress_json,
                };
                break :blk h2_tunnel.runOnce(&hp);
            },
        };

        if (res.outcome == .graceful or res.outcome == .fatal or net_os.shutdown_requested.load(.acquire)) {
            return;
        }

        if (res.registered) {
            backoff_s = 1;
            prev_attempts = 0;
            unreg_failures = 0;
        } else {
            unreg_failures += 1;
            if (prev_attempts < 255) prev_attempts += 1;
            if (ctx.allow_fallback and !switched and unreg_failures >= 2) {
                const alt: bench.Protocol = if (proto == .quic) .http2 else .quic;
                std.log.warn("[conn {d}] {s} failed {d} times without registering; falling back to {s}", .{
                    ctx.conn_index,
                    if (proto == .quic) "QUIC" else "HTTP/2",
                    unreg_failures,
                    if (alt == .quic) "QUIC" else "HTTP/2",
                });
                proto = alt;
                switched = true;
                unreg_failures = 0;
                backoff_s = 1;
                addr_idx += 1;
                continue;
            }
        }

        addr_idx += 1;
        std.log.info("[conn {d}] Retrying in {d}s", .{ ctx.conn_index, backoff_s });
        sleepInterruptible(backoff_s * std.time.ns_per_s);
        backoff_s = @min(backoff_s * 2, 16);
    }
}

pub fn main() !void {
    const allocator = std.heap.c_allocator;
    const raw_argv = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, raw_argv);

    const args = parseArgs(raw_argv[1..]) catch |err| {
        std.log.err("argument error: {any}", .{err});
        printUsage();
        std.process.exit(2);
    };
    if (args.show_version) {
        try std.io.getStdOut().writer().print("cloudflared-zig {s}\n", .{config.VERSION});
        return;
    }
    if (args.show_help) {
        printUsage();
        return;
    }

    try net_os.initNetworking();
    defer net_os.cleanupNetworking();
    net_os.installSignalHandler();

    if (c.cf_tls_init() != 0) {
        return error.WolfSslInitFailed;
    }
    defer c.cf_tls_cleanup();

    // Load environment fallbacks.
    const env_url = std.process.getEnvVarOwned(allocator, "TUNNEL_URL") catch null;
    defer if (env_url) |s| allocator.free(s);
    const env_token = std.process.getEnvVarOwned(allocator, "TUNNEL_TOKEN") catch null;
    defer if (env_token) |s| allocator.free(s);
    const env_cred = std.process.getEnvVarOwned(allocator, "TUNNEL_CRED_FILE") catch null;
    defer if (env_cred) |s| allocator.free(s);

    // Load config.yml if specified or auto-discovered on `tunnel run`.
    var local_cfg: ?config.LocalConfig = null;
    defer if (local_cfg) |*lc| lc.deinit(allocator);

    const has_explicit_auth = args.token != null or args.token_file != null or args.cred_file != null or env_token != null or env_cred != null;
    var cfg_path_owned: ?[]u8 = null;
    defer if (cfg_path_owned) |p| allocator.free(p);

    if (args.config_path) |cp| {
        cfg_path_owned = try config.expandHome(allocator, cp);
    } else if (args.is_tunnel_run and !has_explicit_auth and !args.url_explicit and env_url == null) {
        cfg_path_owned = try config.findDefaultConfigFile(allocator);
    }

    if (cfg_path_owned) |cp| {
        const ydata = try std.fs.cwd().readFileAlloc(allocator, cp, 1024 * 1024);
        defer allocator.free(ydata);
        local_cfg = try config.parseConfigYaml(allocator, ydata, cp);
    }

    // Create wolfSSL contexts.
    const sys_ctx = c.cf_tls_ctx_new_client(null, 0, 1, 0, 0, null, 0) orelse return error.TlsCtxFailed;
    defer c.cf_tls_ctx_free(sys_ctx);
    const origin_tls_insecure = c.cf_tls_ctx_new_client(null, 0, 0, 1, 0, null, 0) orelse return error.TlsCtxFailed;
    defer c.cf_tls_ctx_free(origin_tls_insecure);
    const quic_ctx_edge = c.cf_tls_ctx_new_quic(ca.cloudflare_root_ca.ptr, ca.cloudflare_root_ca.len, 1, 0, ALPN_ARGOTUNNEL.ptr, ALPN_ARGOTUNNEL.len) orelse return error.TlsCtxFailed;
    defer c.cf_tls_ctx_free(quic_ctx_edge);
    const quic_ctx_h3 = c.cf_tls_ctx_new_quic(null, 0, 1, 0, ALPN_H3.ptr, ALPN_H3.len) orelse return error.TlsCtxFailed;
    defer c.cf_tls_ctx_free(quic_ctx_h3);
    const h2_ctx_edge = c.cf_tls_ctx_new_client(ca.cloudflare_root_ca.ptr, ca.cloudflare_root_ca.len, 1, 0, 1, null, 0) orelse return error.TlsCtxFailed;
    defer c.cf_tls_ctx_free(h2_ctx_edge);
    const h2_ctx_bench = c.cf_tls_ctx_new_client(null, 0, 1, 0, 0, ALPN_H2.ptr, ALPN_H2.len) orelse return error.TlsCtxFailed;
    defer c.cf_tls_ctx_free(h2_ctx_bench);

    // Resolve origin URL, host header, and TLS verify flag.
    var raw_url: []const u8 = "http://localhost:8080";
    var url_explicit = args.url_explicit;
    if (args.url) |u| {
        raw_url = u;
    } else if (env_url) |u| {
        if (std.mem.trim(u8, u, " \t\r\n").len > 0) {
            raw_url = u;
            url_explicit = true;
        }
    } else if (local_cfg) |*lc| {
        if (lc.url.len > 0) raw_url = lc.url;
    }
    var origin_url = try config.parseOriginUrl(allocator, raw_url);
    defer origin_url.deinit(allocator);

    const host_header: []const u8 = if (args.host_header) |hh|
        hh
    else if (local_cfg) |*lc|
        if (lc.host_header.len > 0) lc.host_header else lc.top_host_header
    else
        "";

    const no_tls_verify: bool = args.no_tls_verify or blk: {
        if (local_cfg) |*lc| {
            break :blk lc.no_tls_verify or (lc.top_no_tls_verify orelse false);
        }
        break :blk false;
    };

    // Resolve tunnel credentials (token > token-file > cred-file > config.yml > Quick Tunnel).
    var token_buf: ?[]u8 = null;
    defer if (token_buf) |b| allocator.free(b);

    const eff_token: ?[]const u8 = blk: {
        if (args.token) |t| if (t.len > 0) break :blk t;
        if (args.token_file) |tf| {
            const p = try config.expandHome(allocator, tf);
            defer allocator.free(p);
            token_buf = try std.fs.cwd().readFileAlloc(allocator, p, 64 * 1024);
            break :blk token_buf.?;
        }
        if (env_token) |t| if (std.mem.trim(u8, t, " \t\r\n").len > 0) break :blk t;
        if (local_cfg) |*lc| {
            if (lc.token.len > 0) break :blk lc.token;
            if (lc.token_file.len > 0) {
                const p = try config.expandHome(allocator, lc.token_file);
                defer allocator.free(p);
                token_buf = try std.fs.cwd().readFileAlloc(allocator, p, 64 * 1024);
                break :blk token_buf.?;
            }
        }
        break :blk null;
    };

    const explicit_cred_file: ?[]const u8 = blk: {
        if (args.cred_file) |cf| if (cf.len > 0) break :blk cf;
        if (env_cred) |cf| if (cf.len > 0) break :blk cf;
        if (local_cfg) |*lc| if (lc.credentials_file.len > 0) break :blk lc.credentials_file;
        break :blk null;
    };
    const has_tunnel_cfg = eff_token != null or explicit_cred_file != null or (local_cfg != null and local_cfg.?.tunnel.len > 0);

    var creds_opt: ?config.TunnelCreds = null;
    defer if (creds_opt) |*cr| cr.deinit(allocator);

    if (args.bench_only) {
        // Resolve explicit creds only to honor any custom endpoint during --bench-only.
        if (has_tunnel_cfg) {
            if (eff_token) |tok| {
                creds_opt = try config.decodeTunnelToken(allocator, tok);
            } else if (explicit_cred_file) |cf| {
                const p = try config.expandHome(allocator, cf);
                defer allocator.free(p);
                creds_opt = try config.readCredentialsFile(allocator, p);
            } else {
                const tid = try config.parseUuid(local_cfg.?.tunnel);
                if (try config.findCredentialsFileById(allocator, tid)) |found| {
                    defer allocator.free(found);
                    creds_opt = try config.readCredentialsFile(allocator, found);
                }
            }
        }
        const endpoint: []const u8 = if (creds_opt) |*cr| cr.endpoint else "";
        const edge_addrs = try dns.discoverEdgeAddrs(allocator, sys_ctx, endpoint);
        defer allocator.free(edge_addrs);
        if (args.protocol == .auto and args.bench_seconds > 0) {
            _ = bench.runBenchmark(
                allocator,
                edge_addrs[0],
                QUIC_SNI,
                H2_SNI,
                quic_ctx_edge,
                quic_ctx_h3,
                h2_ctx_edge,
                h2_ctx_bench,
                args.bench_seconds,
            );
        }
        return;
    }

    var is_quick = false;
    var quick_host: ?[]u8 = null;
    defer if (quick_host) |h| allocator.free(h);

    if (has_tunnel_cfg) {
        if (eff_token) |tok| {
            creds_opt = try config.decodeTunnelToken(allocator, tok);
        } else if (explicit_cred_file) |cf| {
            const p = try config.expandHome(allocator, cf);
            defer allocator.free(p);
            creds_opt = try config.readCredentialsFile(allocator, p);
        } else {
            const tid = try config.parseUuid(local_cfg.?.tunnel);
            const found = (try config.findCredentialsFileById(allocator, tid)) orelse return error.CredentialsFileNotFound;
            defer allocator.free(found);
            creds_opt = try config.readCredentialsFile(allocator, found);
        }
    } else {
        is_quick = true;
        std.log.info("Requesting new Quick Tunnel from api.trycloudflare.com...", .{});
        const qt = try config.provisionQuickTunnel(allocator, sys_ctx);
        defer allocator.free(qt.url);
        creds_opt = qt.creds;
        var h: []const u8 = qt.url;
        if (std.mem.startsWith(u8, h, "https://")) {
            h = h["https://".len..];
        } else if (std.mem.startsWith(u8, h, "http://")) {
            h = h["http://".len..];
        }
        h = std.mem.trimRight(u8, h, "/");
        if (h.len > 0) quick_host = try allocator.dupe(u8, h);
        std.log.info("Quick Tunnel created: {s}", .{qt.url});
    }
    const creds = &creds_opt.?;
    const conns: u8 = if (is_quick) 1 else args.conns;

    var ingress = config.IngressStore.init(allocator);
    defer ingress.deinit();
    const raw_rules: []const config.RawIngressRule = if (local_cfg) |*lc| lc.ingress.items else &.{};
    if (raw_rules.len > 0 and !url_explicit) {
        const top_hh = if (local_cfg) |*lc| lc.top_host_header else "";
        const top_ntv = if (local_cfg) |*lc| (lc.top_no_tls_verify orelse false) else false;
        try ingress.setLocal(raw_rules, top_hh, top_ntv);
    }
    const local_ingress_json = try buildLocalIngressJson(allocator, raw_rules, &origin_url);
    defer allocator.free(local_ingress_json);

    const edge_addrs = try dns.discoverEdgeAddrs(allocator, sys_ctx, creds.endpoint);
    defer allocator.free(edge_addrs);

    var ingress_host_owned: ?[]u8 = null;
    defer if (ingress_host_owned) |h| allocator.free(h);
    const public_host_hint: ?[]const u8 = blk: {
        if (args.bench_host) |bh| {
            if (bh.len > 0) break :blk bh;
        }
        if (quick_host) |qh| {
            if (qh.len > 0) break :blk qh;
        }
        ingress_host_owned = ingress.firstPublicHostname(allocator);
        break :blk ingress_host_owned;
    };

    // Run real-path QUIC vs HTTP/2 benchmark through the built-in loopback HTTP server BEFORE exposing local service.
    var chosen_proto: bench.Protocol = args.protocol;
    if (args.protocol == .auto) {
        if (args.bench_seconds > 0) {
            const bres = bench.runRealPathBenchmark(.{
                .allocator = allocator,
                .edge_addrs = edge_addrs,
                .quic_sni = QUIC_SNI,
                .h2_sni = H2_SNI,
                .quic_ctx_edge = quic_ctx_edge,
                .quic_ctx_h3 = quic_ctx_h3,
                .h2_ctx_edge = h2_ctx_edge,
                .h2_ctx_bench = h2_ctx_bench,
                .client_tls_ctx = sys_ctx,
                .origin_tls_verify = sys_ctx,
                .origin_tls_insecure = origin_tls_insecure,
                .creds = creds,
                .ingress = &ingress,
                .local_ingress_json = local_ingress_json,
                .public_host_hint = public_host_hint,
                .is_quick_tunnel = is_quick,
                .total_seconds = args.bench_seconds,
            });
            chosen_proto = bres.chosen;
        } else {
            chosen_proto = .quic;
        }
    }
    if (net_os.shutdown_requested.load(.acquire)) return;

    const tid_str = config.formatUuid(creds.tunnel_id);
    if (ingress.has_local and !url_explicit) {
        std.log.info("Starting tunnel {s} with {d} ingress rules", .{ tid_str, raw_rules.len });
    } else {
        const ustr = try origin_url.formatStr(allocator);
        defer allocator.free(ustr);
        std.log.info("Starting tunnel {s} -> {s}", .{ tid_str, ustr });
    }

    std.log.info("Connecting to Cloudflare edge via {s} (conns={d})", .{
        if (chosen_proto == .quic) "QUIC (ngtcp2+wolfSSL)" else "HTTP/2 (nghttp2+wolfSSL)",
        conns,
    });

    const client_id = config.newRandomUuid();
    var ctxs: [4]LoopCtx = undefined;
    var threads: [4]?std.Thread = [_]?std.Thread{null} ** 4;
    for (0..conns) |idx| {
        ctxs[idx] = .{
            .allocator = allocator,
            .addrs = edge_addrs,
            .initial_proto = chosen_proto,
            .allow_fallback = args.protocol == .auto,
            .quic_tls_ctx = quic_ctx_edge,
            .h2_tls_ctx = h2_ctx_edge,
            .origin_tls_verify = sys_ctx,
            .origin_tls_insecure = origin_tls_insecure,
            .creds = creds,
            .client_id = client_id,
            .conn_index = @intCast(idx),
            .origin_url = &origin_url,
            .url_explicit = url_explicit,
            .host_header = host_header,
            .no_tls_verify = no_tls_verify,
            .ingress = &ingress,
            .local_ingress_json = local_ingress_json,
        };
        if (idx == 0 and conns == 1) {
            runConnLoop(&ctxs[0]);
            return;
        }
        threads[idx] = try std.Thread.spawn(.{}, runConnLoop, .{&ctxs[idx]});
    }
    for (0..conns) |idx| {
        if (threads[idx]) |t| t.join();
    }
}
