const std = @import("std");
const net_os = @import("net_os.zig");
const dns = @import("dns.zig");
const c = @cImport({
    @cInclude("c_shim.h");
});

pub const VERSION = "2026.12.2-zig";

pub const TunnelCreds = struct {
    account_tag: []u8,
    tunnel_id: [16]u8,
    secret: []u8,
    endpoint: []u8,

    pub fn deinit(self: *TunnelCreds, allocator: std.mem.Allocator) void {
        allocator.free(self.account_tag);
        allocator.free(self.secret);
        allocator.free(self.endpoint);
    }
};

pub const OriginUrl = struct {
    scheme: []const u8, // "http" or "https"
    host: []u8, // hostname or IP (unbracketed for IPv6)
    host_header: []u8, // e.g. "localhost:8088" or "[::1]:8088"
    port: u16,
    is_tls: bool,

    pub fn deinit(self: *OriginUrl, allocator: std.mem.Allocator) void {
        allocator.free(self.host);
        allocator.free(self.host_header);
    }

    pub fn formatStr(self: *const OriginUrl, allocator: std.mem.Allocator) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}://{s}", .{ self.scheme, self.host_header });
    }
};

pub fn parseOriginUrl(allocator: std.mem.Allocator, raw_in: []const u8) !OriginUrl {
    const raw_trim = std.mem.trim(u8, raw_in, " \t\r\n");
    if (raw_trim.len == 0) return error.InvalidOriginUrl;

    var owned_norm: ?[]u8 = null;
    defer if (owned_norm) |s| allocator.free(s);
    const full = blk: {
        if (raw_trim[0] == ':') {
            owned_norm = try std.fmt.allocPrint(allocator, "http://localhost{s}", .{raw_trim});
            break :blk owned_norm.?;
        }
        if (std.mem.indexOf(u8, raw_trim, "://") == null) {
            owned_norm = try std.fmt.allocPrint(allocator, "http://{s}", .{raw_trim});
            break :blk owned_norm.?;
        }
        break :blk raw_trim;
    };

    const scheme_end = std.mem.indexOf(u8, full, "://") orelse return error.InvalidOriginUrl;
    const raw_scheme = full[0..scheme_end];
    var is_tls = false;
    var scheme_out: []const u8 = "http";
    if (std.ascii.eqlIgnoreCase(raw_scheme, "http") or std.ascii.eqlIgnoreCase(raw_scheme, "ws")) {
        scheme_out = "http";
        is_tls = false;
    } else if (std.ascii.eqlIgnoreCase(raw_scheme, "https") or std.ascii.eqlIgnoreCase(raw_scheme, "wss")) {
        scheme_out = "https";
        is_tls = true;
    } else {
        return error.UnsupportedScheme;
    }

    var rest = full[scheme_end + 3 ..];
    if (std.mem.indexOfAny(u8, rest, "/?#")) |p| {
        rest = rest[0..p];
    }
    if (rest.len == 0) return error.InvalidOriginUrl;

    var host_slice: []const u8 = undefined;
    var port: u16 = if (is_tls) 443 else 80;
    if (rest[0] == '[') {
        const rb = std.mem.indexOfScalar(u8, rest, ']') orelse return error.InvalidOriginUrl;
        host_slice = rest[1..rb];
        if (rb + 1 < rest.len) {
            if (rest[rb + 1] != ':') return error.InvalidOriginUrl;
            port = try std.fmt.parseInt(u16, rest[rb + 2 ..], 10);
        }
    } else if (std.mem.lastIndexOfScalar(u8, rest, ':')) |colon| {
        host_slice = rest[0..colon];
        port = try std.fmt.parseInt(u16, rest[colon + 1 ..], 10);
    } else {
        host_slice = rest;
    }
    if (host_slice.len == 0) return error.InvalidOriginUrl;

    return .{
        .scheme = scheme_out,
        .host = try allocator.dupe(u8, host_slice),
        .host_header = try allocator.dupe(u8, rest),
        .port = port,
        .is_tls = is_tls,
    };
}

pub fn parseUuid(s_in: []const u8) ![16]u8 {
    const s = std.mem.trim(u8, s_in, " \t\r\n");
    if (s.len != 36 or s[8] != '-' or s[13] != '-' or s[18] != '-' or s[23] != '-') {
        return error.InvalidUuid;
    }
    var hex: [32]u8 = undefined;
    @memcpy(hex[0..8], s[0..8]);
    @memcpy(hex[8..12], s[9..13]);
    @memcpy(hex[12..16], s[14..18]);
    @memcpy(hex[16..20], s[19..23]);
    @memcpy(hex[20..32], s[24..36]);
    var out: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&out, &hex);
    return out;
}

pub fn formatUuid(id: [16]u8) [36]u8 {
    const hex_chars = "0123456789abcdef";
    var out: [36]u8 = undefined;
    var oi: usize = 0;
    for (id, 0..) |b, i| {
        if (i == 4 or i == 6 or i == 8 or i == 10) {
            out[oi] = '-';
            oi += 1;
        }
        out[oi] = hex_chars[b >> 4];
        out[oi + 1] = hex_chars[b & 0x0f];
        oi += 2;
    }
    return out;
}

pub fn newRandomUuid() [16]u8 {
    var b: [16]u8 = undefined;
    _ = c.cf_rand_bytes(&b, 16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    return b;
}

fn decodeBase64Flexible(allocator: std.mem.Allocator, input_raw: []const u8) ![]u8 {
    const input = std.mem.trim(u8, input_raw, " \t\r\n");
    if (std.base64.standard.Decoder.calcSizeForSlice(input)) |sz| {
        const buf = try allocator.alloc(u8, sz);
        errdefer allocator.free(buf);
        if (std.base64.standard.Decoder.decode(buf, input)) |_| return buf else |_| {}
        allocator.free(buf);
    } else |_| {}
    const sz = try std.base64.standard_no_pad.Decoder.calcSizeForSlice(input);
    const buf = try allocator.alloc(u8, sz);
    errdefer allocator.free(buf);
    try std.base64.standard_no_pad.Decoder.decode(buf, input);
    return buf;
}

pub fn decodeTunnelToken(allocator: std.mem.Allocator, raw_token: []const u8) !TunnelCreds {
    const decoded = try decodeBase64Flexible(allocator, raw_token);
    defer allocator.free(decoded);

    const parsed = try std.json.parseFromSlice(struct {
        a: []const u8 = "",
        s: []const u8 = "",
        t: []const u8 = "",
        e: []const u8 = "",
    }, allocator, decoded, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();

    const tid = try parseUuid(parsed.value.t);
    const secret = try decodeBase64Flexible(allocator, parsed.value.s);
    errdefer allocator.free(secret);
    const ep = try allocator.dupe(u8, parsed.value.e);
    for (ep) |*ch| ch.* = std.ascii.toLower(ch.*);
    errdefer allocator.free(ep);

    return .{
        .account_tag = try allocator.dupe(u8, parsed.value.a),
        .tunnel_id = tid,
        .secret = secret,
        .endpoint = ep,
    };
}

pub fn readCredentialsFile(allocator: std.mem.Allocator, path: []const u8) !TunnelCreds {
    const data = try std.fs.cwd().readFileAlloc(allocator, path, 256 * 1024);
    defer allocator.free(data);

    const parsed = try std.json.parseFromSlice(struct {
        AccountTag: []const u8 = "",
        TunnelSecret: []const u8 = "",
        TunnelID: []const u8 = "",
        Endpoint: []const u8 = "",
    }, allocator, data, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();

    const tid = try parseUuid(parsed.value.TunnelID);
    const secret = try decodeBase64Flexible(allocator, parsed.value.TunnelSecret);
    errdefer allocator.free(secret);
    const ep = try allocator.dupe(u8, parsed.value.Endpoint);
    for (ep) |*ch| ch.* = std.ascii.toLower(ch.*);
    errdefer allocator.free(ep);

    return .{
        .account_tag = try allocator.dupe(u8, parsed.value.AccountTag),
        .tunnel_id = tid,
        .secret = secret,
        .endpoint = ep,
    };
}

pub fn expandHome(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    if (path.len > 0 and path[0] == '~' and (path.len == 1 or path[1] == '/' or path[1] == '\\')) {
        const home = std.process.getEnvVarOwned(allocator, if (net_os.is_windows) "USERPROFILE" else "HOME") catch
            try allocator.dupe(u8, ".");
        defer allocator.free(home);
        if (path.len == 1) return allocator.dupe(u8, home);
        return std.fmt.allocPrint(allocator, "{s}{s}", .{ home, path[1..] });
    }
    return allocator.dupe(u8, path);
}

fn isFile(path: []const u8) bool {
    const st = std.fs.cwd().statFile(path) catch return false;
    return st.kind == .file;
}

pub fn findDefaultConfigFile(allocator: std.mem.Allocator) !?[]u8 {
    const dirs = [_][]const u8{ "~/.cloudflared", "~/.cloudflare-warp", "~/cloudflare-warp" };
    const names = [_][]const u8{ "config.yml", "config.yaml" };
    for (dirs) |d| {
        const base = try expandHome(allocator, d);
        defer allocator.free(base);
        for (names) |n| {
            const p = try std.fs.path.join(allocator, &.{ base, n });
            if (isFile(p)) return p;
            allocator.free(p);
        }
    }
    return null;
}

pub fn findCredentialsFileById(allocator: std.mem.Allocator, id: [16]u8) !?[]u8 {
    const uuid = formatUuid(id);
    const fname = try std.fmt.allocPrint(allocator, "{s}.json", .{uuid});
    defer allocator.free(fname);
    const dirs = [_][]const u8{ "~/.cloudflared", "~/.cloudflare-warp", "~/cloudflare-warp" };
    for (dirs) |d| {
        const base = try expandHome(allocator, d);
        defer allocator.free(base);
        const p = try std.fs.path.join(allocator, &.{ base, fname });
        if (isFile(p)) return p;
        allocator.free(p);
    }
    return null;
}

// === Ingress rules & config.yml ===

pub const ServiceKind = enum {
    http,
    http_status,
    hello_world,
    unsupported,
};

pub const RawIngressRule = struct {
    hostname: []u8 = &.{},
    path: []u8 = &.{},
    service: []u8 = &.{},
    host_header: []u8 = &.{},
    no_tls_verify: ?bool = null,

    pub fn deinit(self: *RawIngressRule, allocator: std.mem.Allocator) void {
        if (self.hostname.len > 0) allocator.free(self.hostname);
        if (self.path.len > 0) allocator.free(self.path);
        if (self.service.len > 0) allocator.free(self.service);
        if (self.host_header.len > 0) allocator.free(self.host_header);
    }
};

pub const CompiledRule = struct {
    hostname: []u8,
    path: []u8,
    kind: ServiceKind,
    target: ?OriginUrl,
    status_code: u16,
    host_header: []u8,
    no_tls_verify: bool,
    raw_service: []u8,

    pub fn deinit(self: *CompiledRule, allocator: std.mem.Allocator) void {
        allocator.free(self.hostname);
        allocator.free(self.path);
        if (self.target) |*t| t.deinit(allocator);
        allocator.free(self.host_header);
        allocator.free(self.raw_service);
    }
};

pub const MatchedRule = struct {
    kind: ServiceKind,
    target: ?struct {
        scheme: []const u8,
        host: []const u8,
        host_header: []const u8,
        port: u16,
        is_tls: bool,
    } = null,
    status_code: u16 = 0,
    host_header: []const u8 = "",
    no_tls_verify: bool = false,
};

pub const LocalConfig = struct {
    source_path: []u8 = &.{},
    tunnel: []u8 = &.{},
    credentials_file: []u8 = &.{},
    url: []u8 = &.{},
    token: []u8 = &.{},
    token_file: []u8 = &.{},
    host_header: []u8 = &.{},
    no_tls_verify: bool = false,
    top_host_header: []u8 = &.{},
    top_no_tls_verify: ?bool = null,
    ingress: std.ArrayList(RawIngressRule),

    pub fn init(allocator: std.mem.Allocator) LocalConfig {
        return .{ .ingress = std.ArrayList(RawIngressRule).init(allocator) };
    }

    pub fn deinit(self: *LocalConfig, allocator: std.mem.Allocator) void {
        if (self.source_path.len > 0) allocator.free(self.source_path);
        if (self.tunnel.len > 0) allocator.free(self.tunnel);
        if (self.credentials_file.len > 0) allocator.free(self.credentials_file);
        if (self.url.len > 0) allocator.free(self.url);
        if (self.token.len > 0) allocator.free(self.token);
        if (self.token_file.len > 0) allocator.free(self.token_file);
        if (self.host_header.len > 0) allocator.free(self.host_header);
        if (self.top_host_header.len > 0) allocator.free(self.top_host_header);
        for (self.ingress.items) |*r| r.deinit(allocator);
        self.ingress.deinit();
    }
};

fn stripYamlComment(line: []const u8) []const u8 {
    var quote: u8 = 0;
    var i: usize = 0;
    while (i < line.len) : (i += 1) {
        const ch = line[i];
        if (quote == '"') {
            if (ch == '\\' and i + 1 < line.len) {
                i += 1;
                continue;
            }
            if (ch == '"') quote = 0;
            continue;
        }
        if (quote == '\'') {
            if (ch == '\'') {
                if (i + 1 < line.len and line[i + 1] == '\'') {
                    i += 1;
                    continue;
                }
                quote = 0;
            }
            continue;
        }
        if (ch == '"' or ch == '\'') {
            quote = ch;
            continue;
        }
        if (ch == '#' and (i == 0 or line[i - 1] == ' ' or line[i - 1] == '\t')) {
            return line[0..i];
        }
    }
    return line;
}

fn splitYamlKV(s: []const u8) ?struct { key: []const u8, val: []const u8 } {
    for (s, 0..) |ch, i| {
        if (ch == ':' and (i + 1 == s.len or s[i + 1] == ' ' or s[i + 1] == '\t')) {
            const k = std.mem.trim(u8, s[0..i], " \t");
            const v = std.mem.trim(u8, s[i + 1 ..], " \t");
            if (k.len > 0) return .{ .key = k, .val = v };
        }
    }
    return null;
}

fn unquoteYaml(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len >= 2 and s[0] == '\'' and s[s.len - 1] == '\'') {
        var out = std.ArrayList(u8).init(allocator);
        errdefer out.deinit();
        var i: usize = 1;
        while (i < s.len - 1) : (i += 1) {
            if (s[i] == '\'' and i + 1 < s.len - 1 and s[i + 1] == '\'') {
                try out.append('\'');
                i += 1;
            } else {
                try out.append(s[i]);
            }
        }
        return out.toOwnedSlice();
    }
    if (s.len >= 2 and s[0] == '"' and s[s.len - 1] == '"') {
        var out = std.ArrayList(u8).init(allocator);
        errdefer out.deinit();
        var i: usize = 1;
        while (i < s.len - 1) : (i += 1) {
            if (s[i] == '\\' and i + 1 < s.len - 1) {
                i += 1;
                switch (s[i]) {
                    '\\' => try out.append('\\'),
                    '"' => try out.append('"'),
                    'n' => try out.append('\n'),
                    'r' => try out.append('\r'),
                    't' => try out.append('\t'),
                    '/' => try out.append('/'),
                    else => try out.append(s[i]),
                }
            } else {
                try out.append(s[i]);
            }
        }
        return out.toOwnedSlice();
    }
    return allocator.dupe(u8, s);
}

fn leadingIndent(line: []const u8) usize {
    var n: usize = 0;
    for (line) |ch| {
        if (ch == ' ') {
            n += 1;
        } else if (ch == '\t') {
            n += 2;
        } else break;
    }
    return n;
}

fn replaceOwned(allocator: std.mem.Allocator, dst: *[]u8, val: []u8) void {
    if (dst.len > 0) allocator.free(dst.*);
    dst.* = val;
}

fn parseBoolLoose(s: []const u8) !bool {
    if (std.ascii.eqlIgnoreCase(s, "true") or std.mem.eql(u8, s, "1") or std.ascii.eqlIgnoreCase(s, "yes")) return true;
    if (std.ascii.eqlIgnoreCase(s, "false") or std.mem.eql(u8, s, "0") or std.ascii.eqlIgnoreCase(s, "no")) return false;
    return error.InvalidBool;
}

pub fn parseConfigYaml(allocator: std.mem.Allocator, raw_data: []const u8, source_path: []const u8) !LocalConfig {
    var data = raw_data;
    if (std.mem.startsWith(u8, data, "\xef\xbb\xbf")) data = data[3..];
    var cfg = LocalConfig.init(allocator);
    errdefer cfg.deinit(allocator);
    cfg.source_path = try allocator.dupe(u8, source_path);

    const Section = enum { root, top_or, ingress, skip };
    var section: Section = .root;
    var item_indent: isize = -1;
    var in_rule_or = false;
    var rule_or_indent: isize = -1;

    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |raw_line_cr| {
        const raw_line = std.mem.trimRight(u8, raw_line_cr, "\r");
        const clean = stripYamlComment(raw_line);
        const trimmed = std.mem.trim(u8, clean, " \t");
        if (trimmed.len == 0 or std.mem.eql(u8, trimmed, "---") or std.mem.eql(u8, trimmed, "...")) continue;
        const indent: usize = leadingIndent(clean);
        const is_item = std.mem.eql(u8, trimmed, "-") or std.mem.startsWith(u8, trimmed, "- ") or std.mem.startsWith(u8, trimmed, "-\t");

        if (section == .skip) {
            if (indent == 0 and !is_item) {
                section = .root;
            } else continue;
        }
        if (section == .top_or) {
            if (indent == 0) {
                section = .root;
            } else {
                const kv = splitYamlKV(trimmed) orelse continue;
                const val = try unquoteYaml(allocator, kv.val);
                if (std.mem.eql(u8, kv.key, "httpHostHeader")) {
                    replaceOwned(allocator, &cfg.top_host_header, val);
                } else if (std.mem.eql(u8, kv.key, "noTLSVerify")) {
                    defer allocator.free(val);
                    cfg.top_no_tls_verify = parseBoolLoose(val) catch return error.InvalidConfig;
                } else {
                    allocator.free(val);
                }
                continue;
            }
        }
        if (section == .ingress) {
            if (indent == 0 and !is_item) {
                section = .root;
            } else if (is_item) {
                try cfg.ingress.append(.{});
                item_indent = @intCast(indent);
                in_rule_or = false;
                rule_or_indent = -1;
                const rest = std.mem.trim(u8, trimmed[1..], " \t");
                if (rest.len > 0) {
                    const kv = splitYamlKV(rest) orelse return error.InvalidConfig;
                    const rule = &cfg.ingress.items[cfg.ingress.items.len - 1];
                    if (std.mem.eql(u8, kv.key, "originRequest")) {
                        in_rule_or = true;
                        rule_or_indent = @intCast(indent + 2);
                    } else {
                        const val = try unquoteYaml(allocator, kv.val);
                        if (std.mem.eql(u8, kv.key, "hostname")) {
                            replaceOwned(allocator, &rule.hostname, val);
                        } else if (std.mem.eql(u8, kv.key, "path")) {
                            replaceOwned(allocator, &rule.path, val);
                        } else if (std.mem.eql(u8, kv.key, "service")) {
                            replaceOwned(allocator, &rule.service, val);
                        } else {
                            allocator.free(val);
                        }
                    }
                }
                continue;
            } else {
                if (cfg.ingress.items.len == 0 or @as(isize, @intCast(indent)) <= item_indent) {
                    return error.InvalidConfig;
                }
                const kv = splitYamlKV(trimmed) orelse continue;
                const rule = &cfg.ingress.items[cfg.ingress.items.len - 1];
                if (in_rule_or and @as(isize, @intCast(indent)) > rule_or_indent) {
                    const val = try unquoteYaml(allocator, kv.val);
                    if (std.mem.eql(u8, kv.key, "httpHostHeader")) {
                        replaceOwned(allocator, &rule.host_header, val);
                    } else if (std.mem.eql(u8, kv.key, "noTLSVerify")) {
                        defer allocator.free(val);
                        rule.no_tls_verify = parseBoolLoose(val) catch return error.InvalidConfig;
                    } else {
                        allocator.free(val);
                    }
                } else {
                    in_rule_or = false;
                    rule_or_indent = -1;
                    if (std.mem.eql(u8, kv.key, "originRequest")) {
                        in_rule_or = true;
                        rule_or_indent = @intCast(indent);
                    } else {
                        const val = try unquoteYaml(allocator, kv.val);
                        if (std.mem.eql(u8, kv.key, "hostname")) {
                            replaceOwned(allocator, &rule.hostname, val);
                        } else if (std.mem.eql(u8, kv.key, "path")) {
                            replaceOwned(allocator, &rule.path, val);
                        } else if (std.mem.eql(u8, kv.key, "service")) {
                            replaceOwned(allocator, &rule.service, val);
                        } else {
                            allocator.free(val);
                        }
                    }
                }
                continue;
            }
        }

        const kv = splitYamlKV(trimmed) orelse return error.InvalidConfig;
        if (std.mem.eql(u8, kv.key, "originRequest")) {
            section = .top_or;
        } else if (std.mem.eql(u8, kv.key, "ingress")) {
            if (std.mem.eql(u8, kv.val, "[]")) {
                section = .root;
            } else {
                section = .ingress;
                item_indent = -1;
                in_rule_or = false;
                rule_or_indent = -1;
            }
        } else if (std.mem.eql(u8, kv.key, "tunnel")) {
            replaceOwned(allocator, &cfg.tunnel, try unquoteYaml(allocator, kv.val));
        } else if (std.mem.eql(u8, kv.key, "credentials-file") or std.mem.eql(u8, kv.key, "cred-file")) {
            replaceOwned(allocator, &cfg.credentials_file, try unquoteYaml(allocator, kv.val));
        } else if (std.mem.eql(u8, kv.key, "url")) {
            replaceOwned(allocator, &cfg.url, try unquoteYaml(allocator, kv.val));
        } else if (std.mem.eql(u8, kv.key, "token")) {
            replaceOwned(allocator, &cfg.token, try unquoteYaml(allocator, kv.val));
        } else if (std.mem.eql(u8, kv.key, "token-file")) {
            replaceOwned(allocator, &cfg.token_file, try unquoteYaml(allocator, kv.val));
        } else if (std.mem.eql(u8, kv.key, "http-host-header") or std.mem.eql(u8, kv.key, "host-header")) {
            replaceOwned(allocator, &cfg.host_header, try unquoteYaml(allocator, kv.val));
        } else if (std.mem.eql(u8, kv.key, "no-tls-verify")) {
            const val = try unquoteYaml(allocator, kv.val);
            defer allocator.free(val);
            cfg.no_tls_verify = parseBoolLoose(val) catch return error.InvalidConfig;
        } else {
            section = .skip;
        }
    }
    return cfg;
}

pub fn compileRule(allocator: std.mem.Allocator, raw: RawIngressRule, top_hh: []const u8, top_ntv: bool) !CompiledRule {
    const hn = try allocator.dupe(u8, std.mem.trim(u8, raw.hostname, " \t"));
    for (hn) |*ch| ch.* = std.ascii.toLower(ch.*);
    errdefer allocator.free(hn);

    const svc = std.mem.trim(u8, raw.service, " \t");
    const path = try allocator.dupe(u8, raw.path);
    errdefer allocator.free(path);
    const raw_svc = try allocator.dupe(u8, svc);
    errdefer allocator.free(raw_svc);
    const hh = try allocator.dupe(u8, if (raw.host_header.len > 0) raw.host_header else top_hh);
    errdefer allocator.free(hh);
    const ntv = if (raw.no_tls_verify) |v| v else top_ntv;

    if (svc.len >= 12 and std.ascii.eqlIgnoreCase(svc[0..12], "http_status:")) {
        const code = std.fmt.parseInt(u16, std.mem.trim(u8, svc[12..], " \t"), 10) catch return error.InvalidConfig;
        return .{ .hostname = hn, .path = path, .kind = .http_status, .target = null, .status_code = code, .host_header = hh, .no_tls_verify = ntv, .raw_service = raw_svc };
    }
    if (std.ascii.eqlIgnoreCase(svc, "hello_world")) {
        return .{ .hostname = hn, .path = path, .kind = .hello_world, .target = null, .status_code = 200, .host_header = hh, .no_tls_verify = ntv, .raw_service = raw_svc };
    }
    if (std.ascii.startsWithIgnoreCase(svc, "http://") or
        std.ascii.startsWithIgnoreCase(svc, "https://") or
        std.ascii.startsWithIgnoreCase(svc, "ws://") or
        std.ascii.startsWithIgnoreCase(svc, "wss://"))
    {
        const u = try parseOriginUrl(allocator, svc);
        return .{ .hostname = hn, .path = path, .kind = .http, .target = u, .status_code = 0, .host_header = hh, .no_tls_verify = ntv, .raw_service = raw_svc };
    }
    if (svc.len == 0 or std.mem.indexOf(u8, svc, "://") != null or std.ascii.eqlIgnoreCase(svc, "bastion")) {
        return .{ .hostname = hn, .path = path, .kind = .unsupported, .target = null, .status_code = 502, .host_header = hh, .no_tls_verify = ntv, .raw_service = raw_svc };
    }
    if (parseOriginUrl(allocator, svc)) |u| {
        return .{ .hostname = hn, .path = path, .kind = .http, .target = u, .status_code = 0, .host_header = hh, .no_tls_verify = ntv, .raw_service = raw_svc };
    } else |_| {
        return .{ .hostname = hn, .path = path, .kind = .unsupported, .target = null, .status_code = 502, .host_header = hh, .no_tls_verify = ntv, .raw_service = raw_svc };
    }
}

pub const IngressStore = struct {
    allocator: std.mem.Allocator,
    mu: std.Thread.Mutex = .{},
    version: i32 = 0,
    rules: []CompiledRule = &.{},
    has_local: bool = false,

    pub fn init(allocator: std.mem.Allocator) IngressStore {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *IngressStore) void {
        for (self.rules) |*r| r.deinit(self.allocator);
        if (self.rules.len > 0) self.allocator.free(self.rules);
    }

    pub fn setLocal(self: *IngressStore, raw_rules: []const RawIngressRule, top_hh: []const u8, top_ntv: bool) !void {
        var list = std.ArrayList(CompiledRule).init(self.allocator);
        errdefer {
            for (list.items) |*r| r.deinit(self.allocator);
            list.deinit();
        }
        for (raw_rules) |rr| {
            try list.append(try compileRule(self.allocator, rr, top_hh, top_ntv));
        }
        self.mu.lock();
        defer self.mu.unlock();
        for (self.rules) |*r| r.deinit(self.allocator);
        if (self.rules.len > 0) self.allocator.free(self.rules);
        self.rules = try list.toOwnedSlice();
        self.has_local = self.rules.len > 0;
    }

    pub fn applyRemoteJson(self: *IngressStore, version: i32, raw_json: []const u8) !i32 {
        self.mu.lock();
        defer self.mu.unlock();
        if (version <= self.version) return self.version;

        const parsed = try std.json.parseFromSlice(struct {
            originRequest: struct {
                httpHostHeader: []const u8 = "",
                noTLSVerify: ?bool = null,
            } = .{},
            ingress: []const struct {
                hostname: []const u8 = "",
                path: []const u8 = "",
                service: []const u8 = "",
                originRequest: struct {
                    httpHostHeader: []const u8 = "",
                    noTLSVerify: ?bool = null,
                } = .{},
            } = &.{},
        }, self.allocator, raw_json, .{ .ignore_unknown_fields = true });
        defer parsed.deinit();

        const top_ntv = parsed.value.originRequest.noTLSVerify orelse false;
        var list = std.ArrayList(CompiledRule).init(self.allocator);
        errdefer {
            for (list.items) |*r| r.deinit(self.allocator);
            list.deinit();
        }
        for (parsed.value.ingress) |ir| {
            const rr = RawIngressRule{
                .hostname = @constCast(ir.hostname),
                .path = @constCast(ir.path),
                .service = @constCast(ir.service),
                .host_header = @constCast(ir.originRequest.httpHostHeader),
                .no_tls_verify = ir.originRequest.noTLSVerify,
            };
            try list.append(try compileRule(self.allocator, rr, parsed.value.originRequest.httpHostHeader, top_ntv));
        }

        if (list.items.len > 0) {
            for (self.rules) |*r| r.deinit(self.allocator);
            if (self.rules.len > 0) self.allocator.free(self.rules);
            self.rules = try list.toOwnedSlice();
        } else {
            list.deinit();
        }
        self.version = version;
        return self.version;
    }

    pub fn matchRule(self: *IngressStore, req_host: []const u8, req_path: []const u8, allocator: std.mem.Allocator) ?struct {
        rule: MatchedRule,
        owned_host: []u8,
        owned_hh: []u8,
        owned_header: []u8,
        pub fn deinit(x: *@This(), a: std.mem.Allocator) void {
            if (x.owned_host.len > 0) a.free(x.owned_host);
            if (x.owned_hh.len > 0) a.free(x.owned_hh);
            if (x.owned_header.len > 0) a.free(x.owned_header);
        }
    } {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.rules.len == 0) return null;

        var host_only = std.mem.trim(u8, req_host, " \t");
        if (host_only.len > 0 and host_only[0] == '[') {
            if (std.mem.indexOfScalar(u8, host_only, ']')) |rb| host_only = host_only[1..rb];
        } else if (std.mem.lastIndexOfScalar(u8, host_only, ':')) |colon| {
            host_only = host_only[0..colon];
        }

        for (self.rules) |*r| {
            const host_ok = r.hostname.len == 0 or std.mem.eql(u8, r.hostname, "*") or matchHost(r.hostname, host_only);
            const path_ok = r.path.len == 0 or matchPathSimple(r.path, req_path);
            if (host_ok and path_ok) {
                const empty: []u8 = &.{};
                const oh: []u8 = if (r.target) |t| allocator.dupe(u8, t.host) catch return null else empty;
                const ohh: []u8 = if (r.target) |t| allocator.dupe(u8, t.host_header) catch {
                    if (oh.len > 0) allocator.free(oh);
                    return null;
                } else empty;
                const hdr: []u8 = if (r.host_header.len > 0) allocator.dupe(u8, r.host_header) catch {
                    if (oh.len > 0) allocator.free(oh);
                    if (ohh.len > 0) allocator.free(ohh);
                    return null;
                } else empty;
                return .{
                    .rule = .{
                        .kind = r.kind,
                        .target = if (r.target) |t| .{
                            .scheme = t.scheme,
                            .host = oh,
                            .host_header = ohh,
                            .port = t.port,
                            .is_tls = t.is_tls,
                        } else null,
                        .status_code = r.status_code,
                        .host_header = hdr,
                        .no_tls_verify = r.no_tls_verify,
                    },
                    .owned_host = oh,
                    .owned_hh = ohh,
                    .owned_header = hdr,
                };
            }
        }
        return null;
    }

    pub fn firstPublicHostname(self: *IngressStore, allocator: std.mem.Allocator) ?[]u8 {
        self.mu.lock();
        defer self.mu.unlock();
        for (self.rules) |*r| {
            if (r.hostname.len > 0 and std.mem.indexOfScalar(u8, r.hostname, '*') == null) {
                return allocator.dupe(u8, r.hostname) catch return null;
            }
        }
        return null;
    }
};

fn matchHost(rule_host: []const u8, req_host: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(rule_host, req_host)) return true;
    if (std.mem.startsWith(u8, rule_host, "*.")) {
        const suffix = rule_host[1..];
        if (req_host.len > suffix.len and std.ascii.eqlIgnoreCase(req_host[req_host.len - suffix.len ..], suffix)) {
            return true;
        }
    }
    return false;
}

fn matchPathSimple(pattern: []const u8, path: []const u8) bool {
    if (pattern.len > 0 and pattern[0] == '^') {
        const p = pattern[1..];
        if (p.len > 0 and p[p.len - 1] == '$') {
            return std.mem.eql(u8, path, p[0 .. p.len - 1]);
        }
        return std.mem.startsWith(u8, path, p);
    }
    if (pattern.len > 0 and pattern[pattern.len - 1] == '$') {
        return std.mem.endsWith(u8, path, pattern[0 .. pattern.len - 1]);
    }
    return std.mem.indexOf(u8, path, pattern) != null;
}

// === Header helpers matching connection/header.go ===

pub const HeaderPair = struct {
    name: []const u8,
    val: []const u8,
};

pub fn isControlResponseHeader(name: []const u8) bool {
    if (name.len > 0 and name[0] == ':') return true;
    return std.ascii.startsWithIgnoreCase(name, "cf-int-") or
        std.ascii.startsWithIgnoreCase(name, "cf-cloudflared-") or
        std.ascii.startsWithIgnoreCase(name, "cf-proxy-");
}

pub fn isWebsocketClientHeader(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "sec-websocket-accept") or
        std.ascii.eqlIgnoreCase(name, "connection") or
        std.ascii.eqlIgnoreCase(name, "upgrade");
}

pub fn serializeHeadersB64(allocator: std.mem.Allocator, headers: []const HeaderPair) ![]u8 {
    var out = std.ArrayList(u8).init(allocator);
    errdefer out.deinit();
    const enc = std.base64.standard_no_pad.Encoder;
    for (headers) |h| {
        if (isControlResponseHeader(h.name) and !isWebsocketClientHeader(h.name)) continue;
        if (out.items.len > 0) try out.append(';');
        const nl = enc.calcSize(h.name.len);
        const npos = out.items.len;
        try out.resize(npos + nl);
        _ = enc.encode(out.items[npos .. npos + nl], h.name);
        try out.append(':');
        const vl = enc.calcSize(h.val.len);
        const vpos = out.items.len;
        try out.resize(vpos + vl);
        _ = enc.encode(out.items[vpos .. vpos + vl], h.val);
    }
    return out.toOwnedSlice();
}

// === Quick Tunnel provisioner (POST https://api.trycloudflare.com/tunnel) ===

pub fn provisionQuickTunnel(allocator: std.mem.Allocator, tls_ctx: *c.cf_tls_ctx) !struct { creds: TunnelCreds, url: []u8 } {
    const addrs = try dns.resolveHost(allocator, "api.trycloudflare.com", 443);
    defer allocator.free(addrs);

    var fd = net_os.INVALID_SOCKET;
    for (addrs) |a| {
        fd = net_os.connectWithTimeout(a, 10_000) catch continue;
        break;
    }
    if (fd == net_os.INVALID_SOCKET) return error.QuickTunnelConnectFailed;
    defer net_os.closeSocket(fd);
    net_os.setNonBlocking(fd, false);

    const tls = c.cf_tls_new(tls_ctx, net_os.fdToCInt(fd), "api.trycloudflare.com") orelse return error.TlsCreateFailed;
    defer c.cf_tls_free(tls);
    defer c.cf_tls_shutdown(tls);

    var want: c_int = 0;
    while (true) {
        const rc = c.cf_tls_handshake(tls, &want);
        if (rc == 1) break;
        if (rc < 0) return error.TlsHandshakeFailed;
    }

    const req = "POST /tunnel HTTP/1.1\r\n" ++
        "Host: api.trycloudflare.com\r\n" ++
        "Content-Type: application/json\r\n" ++
        "Content-Length: 0\r\n" ++
        "User-Agent: cloudflared/" ++ VERSION ++ "\r\n" ++
        "Connection: close\r\n\r\n";

    var off: usize = 0;
    while (off < req.len) {
        const n = c.cf_tls_write(tls, req[off..].ptr, req.len - off);
        if (n <= 0) return error.TlsWriteFailed;
        off += @intCast(n);
    }

    var resp = std.ArrayList(u8).init(allocator);
    defer resp.deinit();
    var buf: [4096]u8 = undefined;
    while (resp.items.len < 1024 * 1024) {
        const n = c.cf_tls_read(tls, &buf, buf.len);
        if (n == -2 or n == -3) continue;
        if (n == 0) break;
        if (n < 0) {
            if (resp.items.len > 0) break;
            return error.TlsReadFailed;
        }
        try resp.appendSlice(buf[0..@intCast(n)]);
    }

    const sep = std.mem.indexOf(u8, resp.items, "\r\n\r\n") orelse return error.BadQuickTunnelResponse;
    const hdr = resp.items[0..sep];
    const raw_body = resp.items[sep + 4 ..];

    const body_owned = if (std.ascii.indexOfIgnoreCase(hdr, "transfer-encoding: chunked") != null)
        try decodeChunked(allocator, raw_body)
    else
        try allocator.dupe(u8, raw_body);
    defer allocator.free(body_owned);

    const status_line_end = std.mem.indexOf(u8, hdr, "\r\n") orelse hdr.len;
    const status_line = hdr[0..status_line_end];
    if (std.mem.indexOfScalar(u8, status_line, ' ')) |sp1| {
        const after = std.mem.trimLeft(u8, status_line[sp1 + 1 ..], " ");
        const sp2 = std.mem.indexOfScalar(u8, after, ' ') orelse after.len;
        const code = std.fmt.parseInt(u16, after[0..sp2], 10) catch 0;
        if (code < 200 or code >= 300) {
            const snippet = std.mem.trim(u8, body_owned[0..@min(body_owned.len, 200)], " \t\r\n");
            var retry_after: ?[]const u8 = null;
            var hit = std.mem.splitSequence(u8, hdr, "\r\n");
            _ = hit.next();
            while (hit.next()) |line| {
                const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
                const name = std.mem.trim(u8, line[0..colon], " \t");
                if (std.ascii.eqlIgnoreCase(name, "retry-after")) {
                    const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
                    if (val.len > 0) retry_after = val;
                    break;
                }
            }
            if (retry_after) |ra| {
                std.log.err("Quick Tunnel API returned HTTP {d} (retry-after: {s}s): {s}", .{ code, ra, snippet });
            } else {
                std.log.err("Quick Tunnel API returned HTTP {d}: {s}", .{ code, snippet });
            }
            return error.QuickTunnelHttpError;
        }
    }

    const parsed = try std.json.parseFromSlice(struct {
        success: bool = false,
        result: struct {
            id: []const u8 = "",
            hostname: []const u8 = "",
            account_tag: []const u8 = "",
            secret: []const u8 = "",
        } = .{},
    }, allocator, body_owned, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();

    if (!parsed.value.success or parsed.value.result.id.len == 0) return error.QuickTunnelApiFailed;
    const tid = try parseUuid(parsed.value.result.id);
    const secret = try decodeBase64Flexible(allocator, parsed.value.result.secret);
    errdefer allocator.free(secret);
    const url_str = if (std.mem.startsWith(u8, parsed.value.result.hostname, "https://"))
        try allocator.dupe(u8, parsed.value.result.hostname)
    else
        try std.fmt.allocPrint(allocator, "https://{s}", .{parsed.value.result.hostname});

    return .{
        .creds = .{
            .account_tag = try allocator.dupe(u8, parsed.value.result.account_tag),
            .tunnel_id = tid,
            .secret = secret,
            .endpoint = try allocator.dupe(u8, ""),
        },
        .url = url_str,
    };
}

pub fn decodeChunked(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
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
        if (pos + 2 <= raw.len and raw[pos] == '\r' and raw[pos + 1] == '\n') pos += 2;
    }
    return out.toOwnedSlice();
}

// === Tests ===

test "parseOriginUrl ws/wss/http/scheme-less" {
    const a = std.testing.allocator;
    const cases = [_]struct { in: []const u8, scheme: []const u8, host: []const u8, port: u16 }{
        .{ .in = "localhost:8088", .scheme = "http", .host = "localhost", .port = 8088 },
        .{ .in = ":8088", .scheme = "http", .host = "localhost", .port = 8088 },
        .{ .in = "ws://127.0.0.1:9000/ws", .scheme = "http", .host = "127.0.0.1", .port = 9000 },
        .{ .in = "wss://[::1]:8443", .scheme = "https", .host = "::1", .port = 8443 },
    };
    for (cases) |tc| {
        var u = try parseOriginUrl(a, tc.in);
        defer u.deinit(a);
        try std.testing.expectEqualStrings(tc.scheme, u.scheme);
        try std.testing.expectEqualStrings(tc.host, u.host);
        try std.testing.expectEqual(tc.port, u.port);
    }
    try std.testing.expectError(error.UnsupportedScheme, parseOriginUrl(a, "ftp://localhost:21"));
}

test "parseConfigYaml windows config" {
    const a = std.testing.allocator;
    const y = "\xef\xbb\xbftunnel: 174ff2eb-119d-4fa9-a012-d679855a4960\r\n" ++
        "credentials-file: C:/Users/work/.cloudflared/174ff2eb-119d-4fa9-a012-d679855a4960.json\r\n\r\n" ++
        "ingress:\r\n" ++
        "  - hostname: micaps-web.pplx.io\r\n" ++
        "    service: ws://localhost:8088\r\n" ++
        "  - service: http_status:404\r\n";
    var cfg = try parseConfigYaml(a, y, "config.yml");
    defer cfg.deinit(a);
    try std.testing.expectEqualStrings("174ff2eb-119d-4fa9-a012-d679855a4960", cfg.tunnel);
    try std.testing.expectEqual(@as(usize, 2), cfg.ingress.items.len);
    var store = IngressStore.init(a);
    defer store.deinit();
    try store.setLocal(cfg.ingress.items, "", false);
    var m1 = store.matchRule("micaps-web.pplx.io", "/ws", a).?;
    defer m1.deinit(a);
    try std.testing.expectEqual(ServiceKind.http, m1.rule.kind);
    try std.testing.expectEqual(@as(u16, 8088), m1.rule.target.?.port);
    var m2 = store.matchRule("other.pplx.io", "/", a).?;
    defer m2.deinit(a);
    try std.testing.expectEqual(ServiceKind.http_status, m2.rule.kind);
    try std.testing.expectEqual(@as(u16, 404), m2.rule.status_code);
}
