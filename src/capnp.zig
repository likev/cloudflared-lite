const std = @import("std");

pub const REGISTRATION_SERVER_ID: u64 = 0xf71695ec7fe85497;
pub const CONFIGURATION_MANAGER_ID: u64 = 0xb48edfbdaa25db04;
pub const CLOUDFLARED_SERVER_ID: u64 = 0xf548cef9dea2a4a1;

pub const METHOD_REGISTER_CONNECTION: u16 = 0;
pub const METHOD_UNREGISTER_CONNECTION: u16 = 1;
pub const METHOD_UPDATE_LOCAL_CONFIG: u16 = 2;
pub const METHOD_UPDATE_CONFIGURATION: u16 = 0;

pub const DATA_STREAM_SIG = [6]u8{ 0x0A, 0x36, 0xCD, 0x12, 0xA1, 0x3E };
pub const RPC_STREAM_SIG = [6]u8{ 0x52, 0xBB, 0x82, 0x5C, 0xDB, 0x65 };
pub const PROTOCOL_VERSION = "01";

pub const ConnectionType = enum(u16) {
    http = 0,
    websocket = 1,
    tcp = 2,
    _,
};

pub const Metadata = struct {
    key: []const u8,
    val: []const u8,
};

pub const ConnectRequest = struct {
    dest: []const u8,
    conn_type: ConnectionType,
    metadata: []Metadata,
};

pub const RegistrationResult = union(enum) {
    ok: struct {
        uuid: [16]u8,
        location_name: []const u8,
        remotely_managed: bool,
    },
    err: struct {
        cause: []const u8,
        retry_after_ns: i64,
        should_retry: bool,
    },
};

pub const RpcMsg = union(enum) {
    return_results: struct {
        answer_id: u32,
        msg: Reader,
        payload_content: ?StructRef,
    },
    return_exception: struct {
        answer_id: u32,
        reason: []const u8,
    },
    return_empty: struct {
        answer_id: u32,
        which: u16,
    },
    call: struct {
        question_id: u32,
        interface_id: u64,
        method_id: u16,
        msg: Reader,
        params_content: ?StructRef,
    },
    bootstrap: struct {
        question_id: u32,
    },
    finish: struct {
        question_id: u32,
    },
    abort: struct {
        reason: []const u8,
    },
    other: u16,
};

// === Single-segment Cap'n Proto Builder ===

pub const Builder = struct {
    words: std.ArrayList(u64),

    pub fn init(allocator: std.mem.Allocator) Builder {
        return .{ .words = std.ArrayList(u64).init(allocator) };
    }

    pub fn deinit(self: *Builder) void {
        self.words.deinit();
    }

    pub fn allocWords(self: *Builder, count: usize) !usize {
        const idx = self.words.items.len;
        try self.words.appendNTimes(0, count);
        return idx;
    }

    pub fn wordBytes(self: *Builder, word_idx: usize) *[8]u8 {
        return @ptrCast(&self.words.items[word_idx]);
    }

    pub fn writeStructPtr(self: *Builder, ptr_word_idx: usize, target_word_idx: usize, data_words: u16, ptr_words: u16) void {
        const offset: i64 = @as(i64, @intCast(target_word_idx)) - @as(i64, @intCast(ptr_word_idx + 1));
        const off_bits: u64 = @as(u32, @bitCast(@as(i32, @intCast(offset))));
        const word: u64 = ((off_bits & 0x3fff_ffff) << 2) |
            (@as(u64, data_words) << 32) |
            (@as(u64, ptr_words) << 48);
        self.words.items[ptr_word_idx] = word;
    }

    pub fn writeListPtr(self: *Builder, ptr_word_idx: usize, target_word_idx: usize, elem_size: u3, count: u32) void {
        const offset: i64 = @as(i64, @intCast(target_word_idx)) - @as(i64, @intCast(ptr_word_idx + 1));
        const off_bits: u64 = @as(u32, @bitCast(@as(i32, @intCast(offset))));
        const word: u64 = 1 |
            ((off_bits & 0x3fff_ffff) << 2) |
            (@as(u64, elem_size) << 32) |
            (@as(u64, count) << 35);
        self.words.items[ptr_word_idx] = word;
    }

    pub fn writeCompositeTag(self: *Builder, tag_word_idx: usize, elem_count: u32, data_words: u16, ptr_words: u16) void {
        const word: u64 = (@as(u64, elem_count) << 2) |
            (@as(u64, data_words) << 32) |
            (@as(u64, ptr_words) << 48);
        self.words.items[tag_word_idx] = word;
    }

    pub fn setData(self: *Builder, ptr_word_idx: usize, bytes: []const u8) !void {
        const word_count = (bytes.len + 7) / 8;
        const target = try self.allocWords(word_count);
        if (bytes.len > 0) {
            const dst: [*]u8 = @ptrCast(self.words.items[target..].ptr);
            @memcpy(dst[0..bytes.len], bytes);
        }
        self.writeListPtr(ptr_word_idx, target, 2, @intCast(bytes.len));
    }

    pub fn setText(self: *Builder, ptr_word_idx: usize, text: []const u8) !void {
        const total = text.len + 1; // NUL terminator included in count
        const word_count = (total + 7) / 8;
        const target = try self.allocWords(word_count);
        const dst: [*]u8 = @ptrCast(self.words.items[target..].ptr);
        if (text.len > 0) {
            @memcpy(dst[0..text.len], text);
        }
        dst[text.len] = 0;
        self.writeListPtr(ptr_word_idx, target, 2, @intCast(total));
    }

    pub fn setU8(self: *Builder, struct_base: usize, byte_off: usize, val: u8) void {
        const ptr: [*]u8 = @ptrCast(self.words.items[struct_base..].ptr);
        ptr[byte_off] = val;
    }

    pub fn setU16(self: *Builder, struct_base: usize, byte_off: usize, val: u16) void {
        const ptr: [*]u8 = @ptrCast(self.words.items[struct_base..].ptr);
        std.mem.writeInt(u16, ptr[byte_off..][0..2], val, .little);
    }

    pub fn setU32(self: *Builder, struct_base: usize, byte_off: usize, val: u32) void {
        const ptr: [*]u8 = @ptrCast(self.words.items[struct_base..].ptr);
        std.mem.writeInt(u32, ptr[byte_off..][0..4], val, .little);
    }

    pub fn setI32(self: *Builder, struct_base: usize, byte_off: usize, val: i32) void {
        const ptr: [*]u8 = @ptrCast(self.words.items[struct_base..].ptr);
        std.mem.writeInt(i32, ptr[byte_off..][0..4], val, .little);
    }

    pub fn setU64(self: *Builder, struct_base: usize, byte_off: usize, val: u64) void {
        const ptr: [*]u8 = @ptrCast(self.words.items[struct_base..].ptr);
        std.mem.writeInt(u64, ptr[byte_off..][0..8], val, .little);
    }

    pub fn setBit(self: *Builder, struct_base: usize, bit_off: usize, val: bool) void {
        const byte_off = bit_off / 8;
        const bit_idx: u3 = @intCast(bit_off % 8);
        const ptr: [*]u8 = @ptrCast(self.words.items[struct_base..].ptr);
        if (val) {
            ptr[byte_off] |= (@as(u8, 1) << bit_idx);
        } else {
            ptr[byte_off] &= ~(@as(u8, 1) << bit_idx);
        }
    }

    pub fn allocRootStruct(self: *Builder, data_words: u16, ptr_words: u16) !usize {
        _ = try self.allocWords(1); // word 0 is root pointer
        const base = try self.allocWords(data_words + ptr_words);
        self.writeStructPtr(0, base, data_words, ptr_words);
        return base;
    }

    pub fn allocSubStruct(self: *Builder, ptr_word_idx: usize, data_words: u16, ptr_words: u16) !usize {
        const base = try self.allocWords(data_words + ptr_words);
        self.writeStructPtr(ptr_word_idx, base, data_words, ptr_words);
        return base;
    }

    pub fn finishFramed(self: *Builder, allocator: std.mem.Allocator) ![]u8 {
        const nwords: u32 = @intCast(self.words.items.len);
        const seg_bytes = self.words.items.len * 8;
        const out = try allocator.alloc(u8, 8 + seg_bytes);
        std.mem.writeInt(u32, out[0..4], 0, .little); // segCount - 1 = 0
        std.mem.writeInt(u32, out[4..8], nwords, .little);
        for (self.words.items, 0..) |w, i| {
            std.mem.writeInt(u64, out[8 + i * 8 ..][0..8], w, .little);
        }
        return out;
    }
};

// === Multi-segment Cap'n Proto Reader ===

pub const StructRef = struct {
    seg: usize,
    data_start: usize, // byte offset within segment
    data_size: usize,
    ptr_start: usize, // byte offset within segment
    ptr_count: usize,
};

pub const ListRef = struct {
    seg: usize,
    start: usize, // byte offset
    elem_size: u3,
    count: usize,
    // For composite lists (elem_size == 7):
    elem_data_bytes: usize = 0,
    elem_ptr_count: usize = 0,
};

pub const Reader = struct {
    raw: []const u8,
    segments: []const []const u8,
    owns_segments: bool,
    allocator: ?std.mem.Allocator,

    pub fn decode(allocator: std.mem.Allocator, buf: []const u8) !struct { reader: Reader, consumed: usize } {
        if (buf.len < 8) return error.NeedMoreData;
        const seg_count: usize = @as(usize, std.mem.readInt(u32, buf[0..4], .little)) + 1;
        if (seg_count == 0 or seg_count > 512) return error.InvalidCapnp;
        const header_words_bytes = 4 + seg_count * 4;
        const header_bytes = if (seg_count % 2 == 0) header_words_bytes + 4 else header_words_bytes;
        if (buf.len < header_bytes) return error.NeedMoreData;

        var total_bytes: usize = 0;
        var i: usize = 0;
        while (i < seg_count) : (i += 1) {
            const wlen: usize = std.mem.readInt(u32, buf[4 + i * 4 ..][0..4], .little);
            if (wlen > 16 * 1024 * 1024) return error.InvalidCapnp;
            total_bytes += wlen * 8;
        }
        if (buf.len < header_bytes + total_bytes) return error.NeedMoreData;

        const segs = try allocator.alloc([]const u8, seg_count);
        var off: usize = header_bytes;
        i = 0;
        while (i < seg_count) : (i += 1) {
            const wlen: usize = std.mem.readInt(u32, buf[4 + i * 4 ..][0..4], .little);
            const blen = wlen * 8;
            segs[i] = buf[off .. off + blen];
            off += blen;
        }
        return .{
            .reader = .{
                .raw = buf[0..off],
                .segments = segs,
                .owns_segments = true,
                .allocator = allocator,
            },
            .consumed = off,
        };
    }

    pub fn deinit(self: *Reader) void {
        if (self.owns_segments) {
            if (self.allocator) |a| {
                a.free(self.segments);
            }
            self.owns_segments = false;
        }
    }

    fn resolvePtr(self: *const Reader, seg_idx: usize, ptr_byte_off: usize) !struct { seg: usize, word: u64, target_byte_off: usize } {
        var cur_seg = seg_idx;
        var cur_off = ptr_byte_off;
        var hops: usize = 0;
        while (hops < 8) : (hops += 1) {
            if (cur_seg >= self.segments.len) return error.InvalidCapnp;
            const seg = self.segments[cur_seg];
            if (cur_off + 8 > seg.len) return error.InvalidCapnp;
            const w = std.mem.readInt(u64, seg[cur_off..][0..8], .little);
            if (w == 0) return .{ .seg = cur_seg, .word = 0, .target_byte_off = 0 };
            const tag = w & 3;
            if (tag == 2) {
                // Far pointer
                const double_far = ((w >> 2) & 1) != 0;
                const landing_words: usize = @intCast((w >> 3) & 0x1fff_ffff);
                const target_seg: usize = @intCast(w >> 32);
                const landing_off = landing_words * 8;
                if (target_seg >= self.segments.len or landing_off + 8 > self.segments[target_seg].len) {
                    return error.InvalidCapnp;
                }
                if (double_far) {
                    if (landing_off + 16 > self.segments[target_seg].len) return error.InvalidCapnp;
                    const pad = std.mem.readInt(u64, self.segments[target_seg][landing_off..][0..8], .little);
                    const tag_word = std.mem.readInt(u64, self.segments[target_seg][landing_off + 8 ..][0..8], .little);
                    const pad_off: usize = @as(usize, @intCast((pad >> 3) & 0x1fff_ffff)) * 8;
                    const pad_seg: usize = @intCast(pad >> 32);
                    return .{ .seg = pad_seg, .word = tag_word, .target_byte_off = pad_off };
                }
                cur_seg = target_seg;
                cur_off = landing_off;
                continue;
            }
            const off30: i32 = (@as(i32, @bitCast(@as(u32, @truncate(w))))) >> 2;
            const target_signed: i64 = @as(i64, @intCast(cur_off + 8)) + @as(i64, off30) * 8;
            if (target_signed < 0) return error.InvalidCapnp;
            return .{ .seg = cur_seg, .word = w, .target_byte_off = @intCast(target_signed) };
        }
        return error.InvalidCapnp;
    }

    pub fn rootStruct(self: *const Reader) !?StructRef {
        return self.readStructPtrAt(0, 0);
    }

    pub fn readStructPtrAt(self: *const Reader, seg_idx: usize, ptr_byte_off: usize) !?StructRef {
        const res = try self.resolvePtr(seg_idx, ptr_byte_off);
        if (res.word == 0) return null;
        if ((res.word & 3) != 0) return error.InvalidCapnp;
        const data_words: usize = @intCast((res.word >> 32) & 0xffff);
        const ptr_words: usize = @intCast((res.word >> 48) & 0xffff);
        const data_size = data_words * 8;
        const ptr_size = ptr_words * 8;
        if (res.seg >= self.segments.len or res.target_byte_off + data_size + ptr_size > self.segments[res.seg].len) {
            return error.InvalidCapnp;
        }
        return StructRef{
            .seg = res.seg,
            .data_start = res.target_byte_off,
            .data_size = data_size,
            .ptr_start = res.target_byte_off + data_size,
            .ptr_count = ptr_words,
        };
    }

    pub fn readListPtrAt(self: *const Reader, seg_idx: usize, ptr_byte_off: usize) !?ListRef {
        const res = try self.resolvePtr(seg_idx, ptr_byte_off);
        if (res.word == 0) return null;
        if ((res.word & 3) != 1) return error.InvalidCapnp;
        const elem_size: u3 = @truncate((res.word >> 32) & 7);
        const raw_count: usize = @intCast(res.word >> 35);
        const seg = self.segments[res.seg];
        if (elem_size == 7) {
            const total_bytes = raw_count * 8;
            if (res.target_byte_off + 8 > seg.len or res.target_byte_off + 8 + total_bytes > seg.len) {
                return error.InvalidCapnp;
            }
            const tag = std.mem.readInt(u64, seg[res.target_byte_off..][0..8], .little);
            const elem_count: usize = @intCast((tag >> 2) & 0x3fff_ffff);
            const dw: usize = @intCast((tag >> 32) & 0xffff);
            const pw: usize = @intCast((tag >> 48) & 0xffff);
            if (elem_count * (dw + pw) > raw_count) return error.InvalidCapnp;
            return ListRef{
                .seg = res.seg,
                .start = res.target_byte_off + 8,
                .elem_size = 7,
                .count = elem_count,
                .elem_data_bytes = dw * 8,
                .elem_ptr_count = pw,
            };
        }
        const byte_len: usize = switch (elem_size) {
            0 => 0,
            1 => (raw_count + 7) / 8,
            2 => raw_count,
            3 => raw_count * 2,
            4 => raw_count * 4,
            5 => raw_count * 8,
            6 => raw_count * 8,
            7 => unreachable,
        };
        if (res.target_byte_off + byte_len > seg.len) return error.InvalidCapnp;
        return ListRef{
            .seg = res.seg,
            .start = res.target_byte_off,
            .elem_size = elem_size,
            .count = raw_count,
        };
    }

    pub fn getU8(self: *const Reader, s: StructRef, off: usize) u8 {
        if (off + 1 > s.data_size) return 0;
        return self.segments[s.seg][s.data_start + off];
    }

    pub fn getU16(self: *const Reader, s: StructRef, off: usize) u16 {
        if (off + 2 > s.data_size) return 0;
        return std.mem.readInt(u16, self.segments[s.seg][s.data_start + off ..][0..2], .little);
    }

    pub fn getU32(self: *const Reader, s: StructRef, off: usize) u32 {
        if (off + 4 > s.data_size) return 0;
        return std.mem.readInt(u32, self.segments[s.seg][s.data_start + off ..][0..4], .little);
    }

    pub fn getI32(self: *const Reader, s: StructRef, off: usize) i32 {
        if (off + 4 > s.data_size) return 0;
        return std.mem.readInt(i32, self.segments[s.seg][s.data_start + off ..][0..4], .little);
    }

    pub fn getU64(self: *const Reader, s: StructRef, off: usize) u64 {
        if (off + 8 > s.data_size) return 0;
        return std.mem.readInt(u64, self.segments[s.seg][s.data_start + off ..][0..8], .little);
    }

    pub fn getI64(self: *const Reader, s: StructRef, off: usize) i64 {
        return @bitCast(self.getU64(s, off));
    }

    pub fn getBit(self: *const Reader, s: StructRef, bit_off: usize) bool {
        const byte_off = bit_off / 8;
        if (byte_off >= s.data_size) return false;
        const bit_idx: u3 = @intCast(bit_off % 8);
        return (self.segments[s.seg][s.data_start + byte_off] & (@as(u8, 1) << bit_idx)) != 0;
    }

    pub fn getStructPtr(self: *const Reader, s: StructRef, ptr_idx: usize) !?StructRef {
        if (ptr_idx >= s.ptr_count) return null;
        return self.readStructPtrAt(s.seg, s.ptr_start + ptr_idx * 8);
    }

    pub fn getOptionalStructPtr(self: *const Reader, s: StructRef, ptr_idx: usize) !?StructRef {
        if (ptr_idx >= s.ptr_count) return null;
        const res = try self.resolvePtr(s.seg, s.ptr_start + ptr_idx * 8);
        if (res.word == 0 or (res.word & 3) == 3) return null; // null or interface/capability ptr
        return self.readStructPtrAt(s.seg, s.ptr_start + ptr_idx * 8);
    }

    pub fn getListPtr(self: *const Reader, s: StructRef, ptr_idx: usize) !?ListRef {
        if (ptr_idx >= s.ptr_count) return null;
        return self.readListPtrAt(s.seg, s.ptr_start + ptr_idx * 8);
    }

    pub fn getData(self: *const Reader, s: StructRef, ptr_idx: usize) ![]const u8 {
        const list = (try self.getListPtr(s, ptr_idx)) orelse return "";
        if (list.elem_size != 2) return error.InvalidCapnp;
        return self.segments[list.seg][list.start .. list.start + list.count];
    }

    pub fn getText(self: *const Reader, s: StructRef, ptr_idx: usize) ![]const u8 {
        const raw = try self.getData(s, ptr_idx);
        if (raw.len == 0) return "";
        if (raw[raw.len - 1] == 0) return raw[0 .. raw.len - 1];
        return raw;
    }

    pub fn listStructElem(self: *const Reader, list: ListRef, idx: usize) StructRef {
        _ = self;
        const stride = list.elem_data_bytes + list.elem_ptr_count * 8;
        const base = list.start + idx * stride;
        return .{
            .seg = list.seg,
            .data_start = base,
            .data_size = list.elem_data_bytes,
            .ptr_start = base + list.elem_data_bytes,
            .ptr_count = list.elem_ptr_count,
        };
    }
};

// === High-level tunnelrpc message encoders & decoders ===

pub fn encodeBootstrap(allocator: std.mem.Allocator, question_id: u32) ![]u8 {
    var b = Builder.init(allocator);
    defer b.deinit();
    const msg = try b.allocRootStruct(1, 1);
    b.setU16(msg, 0, 8); // Message.bootstrap
    const boot = try b.allocSubStruct(msg + 1, 1, 1);
    b.setU32(boot, 0, question_id);
    return b.finishFramed(allocator);
}

pub fn encodeRegisterConnection(
    allocator: std.mem.Allocator,
    question_id: u32,
    bootstrap_question_id: u32,
    account_tag: []const u8,
    tunnel_secret: []const u8,
    tunnel_id: [16]u8,
    conn_index: u8,
    client_id: [16]u8,
    local_ip: []const u8,
    version: []const u8,
    arch: []const u8,
    prev_attempts: u8,
) ![]u8 {
    var b = Builder.init(allocator);
    defer b.deinit();

    const msg = try b.allocRootStruct(1, 1);
    b.setU16(msg, 0, 2); // Message.call

    const call = try b.allocSubStruct(msg + 1, 3, 3);
    b.setU32(call, 0, question_id);
    b.setU16(call, 4, METHOD_REGISTER_CONNECTION);
    b.setU16(call, 6, 0); // sendResultsTo.caller
    b.setU64(call, 8, REGISTRATION_SERVER_ID);

    // target = promisedAnswer(bootstrap_question_id)
    const target = try b.allocSubStruct(call + 3, 1, 1);
    b.setU16(target, 4, 1); // promisedAnswer
    const pa = try b.allocSubStruct(target + 1, 1, 1);
    b.setU32(pa, 0, bootstrap_question_id);

    // params = Payload{0, 2}
    const payload = try b.allocSubStruct(call + 4, 0, 2);
    const params = try b.allocSubStruct(payload + 0, 1, 3);
    b.setU8(params, 0, conn_index);

    const auth = try b.allocSubStruct(params + 1, 0, 2);
    try b.setText(auth + 0, account_tag);
    try b.setData(auth + 1, tunnel_secret);

    try b.setData(params + 2, &tunnel_id);

    const opts = try b.allocSubStruct(params + 3, 1, 2);
    b.setBit(opts, 0, false); // replaceExisting
    b.setU8(opts, 1, 0); // compressionQuality
    b.setU8(opts, 2, prev_attempts);

    const ci = try b.allocSubStruct(opts + 1, 0, 4);
    try b.setData(ci + 0, &client_id);
    try b.setText(ci + 2, version);
    try b.setText(ci + 3, arch);

    if (local_ip.len > 0) {
        try b.setData(opts + 2, local_ip);
    }

    return b.finishFramed(allocator);
}

pub fn encodeUpdateLocalConfiguration(
    allocator: std.mem.Allocator,
    question_id: u32,
    bootstrap_question_id: u32,
    config_json: []const u8,
) ![]u8 {
    var b = Builder.init(allocator);
    defer b.deinit();

    const msg = try b.allocRootStruct(1, 1);
    b.setU16(msg, 0, 2); // Message.call
    const call = try b.allocSubStruct(msg + 1, 3, 3);
    b.setU32(call, 0, question_id);
    b.setU16(call, 4, METHOD_UPDATE_LOCAL_CONFIG);
    b.setU16(call, 6, 0);
    b.setU64(call, 8, REGISTRATION_SERVER_ID);

    const target = try b.allocSubStruct(call + 3, 1, 1);
    b.setU16(target, 4, 1);
    const pa = try b.allocSubStruct(target + 1, 1, 1);
    b.setU32(pa, 0, bootstrap_question_id);

    const payload = try b.allocSubStruct(call + 4, 0, 2);
    const params = try b.allocSubStruct(payload + 0, 0, 1);
    try b.setData(params + 0, config_json);
    return b.finishFramed(allocator);
}

pub fn encodeUnregisterConnection(
    allocator: std.mem.Allocator,
    question_id: u32,
    bootstrap_question_id: u32,
) ![]u8 {
    var b = Builder.init(allocator);
    defer b.deinit();

    const msg = try b.allocRootStruct(1, 1);
    b.setU16(msg, 0, 2); // Message.call
    const call = try b.allocSubStruct(msg + 1, 3, 3);
    b.setU32(call, 0, question_id);
    b.setU16(call, 4, METHOD_UNREGISTER_CONNECTION);
    b.setU16(call, 6, 0);
    b.setU64(call, 8, REGISTRATION_SERVER_ID);

    const target = try b.allocSubStruct(call + 3, 1, 1);
    b.setU16(target, 4, 1);
    const pa = try b.allocSubStruct(target + 1, 1, 1);
    b.setU32(pa, 0, bootstrap_question_id);

    const payload = try b.allocSubStruct(call + 4, 0, 2);
    _ = try b.allocSubStruct(payload + 0, 0, 0);
    return b.finishFramed(allocator);
}

pub fn encodeFinish(allocator: std.mem.Allocator, question_id: u32) ![]u8 {
    var b = Builder.init(allocator);
    defer b.deinit();
    const msg = try b.allocRootStruct(1, 1);
    b.setU16(msg, 0, 4); // Message.finish
    const fin = try b.allocSubStruct(msg + 1, 1, 0);
    b.setU32(fin, 0, question_id);
    return b.finishFramed(allocator);
}

pub fn encodeBootstrapReturn(allocator: std.mem.Allocator, answer_id: u32, export_id: u32) ![]u8 {
    var b = Builder.init(allocator);
    defer b.deinit();
    const msg = try b.allocRootStruct(1, 1);
    b.setU16(msg, 0, 3); // Message.return
    const ret = try b.allocSubStruct(msg + 1, 2, 1);
    b.setU32(ret, 0, answer_id);
    b.setU16(ret, 6, 0); // results
    const payload = try b.allocSubStruct(ret + 2, 0, 2);
    // content = capability pointer (tag 3 = interface, index 0 into capTable)
    b.words.items[payload + 0] = 3; // cap index 0
    // capTable = composite list of 1 CapDescriptor{1, 1}
    const tag_word = try b.allocWords(1);
    const desc = try b.allocWords(2);
    b.writeCompositeTag(tag_word, 1, 1, 1);
    b.setU16(desc, 0, 1); // senderHosted
    b.setU32(desc, 4, export_id);
    b.writeListPtr(payload + 1, tag_word, 7, 2);
    return b.finishFramed(allocator);
}

pub fn encodeUpdateConfigReturn(allocator: std.mem.Allocator, answer_id: u32, applied_version: i32, err_text: []const u8) ![]u8 {
    var b = Builder.init(allocator);
    defer b.deinit();
    const msg = try b.allocRootStruct(1, 1);
    b.setU16(msg, 0, 3); // Message.return
    const ret = try b.allocSubStruct(msg + 1, 2, 1);
    b.setU32(ret, 0, answer_id);
    b.setU16(ret, 6, 0); // results
    const payload = try b.allocSubStruct(ret + 2, 0, 2);
    const results = try b.allocSubStruct(payload + 0, 0, 1);
    const resp = try b.allocSubStruct(results + 0, 1, 1);
    b.setI32(resp, 0, applied_version);
    if (err_text.len > 0) {
        try b.setText(resp + 1, err_text);
    }
    return b.finishFramed(allocator);
}

pub fn encodeReturnException(allocator: std.mem.Allocator, answer_id: u32, reason: []const u8) ![]u8 {
    var b = Builder.init(allocator);
    defer b.deinit();
    const msg = try b.allocRootStruct(1, 1);
    b.setU16(msg, 0, 3); // Message.return
    const ret = try b.allocSubStruct(msg + 1, 2, 1);
    b.setU32(ret, 0, answer_id);
    b.setU16(ret, 6, 1); // exception
    const exc = try b.allocSubStruct(ret + 2, 1, 1);
    b.setU16(exc, 4, 0); // failed
    try b.setText(exc + 1, reason);
    return b.finishFramed(allocator);
}

pub fn encodeConnectResponse(allocator: std.mem.Allocator, err_text: []const u8, metadata: []const Metadata) ![]u8 {
    var b = Builder.init(allocator);
    defer b.deinit();
    const cr = try b.allocRootStruct(0, 2);
    if (err_text.len > 0) {
        try b.setText(cr + 0, err_text);
    }
    if (metadata.len > 0) {
        const tag_word = try b.allocWords(1);
        const list_base = try b.allocWords(metadata.len * 2);
        b.writeCompositeTag(tag_word, @intCast(metadata.len), 0, 2);
        b.writeListPtr(cr + 1, tag_word, 7, @intCast(metadata.len * 2));
        for (metadata, 0..) |m, i| {
            const elem = list_base + i * 2;
            try b.setText(elem + 0, m.key);
            try b.setText(elem + 1, m.val);
        }
    }
    return b.finishFramed(allocator);
}

pub fn decodeRpcMessage(allocator: std.mem.Allocator, buf: []const u8) !struct { msg: RpcMsg, consumed: usize } {
    var dec = try Reader.decode(allocator, buf);
    errdefer dec.reader.deinit();
    const root = (try dec.reader.rootStruct()) orelse return error.InvalidCapnp;
    const which = dec.reader.getU16(root, 0);
    switch (which) {
        2 => { // Call
            const call = (try dec.reader.getStructPtr(root, 0)) orelse return error.InvalidCapnp;
            const qid = dec.reader.getU32(call, 0);
            const method_id = dec.reader.getU16(call, 4);
            const iface_id = dec.reader.getU64(call, 8);
            const payload = try dec.reader.getStructPtr(call, 1);
            const content = if (payload) |p| try dec.reader.getStructPtr(p, 0) else null;
            return .{
                .msg = .{ .call = .{
                    .question_id = qid,
                    .interface_id = iface_id,
                    .method_id = method_id,
                    .msg = dec.reader,
                    .params_content = content,
                } },
                .consumed = dec.consumed,
            };
        },
        3 => { // Return
            const ret = (try dec.reader.getStructPtr(root, 0)) orelse return error.InvalidCapnp;
            const answer_id = dec.reader.getU32(ret, 0);
            const rwhich = dec.reader.getU16(ret, 6);
            if (rwhich == 0) {
                const payload = try dec.reader.getStructPtr(ret, 0);
                const content = if (payload) |p| try dec.reader.getOptionalStructPtr(p, 0) else null;
                return .{
                    .msg = .{ .return_results = .{
                        .answer_id = answer_id,
                        .msg = dec.reader,
                        .payload_content = content,
                    } },
                    .consumed = dec.consumed,
                };
            } else if (rwhich == 1) {
                const exc = try dec.reader.getStructPtr(ret, 0);
                const reason = if (exc) |e| try dec.reader.getText(e, 0) else "";
                dec.reader.deinit();
                return .{
                    .msg = .{ .return_exception = .{
                        .answer_id = answer_id,
                        .reason = reason,
                    } },
                    .consumed = dec.consumed,
                };
            }
            dec.reader.deinit();
            return .{
                .msg = .{ .return_empty = .{ .answer_id = answer_id, .which = rwhich } },
                .consumed = dec.consumed,
            };
        },
        8 => { // Bootstrap
            const boot = (try dec.reader.getStructPtr(root, 0)) orelse return error.InvalidCapnp;
            const qid = dec.reader.getU32(boot, 0);
            dec.reader.deinit();
            return .{ .msg = .{ .bootstrap = .{ .question_id = qid } }, .consumed = dec.consumed };
        },
        4 => { // Finish
            const fin = (try dec.reader.getStructPtr(root, 0)) orelse return error.InvalidCapnp;
            const qid = dec.reader.getU32(fin, 0);
            dec.reader.deinit();
            return .{ .msg = .{ .finish = .{ .question_id = qid } }, .consumed = dec.consumed };
        },
        1 => { // Abort
            const exc = try dec.reader.getStructPtr(root, 0);
            const reason = if (exc) |e| try dec.reader.getText(e, 0) else "";
            dec.reader.deinit();
            return .{ .msg = .{ .abort = .{ .reason = reason } }, .consumed = dec.consumed };
        },
        else => {
            dec.reader.deinit();
            return .{ .msg = .{ .other = which }, .consumed = dec.consumed };
        },
    }
}

pub fn decodeRegistrationResult(r: *const Reader, content: ?StructRef) !RegistrationResult {
    const results = content orelse return error.InvalidCapnp;
    const conn_resp = (try r.getStructPtr(results, 0)) orelse return error.InvalidCapnp;
    const which = r.getU16(conn_resp, 0);
    if (which == 0) {
        const ce = (try r.getStructPtr(conn_resp, 0)) orelse return error.InvalidCapnp;
        return .{ .err = .{
            .cause = try r.getText(ce, 0),
            .retry_after_ns = r.getI64(ce, 0),
            .should_retry = r.getBit(ce, 64),
        } };
    } else if (which == 1) {
        const cd = (try r.getStructPtr(conn_resp, 0)) orelse return error.InvalidCapnp;
        var uuid: [16]u8 = [_]u8{0} ** 16;
        const raw_uuid = try r.getData(cd, 0);
        if (raw_uuid.len == 16) @memcpy(&uuid, raw_uuid);
        return .{ .ok = .{
            .uuid = uuid,
            .location_name = try r.getText(cd, 1),
            .remotely_managed = r.getBit(cd, 0),
        } };
    }
    return error.InvalidCapnp;
}

pub fn decodeConnectRequest(allocator: std.mem.Allocator, buf: []const u8) !struct {
    reader: Reader,
    req: ConnectRequest,
    consumed: usize,
} {
    var dec = try Reader.decode(allocator, buf);
    errdefer dec.reader.deinit();
    const root = (try dec.reader.rootStruct()) orelse return error.InvalidCapnp;
    const dest = try dec.reader.getText(root, 0);
    const conn_type: ConnectionType = @enumFromInt(dec.reader.getU16(root, 0));
    const list_opt = try dec.reader.getListPtr(root, 1);
    var meta: []Metadata = &.{};
    if (list_opt) |list| {
        if (list.elem_size == 7 and list.count > 0) {
            meta = try allocator.alloc(Metadata, list.count);
            for (0..list.count) |i| {
                const elem = dec.reader.listStructElem(list, i);
                meta[i] = .{
                    .key = try dec.reader.getText(elem, 0),
                    .val = try dec.reader.getText(elem, 1),
                };
            }
        }
    }
    return .{
        .reader = dec.reader,
        .req = .{
            .dest = dest,
            .conn_type = conn_type,
            .metadata = meta,
        },
        .consumed = dec.consumed,
    };
}

// === Tests ===

test "roundtrip Bootstrap, RegisterConnection, Finish" {
    const a = std.testing.allocator;
    const boot = try encodeBootstrap(a, 1);
    defer a.free(boot);
    const dboot = try decodeRpcMessage(a, boot);
    try std.testing.expectEqual(@as(u32, 1), dboot.msg.bootstrap.question_id);

    const tid = [16]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    const cid = [16]u8{ 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1 };
    const reg = try encodeRegisterConnection(a, 2, 1, "acct123", "secret-bytes", tid, 0, cid, &.{ 127, 0, 0, 1 }, "0.1-zig", "linux_amd64", 0);
    defer a.free(reg);
    var dreg = try decodeRpcMessage(a, reg);
    defer dreg.msg.call.msg.deinit();
    try std.testing.expectEqual(@as(u32, 2), dreg.msg.call.question_id);
    try std.testing.expectEqual(REGISTRATION_SERVER_ID, dreg.msg.call.interface_id);
    try std.testing.expectEqual(METHOD_REGISTER_CONNECTION, dreg.msg.call.method_id);
    try std.testing.expectEqual(reg.len, dreg.consumed);

    const fin = try encodeFinish(a, 2);
    defer a.free(fin);
    const dfin = try decodeRpcMessage(a, fin);
    try std.testing.expectEqual(@as(u32, 2), dfin.msg.finish.question_id);
}

test "roundtrip ConnectResponse and UpdateConfigReturn" {
    const a = std.testing.allocator;
    const metas = [_]Metadata{
        .{ .key = "HttpStatus", .val = "200" },
        .{ .key = "HttpHeader:Content-Type", .val = "text/plain" },
    };
    const cr = try encodeConnectResponse(a, "", &metas);
    defer a.free(cr);
    var dec = try Reader.decode(a, cr);
    defer dec.reader.deinit();
    const root = (try dec.reader.rootStruct()).?;
    const list = (try dec.reader.getListPtr(root, 1)).?;
    try std.testing.expectEqual(@as(usize, 2), list.count);
    const e0 = dec.reader.listStructElem(list, 0);
    try std.testing.expectEqualStrings("HttpStatus", try dec.reader.getText(e0, 0));
    try std.testing.expectEqualStrings("200", try dec.reader.getText(e0, 1));

    const upd = try encodeUpdateConfigReturn(a, 9, 42, "");
    defer a.free(upd);
    var dupd = try decodeRpcMessage(a, upd);
    defer dupd.msg.return_results.msg.deinit();
    try std.testing.expectEqual(@as(u32, 9), dupd.msg.return_results.answer_id);
    const resp = (try dupd.msg.return_results.msg.getStructPtr(dupd.msg.return_results.payload_content.?, 0)).?;
    try std.testing.expectEqual(@as(i32, 42), dupd.msg.return_results.msg.getI32(resp, 0));
}

test "roundtrip ConnectRequest" {
    const a = std.testing.allocator;
    var b = Builder.init(a);
    defer b.deinit();
    const cr = try b.allocRootStruct(1, 2);
    b.setU16(cr, 0, @intFromEnum(ConnectionType.websocket));
    try b.setText(cr + 1, "https://test.trycloudflare.com/ws");
    const tag = try b.allocWords(1);
    const elems = try b.allocWords(4);
    b.writeCompositeTag(tag, 2, 0, 2);
    b.writeListPtr(cr + 2, tag, 7, 4);
    try b.setText(elems + 0, "HttpMethod");
    try b.setText(elems + 1, "GET");
    try b.setText(elems + 2, "HttpHost");
    try b.setText(elems + 3, "test.trycloudflare.com");
    const framed = try b.finishFramed(a);
    defer a.free(framed);

    var dec = try decodeConnectRequest(a, framed);
    defer dec.reader.deinit();
    defer a.free(dec.req.metadata);
    try std.testing.expectEqual(ConnectionType.websocket, dec.req.conn_type);
    try std.testing.expectEqualStrings("https://test.trycloudflare.com/ws", dec.req.dest);
    try std.testing.expectEqual(@as(usize, 2), dec.req.metadata.len);
    try std.testing.expectEqualStrings("HttpMethod", dec.req.metadata[0].key);
    try std.testing.expectEqualStrings("GET", dec.req.metadata[0].val);
}

test "RegisterConnection round-trip field offsets" {
    const a = std.testing.allocator;
    const tid = [16]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    const cid = [16]u8{ 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1 };
    const ip = [_]u8{ 10, 0, 0, 42 };
    const reg = try encodeRegisterConnection(a, 2, 1, "acct123", "secret-bytes", tid, 3, cid, &ip, "2026.12.2-zig", "windows_amd64", 2);
    defer a.free(reg);

    var dreg = try decodeRpcMessage(a, reg);
    defer dreg.msg.call.msg.deinit();
    const r = &dreg.msg.call.msg;
    const params = dreg.msg.call.params_content.?;

    try std.testing.expectEqual(@as(u8, 3), r.getU8(params, 0));
    const auth = (try r.getStructPtr(params, 0)).?;
    try std.testing.expectEqualStrings("acct123", try r.getText(auth, 0));
    try std.testing.expectEqualStrings("secret-bytes", try r.getData(auth, 1));
    try std.testing.expectEqualSlices(u8, &tid, try r.getData(params, 1));

    const opts = (try r.getStructPtr(params, 2)).?;
    try std.testing.expectEqual(false, r.getBit(opts, 0));
    try std.testing.expectEqual(@as(u8, 0), r.getU8(opts, 1));
    try std.testing.expectEqual(@as(u8, 2), r.getU8(opts, 2));
    try std.testing.expectEqualSlices(u8, &ip, try r.getData(opts, 1));

    const ci = (try r.getStructPtr(opts, 0)).?;
    try std.testing.expectEqualSlices(u8, &cid, try r.getData(ci, 0));
    try std.testing.expectEqualStrings("2026.12.2-zig", try r.getText(ci, 2));
    try std.testing.expectEqualStrings("windows_amd64", try r.getText(ci, 3));
}

test "BootstrapReturn capability pointer decode" {
    const a = std.testing.allocator;
    const raw = try encodeBootstrapReturn(a, 1, 7);
    defer a.free(raw);

    var dec = try decodeRpcMessage(a, raw);
    defer dec.msg.return_results.msg.deinit();
    try std.testing.expectEqual(@as(u32, 1), dec.msg.return_results.answer_id);
    try std.testing.expectEqual(@as(?StructRef, null), dec.msg.return_results.payload_content);
}
