const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const is_windows = target.result.os.tag == .windows;

    const common_cflags: []const []const u8 = &.{
        "-std=gnu99",
        "-Os",
        "-ffunction-sections",
        "-fdata-sections",
        "-fno-sanitize=undefined",
        "-Wno-date-time",
    };

    // === wolfSSL static library ===
    const wolfssl = b.addStaticLibrary(.{
        .name = "wolfssl",
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    wolfssl.addIncludePath(b.path("deps/wolfssl"));
    wolfssl.addIncludePath(b.path("deps_config"));
    wolfssl.root_module.addCMacro("WOLFSSL_USER_SETTINGS", "1");
    wolfssl.root_module.addCMacro("BUILDING_WOLFSSL", "1");

    const wolfssl_srcs: []const []const u8 = &.{
        // TLS & X.509 (note: ssl.c unity-includes ssl_*.c, pk*.c, evp*.c, bio.c, x509.c)
        "deps/wolfssl/src/internal.c",
        "deps/wolfssl/src/keys.c",
        "deps/wolfssl/src/quic.c",
        "deps/wolfssl/src/ssl.c",
        "deps/wolfssl/src/ssl_load.c",
        "deps/wolfssl/src/tls.c",
        "deps/wolfssl/src/tls13.c",
        "deps/wolfssl/src/wolfio.c",
        "deps/wolfssl/src/x509_str.c",
        // wolfCrypt
        "deps/wolfssl/wolfcrypt/src/aes.c",
        "deps/wolfssl/wolfcrypt/src/asn.c",
        "deps/wolfssl/wolfcrypt/src/chacha.c",
        "deps/wolfssl/wolfcrypt/src/chacha20_poly1305.c",
        "deps/wolfssl/wolfcrypt/src/coding.c",
        "deps/wolfssl/wolfcrypt/src/cpuid.c",
        "deps/wolfssl/wolfcrypt/src/curve25519.c",
        "deps/wolfssl/wolfcrypt/src/ecc.c",
        "deps/wolfssl/wolfcrypt/src/ed25519.c",
        "deps/wolfssl/wolfcrypt/src/error.c",
        "deps/wolfssl/wolfcrypt/src/fe_low_mem.c",
        "deps/wolfssl/wolfcrypt/src/ge_low_mem.c",
        "deps/wolfssl/wolfcrypt/src/hash.c",
        "deps/wolfssl/wolfcrypt/src/hmac.c",
        "deps/wolfssl/wolfcrypt/src/kdf.c",
        "deps/wolfssl/wolfcrypt/src/logging.c",
        "deps/wolfssl/wolfcrypt/src/memory.c",
        "deps/wolfssl/wolfcrypt/src/misc.c",
        "deps/wolfssl/wolfcrypt/src/poly1305.c",
        "deps/wolfssl/wolfcrypt/src/random.c",
        "deps/wolfssl/wolfcrypt/src/rsa.c",
        "deps/wolfssl/wolfcrypt/src/sha.c",
        "deps/wolfssl/wolfcrypt/src/sha256.c",
        "deps/wolfssl/wolfcrypt/src/sha512.c",
        "deps/wolfssl/wolfcrypt/src/signature.c",
        "deps/wolfssl/wolfcrypt/src/sp_c32.c",
        "deps/wolfssl/wolfcrypt/src/sp_c64.c",
        "deps/wolfssl/wolfcrypt/src/sp_int.c",
        "deps/wolfssl/wolfcrypt/src/wc_encrypt.c",
        "deps/wolfssl/wolfcrypt/src/wc_port.c",
        "deps/wolfssl/wolfcrypt/src/wolfmath.c",
    };
    wolfssl.addCSourceFiles(.{ .files = wolfssl_srcs, .flags = common_cflags });
    if (is_windows) {
        wolfssl.linkSystemLibrary("crypt32");
        wolfssl.linkSystemLibrary("ws2_32");
        wolfssl.linkSystemLibrary("advapi32");
        wolfssl.linkSystemLibrary("bcrypt");
    }

    // === ngtcp2 + ngtcp2_crypto_wolfssl static library ===
    const ngtcp2 = b.addStaticLibrary(.{
        .name = "ngtcp2",
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    ngtcp2.addIncludePath(b.path("deps/ngtcp2/lib/includes"));
    ngtcp2.addIncludePath(b.path("deps/ngtcp2/lib"));
    ngtcp2.addIncludePath(b.path("deps/ngtcp2/crypto/includes"));
    ngtcp2.addIncludePath(b.path("deps/ngtcp2/crypto"));
    ngtcp2.addIncludePath(b.path("deps/wolfssl"));
    ngtcp2.addIncludePath(b.path("deps_config"));
    ngtcp2.addIncludePath(b.path("deps_config/ngtcp2"));
    ngtcp2.root_module.addCMacro("HAVE_CONFIG_H", "1");
    ngtcp2.root_module.addCMacro("NGTCP2_STATICLIB", "1");
    ngtcp2.root_module.addCMacro("WOLFSSL_USER_SETTINGS", "1");

    const ngtcp2_srcs: []const []const u8 = &.{
        "deps/ngtcp2/lib/ngtcp2_acktr.c",
        "deps/ngtcp2/lib/ngtcp2_addr.c",
        "deps/ngtcp2/lib/ngtcp2_balloc.c",
        "deps/ngtcp2/lib/ngtcp2_bbr.c",
        "deps/ngtcp2/lib/ngtcp2_buf.c",
        "deps/ngtcp2/lib/ngtcp2_callbacks.c",
        "deps/ngtcp2/lib/ngtcp2_cc.c",
        "deps/ngtcp2/lib/ngtcp2_cid.c",
        "deps/ngtcp2/lib/ngtcp2_conn.c",
        "deps/ngtcp2/lib/ngtcp2_conn_info.c",
        "deps/ngtcp2/lib/ngtcp2_conv.c",
        "deps/ngtcp2/lib/ngtcp2_crypto.c",
        "deps/ngtcp2/lib/ngtcp2_dcidtr.c",
        "deps/ngtcp2/lib/ngtcp2_err.c",
        "deps/ngtcp2/lib/ngtcp2_fmt.c",
        "deps/ngtcp2/lib/ngtcp2_frame_chain.c",
        "deps/ngtcp2/lib/ngtcp2_gaptr.c",
        "deps/ngtcp2/lib/ngtcp2_idtr.c",
        "deps/ngtcp2/lib/ngtcp2_ksl.c",
        "deps/ngtcp2/lib/ngtcp2_log.c",
        "deps/ngtcp2/lib/ngtcp2_map.c",
        "deps/ngtcp2/lib/ngtcp2_mem.c",
        "deps/ngtcp2/lib/ngtcp2_objalloc.c",
        "deps/ngtcp2/lib/ngtcp2_opl.c",
        "deps/ngtcp2/lib/ngtcp2_path.c",
        "deps/ngtcp2/lib/ngtcp2_pcg.c",
        "deps/ngtcp2/lib/ngtcp2_pkt.c",
        "deps/ngtcp2/lib/ngtcp2_pmtud.c",
        "deps/ngtcp2/lib/ngtcp2_ppe.c",
        "deps/ngtcp2/lib/ngtcp2_pq.c",
        "deps/ngtcp2/lib/ngtcp2_pv.c",
        "deps/ngtcp2/lib/ngtcp2_qlog.c",
        "deps/ngtcp2/lib/ngtcp2_range.c",
        "deps/ngtcp2/lib/ngtcp2_ratelim.c",
        "deps/ngtcp2/lib/ngtcp2_ringbuf.c",
        "deps/ngtcp2/lib/ngtcp2_rob.c",
        "deps/ngtcp2/lib/ngtcp2_rst.c",
        "deps/ngtcp2/lib/ngtcp2_rtb.c",
        "deps/ngtcp2/lib/ngtcp2_settings.c",
        "deps/ngtcp2/lib/ngtcp2_str.c",
        "deps/ngtcp2/lib/ngtcp2_strm.c",
        "deps/ngtcp2/lib/ngtcp2_transport_params.c",
        "deps/ngtcp2/lib/ngtcp2_unreachable.c",
        "deps/ngtcp2/lib/ngtcp2_vec.c",
        "deps/ngtcp2/lib/ngtcp2_version.c",
        "deps/ngtcp2/lib/ngtcp2_wf.c",
        "deps/ngtcp2/crypto/shared.c",
        "deps/ngtcp2/crypto/wolfssl/wolfssl.c",
    };
    ngtcp2.addCSourceFiles(.{ .files = ngtcp2_srcs, .flags = common_cflags });

    // === nghttp2 static library ===
    const nghttp2 = b.addStaticLibrary(.{
        .name = "nghttp2",
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    nghttp2.addIncludePath(b.path("deps/nghttp2/lib/includes"));
    nghttp2.addIncludePath(b.path("deps/nghttp2/lib"));
    nghttp2.addIncludePath(b.path("deps_config/nghttp2"));
    nghttp2.root_module.addCMacro("HAVE_CONFIG_H", "1");
    nghttp2.root_module.addCMacro("NGHTTP2_STATICLIB", "1");

    const nghttp2_srcs: []const []const u8 = &.{
        "deps/nghttp2/lib/nghttp2_alpn.c",
        "deps/nghttp2/lib/nghttp2_buf.c",
        "deps/nghttp2/lib/nghttp2_callbacks.c",
        "deps/nghttp2/lib/nghttp2_debug.c",
        "deps/nghttp2/lib/nghttp2_extpri.c",
        "deps/nghttp2/lib/nghttp2_frame.c",
        "deps/nghttp2/lib/nghttp2_hd.c",
        "deps/nghttp2/lib/nghttp2_hd_huffman.c",
        "deps/nghttp2/lib/nghttp2_hd_huffman_data.c",
        "deps/nghttp2/lib/nghttp2_helper.c",
        "deps/nghttp2/lib/nghttp2_http.c",
        "deps/nghttp2/lib/nghttp2_map.c",
        "deps/nghttp2/lib/nghttp2_mem.c",
        "deps/nghttp2/lib/nghttp2_option.c",
        "deps/nghttp2/lib/nghttp2_outbound_item.c",
        "deps/nghttp2/lib/nghttp2_pq.c",
        "deps/nghttp2/lib/nghttp2_priority_spec.c",
        "deps/nghttp2/lib/nghttp2_queue.c",
        "deps/nghttp2/lib/nghttp2_ratelim.c",
        "deps/nghttp2/lib/nghttp2_rcbuf.c",
        "deps/nghttp2/lib/nghttp2_session.c",
        "deps/nghttp2/lib/nghttp2_stream.c",
        "deps/nghttp2/lib/nghttp2_submit.c",
        "deps/nghttp2/lib/nghttp2_time.c",
        "deps/nghttp2/lib/nghttp2_version.c",
        "deps/nghttp2/lib/sfparse.c",
    };
    nghttp2.addCSourceFiles(.{ .files = nghttp2_srcs, .flags = common_cflags });

    // === Main executable ===
    const exe = b.addExecutable(.{
        .name = "cloudflared-zig",
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .strip = optimize != .Debug,
    });
    exe.link_gc_sections = true;
    exe.addIncludePath(b.path("src"));
    exe.addIncludePath(b.path("deps/wolfssl"));
    exe.addIncludePath(b.path("deps/ngtcp2/lib/includes"));
    exe.addIncludePath(b.path("deps/ngtcp2/crypto/includes"));
    exe.addIncludePath(b.path("deps/nghttp2/lib/includes"));
    exe.addIncludePath(b.path("deps_config"));
    exe.root_module.addCMacro("WOLFSSL_USER_SETTINGS", "1");
    exe.root_module.addCMacro("NGTCP2_STATICLIB", "1");
    exe.root_module.addCMacro("NGHTTP2_STATICLIB", "1");
    exe.addCSourceFile(.{
        .file = b.path("src/c_shim.c"),
        .flags = common_cflags,
    });
    exe.linkLibrary(ngtcp2);
    exe.linkLibrary(nghttp2);
    exe.linkLibrary(wolfssl);
    if (is_windows) {
        exe.linkSystemLibrary("ws2_32");
        exe.linkSystemLibrary("crypt32");
        exe.linkSystemLibrary("advapi32");
        exe.linkSystemLibrary("bcrypt");
        exe.linkSystemLibrary("dnsapi");
    } else {
        exe.linkSystemLibrary("pthread");
    }
    b.installArtifact(exe);

    // === Unit tests ===
    const test_step = b.step("test", "Run Zig unit tests");
    const capnp_tests = b.addTest(.{
        .root_source_file = b.path("src/capnp.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_step.dependOn(&b.addRunArtifact(capnp_tests).step);

    const dns_tests = b.addTest(.{
        .root_source_file = b.path("src/dns.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    dns_tests.addIncludePath(b.path("src"));
    dns_tests.addIncludePath(b.path("deps/wolfssl"));
    dns_tests.addIncludePath(b.path("deps/ngtcp2/lib/includes"));
    dns_tests.addIncludePath(b.path("deps/ngtcp2/crypto/includes"));
    dns_tests.addIncludePath(b.path("deps/nghttp2/lib/includes"));
    dns_tests.addIncludePath(b.path("deps_config"));
    dns_tests.root_module.addCMacro("WOLFSSL_USER_SETTINGS", "1");
    dns_tests.root_module.addCMacro("NGTCP2_STATICLIB", "1");
    dns_tests.root_module.addCMacro("NGHTTP2_STATICLIB", "1");
    dns_tests.addCSourceFile(.{
        .file = b.path("src/c_shim.c"),
        .flags = common_cflags,
    });
    dns_tests.linkLibrary(ngtcp2);
    dns_tests.linkLibrary(nghttp2);
    dns_tests.linkLibrary(wolfssl);
    if (is_windows) {
        dns_tests.linkSystemLibrary("ws2_32");
        dns_tests.linkSystemLibrary("crypt32");
        dns_tests.linkSystemLibrary("advapi32");
        dns_tests.linkSystemLibrary("bcrypt");
        dns_tests.linkSystemLibrary("dnsapi");
    } else {
        dns_tests.linkSystemLibrary("pthread");
    }
    test_step.dependOn(&b.addRunArtifact(dns_tests).step);

    const config_tests = b.addTest(.{
        .root_source_file = b.path("src/config.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    config_tests.addIncludePath(b.path("src"));
    config_tests.addIncludePath(b.path("deps/wolfssl"));
    config_tests.addIncludePath(b.path("deps/ngtcp2/lib/includes"));
    config_tests.addIncludePath(b.path("deps/ngtcp2/crypto/includes"));
    config_tests.addIncludePath(b.path("deps/nghttp2/lib/includes"));
    config_tests.addIncludePath(b.path("deps_config"));
    config_tests.root_module.addCMacro("WOLFSSL_USER_SETTINGS", "1");
    config_tests.root_module.addCMacro("NGTCP2_STATICLIB", "1");
    config_tests.root_module.addCMacro("NGHTTP2_STATICLIB", "1");
    config_tests.addCSourceFile(.{
        .file = b.path("src/c_shim.c"),
        .flags = common_cflags,
    });
    config_tests.linkLibrary(ngtcp2);
    config_tests.linkLibrary(nghttp2);
    config_tests.linkLibrary(wolfssl);
    if (is_windows) {
        config_tests.linkSystemLibrary("ws2_32");
        config_tests.linkSystemLibrary("crypt32");
        config_tests.linkSystemLibrary("advapi32");
        config_tests.linkSystemLibrary("bcrypt");
        config_tests.linkSystemLibrary("dnsapi");
    } else {
        config_tests.linkSystemLibrary("pthread");
    }
    test_step.dependOn(&b.addRunArtifact(config_tests).step);

    const h2_tests = b.addTest(.{
        .root_source_file = b.path("src/h2_tunnel.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    h2_tests.addIncludePath(b.path("src"));
    h2_tests.addIncludePath(b.path("deps/wolfssl"));
    h2_tests.addIncludePath(b.path("deps/ngtcp2/lib/includes"));
    h2_tests.addIncludePath(b.path("deps/ngtcp2/crypto/includes"));
    h2_tests.addIncludePath(b.path("deps/nghttp2/lib/includes"));
    h2_tests.addIncludePath(b.path("deps_config"));
    h2_tests.root_module.addCMacro("WOLFSSL_USER_SETTINGS", "1");
    h2_tests.root_module.addCMacro("NGTCP2_STATICLIB", "1");
    h2_tests.root_module.addCMacro("NGHTTP2_STATICLIB", "1");
    h2_tests.addCSourceFile(.{
        .file = b.path("src/c_shim.c"),
        .flags = common_cflags,
    });
    h2_tests.linkLibrary(ngtcp2);
    h2_tests.linkLibrary(nghttp2);
    h2_tests.linkLibrary(wolfssl);
    if (is_windows) {
        h2_tests.linkSystemLibrary("ws2_32");
        h2_tests.linkSystemLibrary("crypt32");
        h2_tests.linkSystemLibrary("advapi32");
        h2_tests.linkSystemLibrary("bcrypt");
        h2_tests.linkSystemLibrary("dnsapi");
    } else {
        h2_tests.linkSystemLibrary("pthread");
    }
    test_step.dependOn(&b.addRunArtifact(h2_tests).step);

    const bench_server_tests = b.addTest(.{
        .root_source_file = b.path("src/bench_server.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    if (is_windows) {
        bench_server_tests.linkSystemLibrary("ws2_32");
    } else {
        bench_server_tests.linkSystemLibrary("pthread");
    }
    test_step.dependOn(&b.addRunArtifact(bench_server_tests).step);

    const bench_tests = b.addTest(.{
        .root_source_file = b.path("src/bench.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    bench_tests.addIncludePath(b.path("src"));
    bench_tests.addIncludePath(b.path("deps/wolfssl"));
    bench_tests.addIncludePath(b.path("deps/ngtcp2/lib/includes"));
    bench_tests.addIncludePath(b.path("deps/ngtcp2/crypto/includes"));
    bench_tests.addIncludePath(b.path("deps/nghttp2/lib/includes"));
    bench_tests.addIncludePath(b.path("deps_config"));
    bench_tests.root_module.addCMacro("WOLFSSL_USER_SETTINGS", "1");
    bench_tests.root_module.addCMacro("NGTCP2_STATICLIB", "1");
    bench_tests.root_module.addCMacro("NGHTTP2_STATICLIB", "1");
    bench_tests.addCSourceFile(.{
        .file = b.path("src/c_shim.c"),
        .flags = common_cflags,
    });
    bench_tests.linkLibrary(ngtcp2);
    bench_tests.linkLibrary(nghttp2);
    bench_tests.linkLibrary(wolfssl);
    if (is_windows) {
        bench_tests.linkSystemLibrary("ws2_32");
        bench_tests.linkSystemLibrary("crypt32");
        bench_tests.linkSystemLibrary("advapi32");
        bench_tests.linkSystemLibrary("bcrypt");
        bench_tests.linkSystemLibrary("dnsapi");
    } else {
        bench_tests.linkSystemLibrary("pthread");
    }
    test_step.dependOn(&b.addRunArtifact(bench_tests).step);
}
