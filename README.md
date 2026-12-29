# cloudflared-lite (`cloudflared-zig`)

An ultra-lightweight Cloudflare Tunnel client written in **Zig (`0.14.1`)** using **ngtcp2 + wolfSSL + nghttp2**. Produces standalone stripped binaries around **1.2 MB** on Linux x86_64 and **1.3 MB** on Windows x86_64 (without UPX), linking only against OS system libraries.

## Features

- **Local origin proxying:** HTTP/1.1, HTTPS, and WebSocket (`ws://` / `wss://`) origins, with optional `--host-header` and `--no-tls-verify`.
- **Edge transports:**
  - **QUIC** (`ngtcp2 v1.27.1` + `wolfSSL v5.9.6-stable`, TLS 1.3, ALPN `argotunnel`)
  - **HTTP/2** (`nghttp2 v1.72.0` + `wolfSSL v5.9.6-stable`, TLS 1.3)
- **Tunnel modes:**
  - **Quick Tunnels** (`api.trycloudflare.com`, single connection)
  - **Named Tunnels** via `--token`, `--token-file`, `--credentials-file` / `--cred-file`, or `config.yml` (`--config`, auto-discovered on `tunnel run`)
- **Startup real-path benchmark (`--protocol auto`):**
  - Spins up a built-in loopback HTTP/1.1 benchmark server (`BenchServer`) serving deterministic non-compressible bytes only on `/__cfzig_bench/<nonce>` (returning `503` for all other paths so your real local service is never exposed during benchmarking).
  - Benchmarks both QUIC and HTTP/2 over the real tunnel path against your public hostname (`--bench-host`, Quick Tunnel hostname, or first non-wildcard hostname from `config.yml` / remote ingress), verifying `X-Cfzig-Bench: <nonce>` and resolving fresh `*.trycloudflare.com` hostnames via DoT (`1.1.1.1:853`).
  - Automatically falls back to an `edge:7844` + `cdnjs.cloudflare.com` probe when no concrete public hostname is available, when the hostname is blocked (e.g., Access-protected), or when `--bench-only` is passed.

## Building from Source

Requires **Zig `0.14.1`**, `curl`, and `tar`.

```bash
./scripts/fetch-deps.sh
zig build test
zig build -Doptimize=ReleaseSmall

# Cross-compile for Windows x86_64:
zig build -Dtarget=x86_64-windows-gnu -Doptimize=ReleaseSmall
```

`scripts/fetch-deps.sh` downloads and extracts the pinned upstream source archives into `deps/`:

- `wolfSSL v5.9.6-stable` (GitHub tag archive)
- `ngtcp2 v1.27.1` (official release tarball, includes pre-generated `version.h`)
- `nghttp2 v1.72.0` (official release tarball, includes pre-generated `nghttp2ver.h`)

Pass `--force` to `./scripts/fetch-deps.sh` to re-download and replace existing directories under `deps/`.

## Usage

```bash
# Quick Tunnel with startup real-path QUIC vs HTTP/2 benchmark (default 10s)
cloudflared-zig --url http://localhost:8080

# Named Tunnel with config.yml (supports local ingress rules)
cloudflared-zig tunnel run --config ~/.cloudflared/config.yml

# Named Tunnel with token and explicit benchmark hostname
cloudflared-zig tunnel run --token "$TUNNEL_TOKEN" --bench-host app.example.com

# Force protocol or skip startup benchmark
cloudflared-zig --protocol quic --url http://localhost:8080
cloudflared-zig --protocol http2 --url http://localhost:8080
cloudflared-zig --bench-seconds 0 --url http://localhost:8080

# Run the standalone edge speed benchmark (edge:7844 + cdnjs.cloudflare.com) and exit
cloudflared-zig --protocol auto --bench-seconds 6 --bench-only
```

Run `cloudflared-zig --help` for all supported flags.

## Licenses

- `cloudflared-lite` source code is licensed under the **MIT License** (see [LICENSE](LICENSE)).
- Third-party C dependencies fetched by `scripts/fetch-deps.sh` carry their own licenses:
  - **wolfSSL**: GPLv2+ (or commercial license)
  - **ngtcp2**: MIT License
  - **nghttp2**: MIT License
