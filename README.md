# ssconv

A subscription converter that parses proxy subscriptions, mixes external rule
sets, and generates Clash / Mihomo configuration files. Built in Rust with a
clean separation between a platform-neutral core library and adapter layers for
CLI, HTTP, and (future) WASM.

## Features

- **Subscription parsing** — SS (SIP002 + legacy), VMess, Trojan links, base64-encoded lists, Clash YAML
- **Clash / Mihomo generation** — complete YAML configs with proxies, proxy-groups, rules, and rule-providers
- **External rule mixing** — fetch, cache, and compile rule sets from [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) or any URL
- **Single-URL request model** — the entire conversion request can be encoded into one shareable URL
- **Rule caching** — file-based cache with TTL, stale-fallback on fetch failure
- **CLI + HTTP** — both interfaces share the same core conversion pipeline
- **WASM-ready** — core crate has no async/IO dependencies; a wasm-bindgen wrapper crate is included

## Architecture

```
ssconv/
├── crates/
│   ├── ssconv-core/       # Platform-neutral core (no tokio, no filesystem)
│   │   ├── model.rs       # ProxyNode, rule, proxy-group models
│   │   ├── parser.rs      # Subscription content parsing
│   │   ├── rule.rs        # Rule-set parsing, preset expansion, deduplication
│   │   ├── request.rs     # ConversionRequest model + URL encoding/decoding
│   │   ├── generator.rs   # Clash/Mihomo YAML generation
│   │   └── pipeline.rs    # Full conversion pipeline (parse → compile → generate)
│   └── ssconv-wasm/       # WASM adapter (wasm-bindgen exports)
├── src/
│   ├── main.rs            # Entry point
│   ├── cli.rs             # CLI adapter (clap)
│   ├── http.rs            # HTTP adapter (axum)
│   ├── service.rs         # Service layer (fetch orchestration, caching)
│   └── cache.rs           # File-based cache with TTL
└── tests/
    └── integration_test.rs
```

**Key design principle**: The core crate (`ssconv-core`) takes pre-fetched string
content and produces output through pure computation. It has zero dependency on
async runtimes, HTTP clients, or filesystems. The service layer in the binary
crate handles all I/O, then hands data to the core pipeline.

## Quick Start

### Build

```bash
cargo build --release
```

### CLI Usage

Convert a subscription to Clash config:

```bash
# Basic conversion
ssconv convert --sub "https://example.com/your-subscription-url"

# With rule sets (rule-provider mode, default)
ssconv convert \
  --sub "https://example.com/sub" \
  --rule "geosite:google>Proxy" \
  --rule "geoip:cn>DIRECT" \
  --final-policy Proxy

# With inline rules (fetches and compiles rules into the output)
ssconv convert \
  --sub "https://example.com/sub" \
  --rule "geosite:google>Proxy" \
  --rule "geoip:cn>DIRECT" \
  --inline-rules \
  --final-policy Proxy

# Custom proxy groups
ssconv convert \
  --sub "https://example.com/sub" \
  --group "Proxy:select" \
  --group "Auto:url-test" \
  --group "Fallback:fallback" \
  --rule "geosite:google>Proxy" \
  --final-policy Proxy

# With blackmatrix7 shorthand (provider mode, default)
ssconv convert \
  --sub "https://example.com/sub" \
  --rule "Clash:Apple>Proxy" \
  --rule "Surge:GlobalMedia>Proxy" \
  --final-policy DIRECT

# AdGuard rules (require inline mode)
ssconv convert \
  --sub "https://example.com/sub" \
  --rule "AdGuard:Advertising>REJECT" \
  --inline-rules \
  --final-policy DIRECT

# Output to file
ssconv convert --sub "https://example.com/sub" -o config.yaml

# Custom port
ssconv convert --sub "https://example.com/sub" --port 7891
```

### HTTP Server

```bash
# Start the server
ssconv serve --listen 0.0.0.0:7694

# Or with custom cache settings
ssconv serve --listen 0.0.0.0:7694 --cache-ttl 3600
```

### Cache Management

```bash
# View cache statistics
ssconv cache-info

# Clear cache
ssconv cache-clear
```

## HTTP API

### `GET /convert`

Convert subscriptions to Clash config. Supports two parameter modes:

#### Simple Mode (query parameters)

```
GET /convert?target=clash&sub=URL1|URL2&rules=geosite:google>Proxy,geoip:cn>DIRECT&final=Proxy
```

| Parameter | Description | Example |
|-----------|-------------|---------|
| `target`  | Output format (default: `clash`) | `clash`, `mihomo` |
| `sub`     | Subscription URLs, pipe-separated | `https://a.com/sub\|https://b.com/sub` |
| `rules`   | Rule sources in `source>policy` format, comma-separated | `geosite:google>Proxy,geoip:cn>DIRECT` |
| `final`   | Fallback policy (default: `DIRECT`) | `Proxy` |
| `groups`  | Proxy groups in `name:type` format, comma-separated | `Proxy:select,Auto:url-test` |
| `inline`  | Inline rules instead of rule-providers (`true`/`false`) | `true` |
| `port`    | Clash mixed-port | `7891` |

#### Full Mode (compressed JSON blob)

For complex configurations, encode the entire request as a compressed JSON blob:

```
GET /convert?q=BASE64URL_ENCODED_DEFLATED_JSON
```

The `q` parameter contains `BASE64URL(DEFLATE(JSON))` where the JSON is a
`ConversionRequest` object:

```json
{
  "target": "clash",
  "subscriptions": ["https://example.com/sub1", "https://example.com/sub2"],
  "proxy_groups": [
    {"name": "Proxy", "type": "select", "extra_proxies": ["DIRECT"]},
    {"name": "Auto", "type": "url-test", "interval": 300, "url": "http://www.gstatic.com/generate_204"}
  ],
  "rule_sets": [
    {"source": "geosite:google", "policy": "Proxy", "behavior": "domain"},
    {"source": "geoip:cn", "policy": "DIRECT", "behavior": "ipcidr"},
    {"source": "Clash:Apple", "policy": "DIRECT"},
    {"source": "Surge:GlobalMedia", "policy": "Proxy"},
    {"source": "AdGuard:Advertising", "policy": "REJECT", "inline": true}
  ],
  "final_policy": "Proxy",
  "clash_options": {
    "mixed_port": 7890,
    "allow_lan": false,
    "log_level": "info",
    "external_controller": "127.0.0.1:9090"
  }
}
```

#### Generate an encoded URL

Use the CLI to encode a request JSON file into a compact `q` parameter:

```bash
# Encode
ssconv encode -i request.json
# Output: eNqLVkrOz0nVUUqu...

# Decode back
ssconv decode "eNqLVkrOz0nVUUqu..."
```

Or use the HTTP endpoint:

```
GET /encode?target=clash&sub=https://example.com/sub&rules=geosite:google>Proxy
```

### `GET /health`

Health check endpoint. Returns `ok`.

## Request Encoding Design

The "single URL fully encodes the request" constraint is satisfied through two
complementary approaches:

1. **Simple parameters** — For straightforward conversions, all settings are
   expressed as regular query parameters. This keeps URLs human-readable for
   common cases.

2. **Compressed blob** — For complex configurations (many rule sets, custom
   groups, detailed options), the full `ConversionRequest` JSON is compressed
   with DEFLATE and encoded as base64url. This single `q` parameter replaces
   all other parameters.

**Why DEFLATE + base64url?** JSON configs can be verbose. Compression typically
reduces them by 60-80%. base64url encoding is URL-safe without additional
percent-encoding. The result is a single string that can be shared, bookmarked,
or embedded in other tools.

**Limitations:**
- URL length is practically limited to ~8KB in most browsers/servers. Very large
  configurations with many rule sets may exceed this.
- The `q` parameter is opaque — not human-readable. Use the `/encode` endpoint
  or `ssconv decode` to inspect.

## Rule System

### Unified `rule_set` Model

All rule sources use a single `rule_set` model. The `source` field accepts:

**A. Raw URLs**
```
https://example.com/custom/openai.yaml
```

**B. MetaCubeX/meta-rules-dat presets**

| Preset | Expands to | Default behavior |
|--------|-----------|-----------------|
| `geosite:<name>` | `.../meta/geo/geosite/<name>.yaml` | domain |
| `geoip:<name>` | `.../meta/geo/geoip/<name>.yaml` | ipcidr |
| `asn:<name>` | `.../meta/geo/asn/<name>.yaml` | ipcidr |

**C. blackmatrix7/ios_rule_script shorthand**

| Source | URL template | Format | Provider mode |
|--------|-------------|--------|---------------|
| `Clash:<Name>` | `.../rule/Clash/<Name>/<Name>.yaml` | Clash YAML | yes |
| `Surge:<Name>` | `.../rule/Surge/<Name>/<Name>.list` | classical .list | yes |
| `Loon:<Name>` | `.../rule/Loon/<Name>/<Name>.list` | classical .list | yes |
| `QuantumultX:<Name>` | `.../rule/QuantumultX/<Name>/<Name>.list` | classical .list | yes |
| `Shadowrocket:<Name>` | `.../rule/Shadowrocket/<Name>/<Name>.list` | classical .list | yes |
| `AdGuard:<Name>` | `.../rule/AdGuard/<Name>/<Name>.txt` | AdGuard .txt | **inline only** |

Examples:
- `Clash:Apple` → `https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Apple/Apple.yaml`
- `Surge:GlobalMedia` → `https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/GlobalMedia/GlobalMedia.list`
- `AdGuard:Advertising` → `https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/AdGuard/Advertising/Advertising.txt`

### Source Family Format Handling

- **Clash YAML**: Best fit for rule-provider mode. Used directly.
- **Surge / Loon / QuantumultX / Shadowrocket .list**: Classical text rules.
  Safe for provider mode. Inline parsing handles typed classical rules.
- **AdGuard .txt**: Distinct format using `||domain^` patterns, exception rules
  (`@@`), regex, and element hiding. Only the safe domain-blocking subset is
  converted to `DOMAIN-SUFFIX` rules. Exception rules, regex, and CSS selectors
  are skipped. **AdGuard sources require inline mode** (`inline: true`) — they
  cannot be used as Mihomo rule-providers because their format is incompatible.

### Rule Modes

- **Rule-provider mode** (default): Rule-set URLs are emitted as Clash
  `rule-providers` in the output. The Clash client fetches them at runtime.
  No rule content needs to be fetched during conversion. The converter is
  stateless for rule handling in this mode.

- **Inline mode** (`--inline-rules` or `"inline": true`): Rule-set content is
  fetched, parsed, and compiled directly into the `rules` section of the output.
  Required for AdGuard sources. Use for self-contained configs.


### Caching & Fallback

- **Rule-set content** is cached to disk with a configurable TTL (default: 24
  hours). Cache location: `~/.cache/ssconv/` (configurable via `--cache-dir`).
- **Subscription content is never cached.** Subscriptions are always fetched
  fresh on every conversion request.
- **Maximum cache size**: 128 MiB (default). When the limit would be exceeded,
  the oldest entries are evicted first.
- **Maximum single rule file size**: 2 MiB. Fetched rule files exceeding this
  limit are rejected with a clear error before being cached or processed.
- On rule fetch failure with valid cache (even expired): falls back to cached
  content with a warning.
- On rule fetch failure with no cache: returns an error.
- Both YAML `payload:` rule files and plain-text `.list` rule files are
  supported. The format is auto-detected: if the content parses as YAML with
  a `payload:` key it uses the YAML path; otherwise it is parsed as a `.list`
  file (one entry per line, `#` comments ignored).

### Rule Ordering & Deduplication

- Rules are compiled in the order specified in the request.
- Duplicate rules (same type + payload) are deduplicated, keeping the first
  occurrence. This means earlier rule-sets have priority.
- The `MATCH` (final/fallback) rule is always appended last.

## WASM Extensibility

The `ssconv-core` crate is designed for WASM compatibility:

- No async runtime dependency
- No filesystem or network I/O
- No platform-specific code
- Pure computation: string in → string out

The `ssconv-wasm` crate provides a proof-of-concept wasm-bindgen wrapper with
three exports:

- `convert(request_json, subscription_contents_json, rule_set_entries_json) → yaml`
- `encode_request(request_json) → encoded_string`
- `decode_request(encoded_string) → request_json`

To build for WASM (requires `wasm-pack`):

```bash
cd crates/ssconv-wasm
wasm-pack build --target web
```

In a WASM context, the host environment (browser/Node.js) handles fetching
subscriptions and rule content, then passes the raw text to the core pipeline
through these exports.

## Operational Limits

| Limit | Default | Scope |
|-------|---------|-------|
| Max cache size | 128 MiB | Total on-disk rule cache |
| Max single rule file | 3 MiB | Per fetched rule file |
| Max subscription body | 4 MiB | Per fetched subscription |
| Subscriptions per request | 3 | Maximum subscription URLs in one request |
| Rule sets per request | 100 | Maximum rule-set sources in one request |
| Encoded `q` parameter | 64 KiB | Maximum base64url-encoded `q` string length |
| Decompressed `q` payload | 512 KiB | Maximum inflated JSON size from `q` parameter |
| HTTP conversion concurrency | 2 | Concurrent conversions in `serve` mode |
| HTTP encode concurrency | 2 | Concurrent `/encode` requests in `serve` mode |

- In HTTP serve mode, at most **2 conversions** run concurrently. Additional
  requests wait until a slot is available.
- The `/encode` endpoint is separately rate-limited to **2 concurrent requests**.
- Subscription content is **never cached** — always fetched fresh.
- Requests exceeding per-request fanout limits (subscription count, rule-set
  count) are rejected immediately with a 400 error.
- The `q` parameter is protected against compression bombs: both the encoded
  length and the decompressed payload size are bounded. Oversized payloads are
  rejected before full decompression.

## Linux Server Deployment

### Quick Install

```bash
# Install latest version
curl -fsSL https://raw.githubusercontent.com/waterlens/ssconv/main/scripts/install.sh | sudo bash
```

### Install Script

The install script handles binary installation, systemd service setup, user
creation, and directory provisioning.

```bash
# Download the script first if you prefer to inspect it
curl -fsSL -o install.sh https://raw.githubusercontent.com/waterlens/ssconv/main/scripts/install.sh

# Install latest version
sudo bash install.sh install

# Install a specific version
sudo bash install.sh install -v v0.2.0

# Install from a local archive or binary
sudo bash install.sh install -f ./ssconv-linux-amd64.tar.gz

# Upgrade to the latest version
sudo bash install.sh upgrade

# Check installed vs latest version
bash install.sh check

# Uninstall everything (prompts for confirmation)
sudo bash install.sh uninstall

# Skip confirmation prompts
sudo bash install.sh uninstall -y

# Install binary only, no systemd service
sudo bash install.sh install --no-systemd

# Full help
bash install.sh help
```

### Installed Layout

| Path | Purpose |
|------|---------|
| `/usr/local/bin/ssconv` | Binary |
| `/etc/ssconv/ssconv.env` | Service configuration (environment file) |
| `/var/lib/ssconv/` | Data directory (cache, working dir) |
| `/etc/systemd/system/ssconv.service` | systemd unit file |

A dedicated `ssconv` system user is created to run the service.

### Configuration

Edit `/etc/ssconv/ssconv.env` to configure the service:

```bash
# Default content:
SSCONV_SERVE_ARGS="--listen 0.0.0.0:7694 --cache-dir /var/lib/ssconv/cache --with-frontend 7695"
```

The `SSCONV_SERVE_ARGS` variable is passed to `ssconv serve`. See `ssconv serve
--help` for all available options. After editing, restart the service:

```bash
sudo systemctl restart ssconv
```

The config file is preserved across upgrades — only created on first install.

### systemd Management

```bash
# Start / stop / restart
sudo systemctl start ssconv
sudo systemctl stop ssconv
sudo systemctl restart ssconv

# Enable at boot (done automatically by installer)
sudo systemctl enable ssconv

# Check status
systemctl status ssconv

# View logs
journalctl -u ssconv -f          # follow live
journalctl -u ssconv --since today
journalctl -u ssconv -n 100      # last 100 lines
```

### Release Artifacts

Each release publishes pre-built binaries for Linux:

| Artifact | Target |
|----------|--------|
| `ssconv-linux-amd64.tar.gz` | x86_64 |
| `ssconv-linux-arm64.tar.gz` | aarch64 |

Artifacts are attached to [GitHub Releases](../../releases) along with a
`checksums.txt` file containing SHA-256 hashes.

## Docker

```bash
# Build
docker build -t ssconv .

# Run server (API on 7694, frontend on 7695)
docker run -p 7694:7694 -p 7695:7695 ssconv

# Run CLI command
docker run --rm ssconv convert --sub "https://example.com/sub"

# With persistent cache
docker run -p 7694:7694 -p 7695:7695 -v ssconv-cache:/root/.cache/ssconv ssconv
```

## Supported Proxy Protocols

| Protocol | Link Format | Clash Type | Notes |
|----------|------------|------------|-------|
| Shadowsocks | `ss://...` (SIP002 + legacy) | `ss` | Traditional AEAD + SIP-2022 (2022-blake3-*) |
| VMess | `vmess://BASE64(JSON)` | `vmess` | |
| Trojan | `trojan://pass@host:port?params` | `trojan` | |
| VLESS | `vless://uuid@host:port?params` | `vless` | TCP, WS, gRPC, H2 transports; TLS + Reality |
| ShadowsocksR | `ssr://BASE64(...)` | `ssr` | |
| Hysteria2 | `hysteria2://` or `hy2://` | `hysteria2` | obfs, ALPN, SNI |
| TUIC | `tuic://uuid:pass@host:port?params` | `tuic` | v5, congestion control, UDP relay mode |
| SOCKS5 | `socks5://` or `socks://` | `socks5` | Optional auth |
| HTTP | `http://user:pass@host:port` | `http` | TLS via `https://` scheme |

All protocols are also parsed from Clash YAML `proxies` sections when used as
subscription input.

### VLESS Coverage

VLESS is treated as a major protocol with broad parameter support:

- **Transports**: TCP, WebSocket (`ws-opts`), gRPC (`grpc-opts`), HTTP/2 (`h2-opts`), QUIC, TCP HTTP obfuscation (`http-opts` via `headerType=http`)
- **Security**: TLS (with SNI, ALPN, client-fingerprint/uTLS), Reality (`reality-opts` with public-key, short-id, spider-x), ECH (`ech-opts`)
- **Flow**: XTLS flow control (`xtls-rprx-vision`, etc.)
- **Extra**: `packet-encoding` (xudp/packetaddr), `skip-cert-verify`

Intentionally unsupported VLESS parameters:
- Custom mux settings — not commonly seen in share links

### Shadowsocks SIP-2022

Both traditional AEAD methods (e.g. `aes-256-gcm`, `chacha20-ietf-poly1305`)
and SIP-2022 / 2022-blake3-* methods are supported:

- `2022-blake3-aes-128-gcm`
- `2022-blake3-aes-256-gcm`
- `2022-blake3-chacha20-poly1305`

SIP-2022 passwords are base64-encoded keys. Multi-user format
(`server-key:user-key`) is preserved as-is in the password field, which is
what Mihomo expects.

## Limitations

- **Output format**: Only Clash / Mihomo YAML is supported currently. The
  architecture supports adding Surge, sing-box, etc. by implementing new
  generators.
- **Rule formats**: Only YAML `payload:` rule sets are supported. Binary formats
  (`.dat`, `.db`, `.mmdb`) are not parsed.
- **No regex filtering**: Proxy group node filtering uses substring match, not
  full regex (to avoid pulling a regex engine into the core crate).
- **URL length**: The compressed `q` parameter may exceed browser URL limits for
  very complex configurations.
- **WireGuard**: Not yet supported (requires kernel/userspace tun integration
  fields that vary across clients).

## License

MIT
