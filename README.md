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

# Output to file
ssconv convert --sub "https://example.com/sub" -o config.yaml

# Custom port
ssconv convert --sub "https://example.com/sub" --port 7891
```

### HTTP Server

```bash
# Start the server
ssconv serve --listen 0.0.0.0:3000

# Or with custom cache settings
ssconv serve --listen 0.0.0.0:3000 --cache-ttl 3600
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
    {"source": "geoip:cn", "policy": "DIRECT", "behavior": "ipcidr"}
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

### Presets

ssconv expands shorthand presets to full URLs from
[MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat):

| Preset | Expands to | Behavior |
|--------|-----------|----------|
| `geosite:google` | `.../meta/geo/geosite/google.yaml` | domain |
| `geosite:cn` | `.../meta/geo/geosite/cn.yaml` | domain |
| `geoip:cn` | `.../meta/geo/geoip/cn.yaml` | ipcidr |
| `geoip:private` | `.../meta/geo/geoip/private.yaml` | ipcidr |

Any URL can also be used directly as a rule source.

### Rule Modes

- **Rule-provider mode** (default): Rule-set URLs are referenced as Clash
  `rule-providers` in the output. The Clash client fetches them at runtime.
  No rule content needs to be fetched during conversion.

- **Inline mode** (`--inline-rules` or `"inline": true`): Rule-set content is
  fetched, parsed, and compiled directly into the `rules` section of the output.
  The Clash client does not need to fetch anything at runtime.

### Caching & Fallback

- All remote content (subscriptions and rule sets) is cached to disk with a
  configurable TTL (default: 24 hours).
- Cache location: `~/.cache/ssconv/` (configurable via `--cache-dir`).
- On fetch failure with valid cache (even expired): falls back to cached content
  with a warning.
- On fetch failure with no cache: returns an error.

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

## Docker

```bash
# Build
docker build -t ssconv .

# Run server
docker run -p 3000:3000 ssconv

# Run CLI command
docker run --rm ssconv convert --sub "https://example.com/sub"

# With persistent cache
docker run -p 3000:3000 -v ssconv-cache:/root/.cache/ssconv ssconv
```

## Supported Proxy Protocols

| Protocol | Link Format | Clash Type |
|----------|------------|------------|
| Shadowsocks | `ss://...` (SIP002 + legacy) | `ss` |
| VMess | `vmess://BASE64(JSON)` | `vmess` |
| Trojan | `trojan://pass@host:port?params` | `trojan` |

Additional protocols (VLESS, Hysteria2, TUIC, WireGuard) can be added by
extending `ProxyProtocol` in the core model and the corresponding parser /
generator functions.

## Limitations

- **Output format**: Only Clash / Mihomo YAML is supported currently. The
  architecture supports adding Surge, sing-box, etc. by implementing new
  generators.
- **Rule formats**: Only YAML `payload:` rule sets are supported. Binary formats
  (`.dat`, `.db`, `.mmdb`) are not parsed.
- **Subscription formats**: ShadowsocksR (SSR) links are not yet supported.
- **No regex filtering**: Proxy group node filtering uses substring match, not
  full regex (to avoid pulling a regex engine into the core crate).
- **URL length**: The compressed `q` parameter may exceed browser URL limits for
  very complex configurations.

## License

MIT
