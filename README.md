# ssconv

A subscription converter that parses proxy subscriptions, mixes external rule
sets, and generates configuration files for Clash / Mihomo, sing-box and Xray.
Built in Rust with a clean separation between a platform-neutral core library
and adapter layers for CLI, HTTP, and WASM.

## Features

- **Subscription parsing** -- SS (SIP002 + legacy), VMess, Trojan, VLESS, SSR, Hysteria, Hysteria2, AnyTLS, TUIC, SOCKS5, HTTP proxy links, base64-encoded lists, Clash / Mihomo YAML with expanded outbound proxy type support
- **Three output targets** -- Clash / Mihomo YAML, sing-box JSON, and Xray JSON; see [Output Targets](#output-targets)
- **Complete configs** -- nodes, groups, rules, rule sets, sniffing, and rule-aware DNS
- **Tailscale outbounds** -- reach your tailnet from the same config as your proxies, with routing rules and MagicDNS set up
- **External rule mixing** -- fetch, cache, and compile rule sets from [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) or any URL
- **Single-URL request model** -- the entire conversion request can be encoded into one shareable URL
- **Hosted short links** -- store a request on the server, fetch its config from `/s/<id>`, and edit it later under the same address
- **Web frontend** -- built-in rule-set explorer and request builder with about 700 curated rule sets, preview, QR codes, and short links; imports generated URLs for editing
- **Rule caching** -- file-based cache with TTL, stale-fallback on fetch failure
- **CLI + HTTP** -- both interfaces share the same core conversion pipeline
- **WASM-ready** -- core crate has no async/IO dependencies; a wasm-bindgen wrapper crate is included

## Installation

### Linux Server (recommended)

One-command install with systemd integration:

```bash
curl -fsSL https://raw.githubusercontent.com/waterlens/ssconv/main/scripts/install.sh | sudo bash
```

This installs the binary, creates a systemd service, and sets up a dedicated
service user. The server listens on port **7694** (API) and **7695** (frontend)
by default.

See [Server Deployment](#server-deployment) for the full install script
reference, configuration, and management commands.

### Build from Source

```bash
cargo build --release
```

### Docker

```bash
# Run server (API on 7694, frontend on 7695)
docker run -p 7694:7694 -p 7695:7695 ssconv

# Run CLI command
docker run --rm ssconv convert --sub "https://example.com/sub"

# Keep the rule cache and the hosted short links when the container is replaced
docker run -p 7694:7694 -p 7695:7695 \
  -v ssconv-cache:/root/.cache/ssconv -v ssconv-data:/var/lib/ssconv ssconv
```

Build the image locally:

```bash
docker build -t ssconv .
```

## Usage

### CLI

```bash
# Basic conversion
ssconv convert --sub "https://example.com/your-subscription-url"

# With rule sets (rule-provider mode, default)
ssconv convert \
  --sub "https://example.com/sub" \
  --rule "geosite:google>Proxy" \
  --rule "geoip:cn>DIRECT" \
  --dns-mode fake-ip \
  --final-policy Proxy

# With low-memory MRS providers where available
ssconv convert \
  --sub "https://example.com/sub" \
  --rule "geosite:cn>DIRECT" \
  --rule "geoip:cn>DIRECT" \
  --rule "geosite:openai>Proxy" \
  --mrs-rules \
  --final-policy Proxy

# With inline rules (fetches and embeds rules into the output)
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

# Domains and IP ranges of one service, an AS number, and your own rule list
ssconv convert \
  --sub "https://example.com/sub" \
  --rule "geosite:telegram>Proxy" \
  --rule "https://example.com/custom/rules.yaml>Proxy" \
  --rule "geoip:telegram>Proxy" \
  --rule "asn:13335>Proxy" \
  --final-policy DIRECT

# Reject IPv6 connections, and leave REALITY nodes as the subscription has them
ssconv convert \
  --sub "https://example.com/sub" \
  --ipv6-mode strict-block \
  --reality-mlkem false \
  --final-policy Proxy

# With a Tailscale outbound (repeat --tailscale for more)
ssconv convert \
  --sub "https://example.com/sub" \
  --tailscale "name=home,auth-key=tskey-auth-x,cidrs=192.168.1.0/24,accept-routes=true" \
  --final-policy Proxy

# Output to file
ssconv convert --sub "https://example.com/sub" -o config.yaml

# For sing-box 1.12, or for Xray
ssconv convert --sub "https://example.com/sub" --target sing-box --sing-box-version 1.12
ssconv convert --sub "https://example.com/sub" --target v2ray
```

Warnings and logs go to stderr. `ssconv convert --help` lists all options.

### HTTP Server

```bash
# Start the server
ssconv serve --listen 0.0.0.0:7694

# With frontend and custom cache settings
ssconv serve --listen 0.0.0.0:7694 --with-frontend 7695 --cache-ttl 3600

# Keep at most 50 hosted short links, in ./profiles
ssconv serve --listen 0.0.0.0:7694 --profile-dir ./profiles --max-profiles 50
```

`--listen` is for the API only; the frontend listens on all interfaces. The
server does not fetch from private and loopback addresses unless you start it
with `--allow-private-ips`. Use that only where nobody else can reach the
server.

Web pages from anywhere can call the API. With `--allow-private-ips`, only pages
from the same host name can, because others could read your network through the
server. The port may differ, and `localhost` and `127.0.0.1` count as the same
host.

### Cache Management

```bash
ssconv cache-info     # View cache statistics
ssconv cache-clear    # Clear cache
```

## Output Targets

| `target` | Alias | Output | Clients |
|----------|-------|--------|---------|
| `clash` (default) | `mihomo` | YAML | Mihomo and apps built on it |
| `sing-box` | `singbox` | JSON | sing-box 1.12 and later |
| `v2ray` | `xray` | JSON | Xray 26.3 and later |

V2Ray itself cannot load the `v2ray` config: V2Ray 5 needs an older outbound
layout and has neither REALITY nor Vision.

sing-box and Xray refuse a whole file over one node they cannot use, so ssconv
skips [such nodes](#supported-proxy-protocols). Groups and policies that relied
on a skipped node use the next usable one or the `Proxy` group (the first group,
if none has that name), never `DIRECT`. Nodes of type `direct` and `reject` count
as `DIRECT` and `REJECT`, and come after all other nodes in a group. Nodes named
like a group, a Tailscale outbound or a built-in policy are renamed for these two
clients: `Proxy` becomes `Proxy-2`.

Warnings name these nodes and other differences from Clash. The CLI prints them,
the server sends them in a [header](#response). A request for these clients
fails if no usable node is left, a policy does not exist, groups contain each
other, or a group has the type `relay`.

### sing-box Versions

sing-box 1.14 changed the setting for rule-set downloads, and 1.15 no longer
starts with the old one. Give the version of your client with
`--sing-box-version 1.12` or `sing_box_version=1.12`. The server otherwise takes
it from the `User-Agent`, which the sing-box apps send. The default is 1.14 and
later; versions before 1.12 are refused.

### Differences from Clash

| | sing-box | Xray |
|---|----------|------|
| `select` group | can be switched in the app | always its first member; if that is a node, the fastest node of the group |
| `select` group starting with `REJECT` or `PASS` | `REJECT` always blocks, `PASS` always goes on to the next rule | same |
| `fallback` group | fastest node, or direct if `DIRECT` comes first | same |
| `load-balance` group | fastest node | random node |
| [Rule sets](#rule-modes) | downloaded by the app, or built in | built in |
| DNS servers | the first usable one of each list | several, but only the first for `DIRECT` rule sets |
| Fake IP | yes | no, the DNS mode has no effect |
| [Tailscale](#tailscale-outbounds) | yes | left out |
| Inbounds | TUN, and a local HTTP/SOCKS port | a local HTTP/SOCKS port |

- sing-box downloads all remote rule sets on its first start, through the proxy,
  and does not start without them.
- `DIRECT` later in a `fallback` group, or anywhere in a `load-balance` group, is
  not used. If all nodes are down, connections fail.
- sing-box resolves names before it checks IP rules. The node gets the address
  instead of the name, and names that do not resolve fail.
- sing-box 1.12 and 1.13 do not start if the host name of a WireGuard node does
  not resolve. They also cannot use REALITY nodes on an Xray 26.12 server.
- In Xray, `geosite:cn` and `geoip:cn` alone make a config of about 5 MB, which
  can be too much for a phone.
- Xray finds group members by the beginning of their name, so `HK` is renamed to
  `HK ·` if its group must not catch `HK 2`. A node called `dns-out` becomes
  `dns-out-2`.

## HTTP API

### `GET /convert`

Convert subscriptions to a config for one of the [targets](#output-targets). Two
parameter modes:

#### Simple Mode (query parameters)

```
GET /convert?target=clash&sub=URL1|URL2&rules=geosite:google%3EProxy,geoip:cn%3EDIRECT&final=Proxy
```

Percent-encode the values, at least `>` (`%3E`), `#` (`%23`) and `&` (`%26`).
The examples below are not encoded.

| Parameter | Description | Example |
|-----------|-------------|---------|
| `target`  | [Output target](#output-targets) (default: `clash`) | `clash`, `sing-box`, `v2ray` |
| `sing_box_version` | [sing-box version](#sing-box-versions) of the client, for `target=sing-box` only | `1.12` |
| `sub`     | Subscription sources, pipe-separated. Each source may be a remote subscription URL or a supported raw proxy link. | `https://a.com/sub\|hysteria2://host:443/?password=secret` |
| `rules`   | Rule sources in `source>policy` format, comma-separated | `geosite:google>Proxy,geoip:cn>DIRECT` |
| `final`   | Fallback policy (default: `DIRECT`) | `Proxy` |
| `groups`  | Proxy groups in `name:type` format, comma-separated | `Proxy:select,Auto:url-test` |
| `inline`  | Inline rules instead of rule-providers (`true`/`false`) | `true` |
| `mrs`     | Prefer MRS for compatible rule-providers (`true`/`false`), Clash only | `true` |
| `port`    | Local HTTP/SOCKS port | `7891` |
| `dns`     | [DNS mode](#dns-modes) (default: `fake-ip`), not for `v2ray` | `fake-ip`, `redir-host` |
| `ipv6_mode` | [IPv6 mode](#ipv6-modes) (default: `rule-based`) | `rule-based`, `strict-block`, `unrestricted` |
| `reality_mlkem` | [X25519MLKEM768 for REALITY nodes](#reality-and-x25519mlkem768) (`true`/`false`, default: `true`), Clash only | `false` |
| `tailscale` | [Tailscale outbound](#tailscale-outbounds) spec, repeatable, not for `v2ray` | `name=home,accept-routes=true` |

#### Full Mode (compressed JSON)

For complex configurations, encode the full request as a compressed JSON blob:

```
GET /convert?q=BASE64URL_ENCODED_DEFLATED_JSON
```

The `q` parameter contains `BASE64URL(DEFLATE(JSON))` where the JSON is a
`ConversionRequest`:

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
    {"source": "geosite:category-ads", "policy": "REJECT", "behavior": "domain", "inline": true},
    {"source": "https://example.com/custom/rules.yaml", "policy": "Proxy", "behavior": "classical"}
  ],
  "final_policy": "Proxy",
  "clash_options": {
    "mixed_port": 7890,
    "allow_lan": false,
    "mrs_rule_providers": true,
    "ipv6_mode": "rule-based",
    "reality_mlkem": true,
    "log_level": "info",
    "external_controller": "127.0.0.1:9090",
    "dns": {
      "enhanced_mode": "fake-ip"
    }
  },
  "tailscale_outbounds": [
    {"name": "home", "auth_key": "tskey-auth-x", "cidrs": ["192.168.1.0/24"], "accept_routes": true}
  ]
}
```

`clash_options` applies to sing-box and Xray too, where they have the feature.
`"sing_box_version": "1.12"` goes next to `target`.

**Why DEFLATE + base64url?** JSON configs can be verbose. Compression typically
reduces them by 60-80%. base64url encoding is URL-safe without additional
percent-encoding. The result is a single string that can be shared or bookmarked.

#### Encode / decode requests

```bash
# CLI: encode a JSON file into a compact q parameter
ssconv encode -i request.json

# CLI: decode back to readable JSON
ssconv decode "eNqLVkrOz0nVUUqu..."
```

Or use the HTTP endpoint:

```
GET /encode?target=clash&sub=https://example.com/sub&rules=geosite:google%3EProxy
```

#### Response

Clash configs are `text/yaml`, the others `application/json`. Errors are plain
text: `400` if the request cannot work, `502` if a subscription or rule set could
not be fetched. Warnings for sing-box and Xray are in `X-Ssconv-Warnings`, a JSON
array in ASCII of at most 4 KB:
`["Skipped 1 node that sing-box cannot use: SSR (ssr)."]`

### `GET /health`

Health check. Returns `ok`.

### Upstream Header Forwarding

When the upstream subscription response includes any of the following headers,
ssconv forwards them on the generated response:

- `content-disposition`
- `profile-update-interval`
- `subscription-userinfo`
- `profile-web-page-url`

When multiple subscriptions are fetched, the first response providing each
header wins.

A short link forwards only `subscription-userinfo` and `profile-update-interval`,
and only if they contain nothing but numbers. Providers put the account or the
subscription URL into the other two.

## Hosted Short Links

`ssconv serve` can store a request and serve its config at a short address,
which stays the same when you change the request. Create and edit short links in
the [frontend](ssconv-frontend/README.md#short-links) or with the API.

```
http://your-server:7694/s/<id>
http://your-server:7694/s/<id>?target=sing-box
```

The answer is the same as from `/convert`, with freshly fetched subscriptions.
`target` overrides the stored target. No other parameter is read.

### API

| Request | Answer |
|---------|--------|
| `POST /profiles` with a `ConversionRequest` as JSON | `201`, `{"id", "token"}` |
| `GET /profiles/<id>` | `200`, `{"id", "request", "created_at", "updated_at"}`, times in Unix seconds |
| `PUT /profiles/<id>` with a complete new request | `200`, `{"id", "updated_at"}` |
| `DELETE /profiles/<id>` | `204` |

The edit token is shown only once, in the answer to `POST`. The other requests
need it in the header `Authorization: Bearer <token>`. Errors are plain text. To
create a link with curl: `curl -d @request.json http://127.0.0.1:7694/profiles`

The **edit link** is the short link followed by `#` and the token. Paste it into
**Import URL** in the frontend to edit the link from another browser. The part
after `#` is not sent to the server.

### Security

| Whoever has | can |
|-------------|-----|
| the short link | use all nodes. The config contains their passwords, Tailscale auth keys and the URLs of custom rule sets that the client downloads. Your data usage and the update interval are [passed on](#upstream-header-forwarding) |
| the edit link | also read the stored request with its subscription URLs, and change or delete the link |
| access to the server's files | read all stored requests in plain text. Tokens are stored as hashes, and a lost one cannot be recovered |
| access to the API | create links until the limit is reached. There is no login |

On a public server:

- Do not use `--allow-private-ips`.
- Create your links, then restart with `--max-profiles 0`. They keep working and
  can be edited, but nobody can create new ones.
- Put a reverse proxy with TLS in front and let the API listen on
  `127.0.0.1:7694`. Otherwise links, tokens and configs travel unencrypted.
- Protect the access log of the proxy. It usually records short links and the
  complete queries of `/convert`.

### Storage

Each link is a file, `<id>.json`, that only the user running ssconv can read.
The directory is `--profile-dir`, else `$STATE_DIRECTORY/profiles`
(`/var/lib/ssconv/profiles` with systemd and Docker), else
`$XDG_DATA_HOME/ssconv/profiles` or `~/.local/share/ssconv/profiles`. Two
servers must not share it, or changes can get lost.

If `--profile-dir` cannot be used, the server does not start. With the others it
logs a warning and runs without short links.

Links do not expire. The limit is 1000, or what you set with `--max-profiles`.
To back them up, copy the directory; the server can keep running. To delete a
link without its token, remove its file. A damaged file is renamed to
`<id>.json.damaged` at the next start, and the link is gone.

## Rule System

### DNS Modes

`ssconv` supports two DNS strategies through `--dns-mode`, the simple-query
`dns` parameter, or `clash_options.dns.enhanced_mode`. Xray has neither and only
uses the resolvers:

- **`fake-ip` (default):** emits Mihomo's rule-based fake-IP filter. Domain and
  classical rule providers requested with `DIRECT` or `PASS` use `real-ip`;
  proxy and `REJECT` / `REJECT-DROP` policies stay on `fake-ip` so blocked
  domains do not trigger real IP lookups. The final `MATCH` action follows
  `final_policy`. IP-CIDR providers are skipped because a DNS question has no
  resolved address to match yet.
- **`redir-host`:** omits all fake-IP fields and always returns real DNS
  answers. This avoids fake-IP application compatibility issues.

Both strategies use the same resolver topology:

- Cloudflare (`1.1.1.1`, `1.0.0.1`) and Google Public DNS (`8.8.8.8`,
  `8.8.4.4`) DoH are reached through the `Proxy` policy.
- Encrypted AliDNS/DNSPod resolvers bootstrap proxy-node domains and
  re-resolve traffic selected for `DIRECT`.
- DNS listens on loopback (`127.0.0.1:1053`) by default. sing-box and Xray have
  no such port. They answer the DNS queries that pass through them, or leave
  names to the system if `clash_options.dns` has `"enable": false`.
- sing-box and Xray ask `proxy_server_nameserver` and `default_nameserver`
  directly, even with a `#Group` on them.

Rule-aware fake-IP classification is static: it uses the policy in the
conversion request. Changing an auto-created service group from `Proxy` to
`DIRECT` at runtime does not rewrite the DNS filter.

### IPv6 Modes

Set the mode with `--ipv6-mode`, the simple-query `ipv6_mode` parameter, or
`clash_options.ipv6_mode`. In the Clash config it does this:

| Mode | `dns.ipv6` | `dns.fake-ip-range6` (`fake-ip` only) | `IP-CIDR6,::/0,REJECT` rule | Use it when |
|------|------------|---------------------------------------|-----------------------------|-------------|
| `rule-based` (default) | `true` | only if you set a range | no | direct sites should use your IPv6 connection |
| `unrestricted` | `true` | `2001:2::1/64`, or the range you set | no | apps also need IPv6 addresses for proxied domains |
| `strict-block` | `false` | never | yes | apps should not use IPv6, except to reach the tailnet |

- `rule-based` is the default since v0.5.0. `strict-block` is what v0.4.0 did.
- With `fake-ip`, `rule-based` gives proxied domains only an IPv4 fake IP, and
  the proxy server resolves the name. `DIRECT` domains get their real `AAAA`
  records.
- `2001:2::1/64` lies in a range reserved for benchmarking (RFC 5180). Browsers
  treat `fc00::/7` addresses as local network and may block pages that use them.
  Set another range with `clash_options.dns.fake_ip_range6`.
- `rule-based` keeps an explicit `"ipv6": false` in `clash_options.dns`. `q`
  tokens made by `ssconv encode` or `/encode` of v0.4.0 and older contain it if
  the request set any DNS option, such as the DNS mode, because all other DNS
  defaults were written too. Encode the original request again to get `AAAA`
  records.
- `unrestricted` ignores that field. It writes `dns.ipv6: false` only when
  `clash_options.ipv6` is `false`.

sing-box and Xray configs follow the same modes, but `"ipv6": false` in
`clash_options` turns off `AAAA` records in all of them. Xray has no fake IP, so
`unrestricted` equals `rule-based` there. With `strict-block` or `"ipv6": false`
it uses IPv4 for direct connections and for nodes given by host name.

### Rule Sources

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
| `asn:<id>` | `.../meta/asn/AS<id>.list` | ipcidr |

Browse the available sets on the
[`meta` branch](https://github.com/MetaCubeX/meta-rules-dat/tree/meta/geo).

Anything else is rejected with an error (HTTP `400` on `/convert` and
`/encode`). That includes the blackmatrix7 shorthands of earlier versions
(`Clash:`, `Surge:`, `Loon:`, `QuantumultX:`, `Shadowrocket:`, `AdGuard:`): use
the matching `geosite:` or `geoip:` set, or the full URL of the `.yaml` or
`.list` file.

sing-box downloads the same sets as `.srs` files from the `sing` branch.

### Policy Groups

Every rule source gets a select group named after the service, with the
requested policy as its first choice, so you can switch services one by one in
the client:

| Source | Group |
|--------|-------|
| `geosite:telegram`, `geoip:telegram` | `Telegram` |
| `geosite:cn`, `geoip:cn` | `CN` |
| `geosite:category-ads-all` | `Ads-All` |
| `asn:13335` | `ASN-13335` |
| `https://example.com/custom/openai.yaml` | `openai` |

- Sources with the same group name and the same policy share one group. With
  different policies the second one gets its own group, e.g. `Cloudflare-2`.
- A name already used by a proxy node, another group, or a Mihomo built-in such
  as `DIRECT` also gets a number.
- To use a group of your own, define it in `proxy_groups` and set it as the
  policy: `geosite:telegram>Telegram` goes straight to your `Telegram` group.
- In sing-box, rule sets with the policy `REJECT` or `PASS` get no group.

### Rule Modes

Who downloads the rules depends on the mode and the target:

| Mode | Clash | sing-box | Xray |
|------|-------|----------|------|
| Provider (default) | client, as YAML or text | client, as `.srs` | ssconv |
| MRS: `--mrs-rules`, `mrs=true`, `"mrs_rule_providers": true` | client, as `.mrs` | as above | ssconv |
| Inline: `--inline-rules`, `inline=true`, `"inline": true` on a rule set | ssconv | ssconv | ssconv |

What ssconv downloads is built into the config and changes only when the client
updates its subscription. For sing-box, ssconv also downloads custom URLs in
every mode, except `.srs` and `.json` files. MRS mode lowers Mihomo's memory use
at startup. It works for presets only, and not together with inline mode on the
command line or in a simple query.

A custom rule set is named after its URL, without credentials, query and
fragment. In sing-box and Xray configs and in Clash configs from a short link, a
built-in list shows only the file name, or `Custom` if the URL has none. Lists
that the client downloads have their full URL in the config.

### Source Format Handling

- **Raw URLs**: In Clash configs, the file extension decides the provider
  format: `.yaml` / `.yml`, `.mrs`, or text for everything else. `behavior` says
  how the entries are read (`domain`, `ipcidr` or `classical`); CLI and
  simple-query rules use `classical`.
- **Files that ssconv reads itself** can be YAML with `payload:` or plain-text
  lists, whatever their extension. `.mrs` works only in Clash, `.srs` and
  `.json` only in sing-box. Entries that sing-box and Xray do not have, such as
  `DOMAIN-REGEX`, are left out with a warning.

### Caching & Fallback

- **Rule-set content** is cached to disk with a configurable TTL (default: 24h).
  Cache location: `~/.cache/ssconv/` (configurable via `--cache-dir`).
- Only the user that runs ssconv can read the cache. Files from v0.5.0 and older
  contain rule-set URLs; `ssconv cache-clear` removes them.
- **Subscription content is never cached** -- always fetched fresh.
- On rule fetch failure with valid cache (even expired): falls back to cached
  content with a warning.
- On rule fetch failure with no cache: returns an error.

### Rule Ordering & Deduplication

- Rules are compiled in the order specified in the request.
- Duplicates (same type + payload) are deduplicated, keeping the first occurrence.
- The `MATCH` (final/fallback) rule is always appended last.

## Tailscale Outbounds

Phones allow only one active VPN, so the Tailscale app and a Mihomo or sing-box
client cannot run side by side. ssconv can put your tailnet inside the generated
config instead, as one or more Tailscale outbounds next to the subscription's
proxies. A subscription is still required. Without Tailscale outbounds the
output does not change.

### Fields

JSON uses the snake_case names below; the kebab-case form (`auth-key`) is
accepted too.

| Field | Type / default | Meaning |
|-------|----------------|---------|
| `name` | string, `tailscale` | Outbound name, at most 64 characters. Must be unique, not a built-in policy such as `DIRECT` or a proxy group's name, and without whitespace or any of ``/ \ ? # @ : [ ] % , \| ^ { } ` `` |
| `hostname` | string | Device name shown in the tailnet |
| `auth_key` | string | Auth key (`tskey-auth-...`) or OAuth client secret (`tskey-client-...`, requires `advertise_tags`) |
| `advertise_tags` | list, max 32 | Tags for this device, each starting with `tag:` |
| `control_url` | string | Headscale or other control server, `http://` or `https://` |
| `state_dir` | string | Where Mihomo keeps this device's identity: a relative path without `..`, different for every outbound |
| `ephemeral` | bool | Register as an ephemeral device |
| `udp` | bool, `true` | Carry UDP. ssconv always writes it, because Mihomo's own default is `false` |
| `accept_routes` | bool | Accept subnet routes advertised in the tailnet. Set it to `true` when using `cidrs` |
| `exit_node` | string | Exit node IP, or `auto:any` |
| `exit_node_allow_lan_access` | bool | Keep the local network reachable while using an exit node |
| `dialer_proxy` | string | Proxy or group used to reach the tailnet |
| `interface_name` | string | Network interface to bind to |
| `routing_mark` | integer | Routing mark for outgoing connections |
| `ip_version` | string | `dual`, `ipv4`, `ipv6`, `ipv4-prefer` or `ipv6-prefer` |
| `include_in_proxy_group` | bool, automatic | Whether to list the outbound in `Proxy`. Automatic means only when `exit_node` is set |
| `cidrs` | list, max 64 | Extra subnets to route to the tailnet, e.g. `192.168.1.0/24` |
| `domains` | list, max 64 | Extra domain suffixes to route and resolve through the tailnet, e.g. `home.lan` |

The last three only steer ssconv and are not written to the outbound.

### Specs

`--tailscale` and the `tailscale` query parameter take one spec per outbound
and can be repeated. A spec is either shorthand or a JSON object:

```
name=home,auth-key=tskey-auth-x,cidrs=192.168.1.0/24|10.0.0.0/8,domains=home.lan,accept-routes=true
```

```json
{"name": "home", "auth_key": "tskey-auth-x", "cidrs": ["192.168.1.0/24", "10.0.0.0/8"], "accept_routes": true}
```

In shorthand, commas separate the fields and `|` separates list items. Use JSON
when a value contains either character. Specs without a name are numbered
`tailscale`, `tailscale-2`, and so on. In the `tailscale_outbounds` JSON array
there is no numbering, so name every outbound when there are several.

### Generated Config

For `name=home,auth-key=tskey-auth-x,cidrs=192.168.1.0/24,domains=home.lan,accept-routes=true`
(excerpt):

```yaml
dns:
  nameserver-policy:
    +.ts.net: tailscale://home
    +.home.lan: tailscale://home
  direct-nameserver-follow-policy: true  # tailnet names also resolve when the group is set to DIRECT
  fake-ip-filter:              # fake-ip mode only
    - DOMAIN-SUFFIX,ts.net,real-ip
    - DOMAIN-SUFFIX,home.lan,real-ip
proxies:
  # ... subscription proxies
  - name: home
    type: tailscale
    auth-key: tskey-auth-x
    udp: true
    accept-routes: true
proxy-groups:
  - name: Tailscale
    type: select
    proxies: [home, DIRECT, REJECT]
rules:
  - IP-CIDR6,::1/128,DIRECT,no-resolve
  - DOMAIN-SUFFIX,home.lan,Tailscale
  - IP-CIDR,192.168.1.0/24,Tailscale,no-resolve
  - DOMAIN-SUFFIX,ts.net,Tailscale
  - IP-CIDR,100.64.0.0/10,Tailscale,no-resolve
  - IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve
  # ... STUN rules, rule sets, final policy
```

The Tailscale rules come before all rule sets, so a private-network rule set
cannot catch tailnet traffic first. With `ipv6_mode=strict-block`, the
`IP-CIDR6,::/0,REJECT,no-resolve` rule follows directly after them, so the
tailnet stays reachable over IPv6. MagicDNS names under `ts.net` and your extra
`domains` are resolved by the tailnet.

The group is called `Tailscale`, or `Tailscale-2` and so on when a proxy already
has that name. If the request defines its own `Tailscale` group of type
`select`, the outbounds are added to it; a group of any other type is left alone
and the generated one is called `Tailscale-2`. Whenever the generated group has
another name, a policy named `Tailscale` still means the proxy or group that is
called that.

### Several Outbounds

- Outbounds without a `state_dir` each get their own, such as
  `tailscale-<name>`, so their identities do not overwrite each other. A single
  outbound uses Mihomo's default directory, `tailscale`; see
  [Device identity](#notes) before changing the number of outbounds.
- `cidrs` and `domains` go straight to the outbound that lists them, so several
  tailnets work at the same time.
- The default routes (`ts.net`, `100.64.0.0/10`, `fd7a:115c:a1e0::/48`) go to
  the `Tailscale` group. `ts.net` names are resolved by the first outbound
  unless another one lists `ts.net` in `domains`.
- A more specific domain or subnet wins over a wider one, including the default
  routes. For identical entries, the first outbound listed wins.

### Notes

- **`Proxy` and `Auto`**: an outbound joins `Proxy` only when it has an
  `exit_node` or sets `include_in_proxy_group` to `true`. `Auto` and other
  probing groups never include Tailscale outbounds: without an exit node they
  cannot reach the public test URL.
- **At home**: with a single outbound, `cidrs` and `domains` also follow the
  `Tailscale` group. Switch the group to `DIRECT` to reach your LAN directly.
- **General traffic**: using `Tailscale` as the policy for rule sets or as the
  final policy needs an exit node.
- **Device identity**: going from one outbound to several, or back, changes the
  automatic state directories, so a device registers again (a one-time auth key
  will not work a second time) or picks up another one's identity. To avoid
  that, set `state_dir` yourself before changing the list, using `tailscale` for
  the outbound that is already in use.
- **Other targets**: in sing-box the `Tailscale` group has no `REJECT`, and
  `advertise_tags`, `udp: false`, `interface_name` and `routing_mark` are left
  out with a warning, because some supported versions lack them. Xray has no
  Tailscale; the policy `Tailscale` leads to `Proxy` there.
- **`dialer_proxy`**: do not point it at a group that contains the same
  outbound.
- **Auth keys**: a key in a URL ends up in browser histories and server logs.
  Leave `auth_key` out to avoid that; Mihomo then logs a login link on first
  start. A [short link](#hosted-short-links) does not contain the key, but its
  config does.

## Operational Limits

| Limit | Default | Scope |
|-------|---------|-------|
| Max cache size | 128 MiB | Total on-disk rule cache |
| Max single rule file | 3 MiB | Per fetched rule file; 8 MiB for presets with sing-box and Xray |
| Max rules together | 600,000 entries, 64 MiB | Per conversion for sing-box and Xray; long entries count more than once |
| Max subscription body | 4 MiB | Per fetched subscription |
| Nodes together | 20,000 | Per conversion for sing-box and Xray |
| YAML size | 1,000,000 values, 128 levels | Per subscription or rule file, with aliases written out |
| Subscriptions per request | 3 | Maximum subscription sources in one request |
| Rule sets per request | 100 | Maximum rule-set sources in one request |
| Proxy groups per request | 50 | Maximum proxy groups in one request |
| Tailscale outbounds per request | 10 | Maximum Tailscale outbounds in one request |
| Encoded `q` parameter | 64 KiB | Maximum base64url-encoded `q` string length |
| Decompressed `q` payload | 512 KiB | Maximum inflated JSON size from `q` parameter |
| HTTP conversion concurrency | 2 | Concurrent conversions in `serve` mode |
| HTTP encode concurrency | 2 | Concurrent `/encode` requests in `serve` mode |
| Stored short links | 1000 | Per server, set with `--max-profiles` |
| Short link request | 128 KiB, 30 s | Maximum body of `POST` and `PUT /profiles`, and time to send it |

- Requests exceeding per-request limits are rejected with a 400 error.
- The `q` parameter is protected against compression bombs: both the encoded
  length and the decompressed payload size are bounded.
- `geosite:cn` and `geoip:us` together have about 360,000 entries. A conversion
  for Xray with 600,000 can need 700 MB of memory.

## Server Deployment

### Install Script Reference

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

`upgrade` keeps the configuration and the short links. It overwrites the systemd
unit; put changes to that into an override (`sudo systemctl edit ssconv`).
`uninstall -y` also deletes the configuration and all short links.

### Installed Layout

| Path | Purpose |
|------|---------|
| `/usr/local/bin/ssconv` | Binary |
| `/etc/ssconv/ssconv.env` | Service configuration (environment file) |
| `/var/lib/ssconv/cache/` | Downloaded rule sets, can be deleted |
| `/var/lib/ssconv/profiles/` | [Hosted short links](#hosted-short-links), worth a backup |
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

The config file is preserved across upgrades -- only created on first install.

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

### Logging

ssconv logs to stderr: its listen address, the directory for short links, every
download, and failures. Subscriptions appear with number and host, rule sets
with preset name or host. Full URLs, short link IDs, tokens, passwords and keys
are not logged. `RUST_LOG=ssconv=warn` limits the log to problems.

### Release Artifacts

Each release publishes pre-built binaries for Linux:

| Artifact | Target |
|----------|--------|
| `ssconv-linux-amd64.tar.gz` | x86_64 |
| `ssconv-linux-arm64.tar.gz` | aarch64 |

Artifacts are attached to [GitHub Releases](../../releases) along with a
`checksums.txt` file containing SHA-256 hashes.

## Architecture

```
ssconv/
+-- crates/
|   +-- ssconv-core/       # Platform-neutral core (no tokio, no filesystem)
|   |   +-- model.rs       # ProxyNode, rule, proxy-group models
|   |   +-- parser.rs      # Subscription content parsing
|   |   +-- rule.rs        # Rule-set parsing, preset expansion, deduplication
|   |   +-- request.rs     # ConversionRequest model + URL encoding/decoding
|   |   +-- plan.rs        # Groups, policies, DNS and Tailscale routes, shared by all targets
|   |   +-- generator.rs   # Clash/Mihomo YAML generation
|   |   +-- singbox.rs     # sing-box JSON generation
|   |   +-- xray.rs        # Xray JSON generation
|   |   +-- json.rs        # JSON formatting
|   |   +-- pipeline.rs    # Full conversion pipeline (parse -> compile -> generate)
|   +-- ssconv-wasm/       # WASM adapter (wasm-bindgen exports)
+-- src/
|   +-- main.rs            # Entry point
|   +-- cli.rs             # CLI adapter (clap)
|   +-- http.rs            # HTTP adapter (axum)
|   +-- service.rs         # Service layer (fetch orchestration, caching)
|   +-- cache.rs           # File-based cache with TTL
|   +-- profiles.rs        # Hosted short links, one file each
+-- tests/                 # Integration tests
```

The core crate (`ssconv-core`) takes pre-fetched string content and produces
output through pure computation. It has zero dependency on async runtimes, HTTP
clients, or filesystems. The service layer in the binary crate handles all I/O,
then hands data to the core pipeline.

### WASM

The `ssconv-core` crate is designed for WASM compatibility (no async, no I/O, no
platform-specific code). The `ssconv-wasm` crate provides a wasm-bindgen wrapper
with five exports:

- `rule_sets_to_fetch(request_json) -> [{"source": {...}, "url": "..."}]`, what to download before `convert`
- `convert(request_json, subscription_contents_json, rule_set_entries_json) -> yaml or json`
- `convert_with_warnings(...) -> {"body": "...", "warnings": ["..."]}`, same arguments
- `encode_request(request_json) -> encoded_string`
- `decode_request(encoded_string) -> request_json`

```bash
cd crates/ssconv-wasm
wasm-pack build --target web
```

## Supported Proxy Protocols

| Protocol | Link Format | Clash Type | sing-box | Xray | Notes |
|----------|------------|------------|----------|------|-------|
| Shadowsocks | `ss://...` (SIP002 + legacy) | `ss` | yes | yes | Traditional AEAD + SIP-2022 (2022-blake3-*) |
| VMess | `vmess://BASE64(JSON)` | `vmess` | yes | yes | |
| Trojan | `trojan://pass@host:port?params` | `trojan` | yes | yes | |
| VLESS | `vless://uuid@host:port?params` | `vless` | yes | yes | TCP, WS, gRPC, H2, QUIC; TLS, Reality, ECH |
| ShadowsocksR | `ssr://BASE64(...)` | `ssr` | -- | -- | |
| Hysteria | `hysteria://host:port?params` or `hy://...` | `hysteria` | yes | -- | Speeds as `up` / `down` or `up-speed` / `down-speed` |
| Hysteria2 | `hysteria2://[auth@]host[:port]/?key=value` or `hy2://...` | `hysteria2` | yes | -- | Query keys are preserved; supports query password and port hopping ranges |
| TUIC | `tuic://uuid:pass@host:port?params` | `tuic` | yes | -- | v5, congestion control, UDP relay mode |
| AnyTLS | `anytls://pass@host:port?params` | `anytls` | yes | -- | |
| SOCKS5 | `socks5://` or `socks://` | `socks5` | yes, without TLS | yes | Optional auth |
| HTTP | `http://user:pass@host:port` | `http` | yes | yes | TLS via `https://` scheme |
| WireGuard | -- | `wireguard` | yes | -- | |
| SSH | -- | `ssh` | yes | -- | |

All protocols are also parsed from Clash YAML `proxies` sections. Nodes of other
types, such as `snell`, are kept for Clash only. For sing-box, option names may
be written with `_` instead of `-`.

A node is also skipped if the client lacks one of its options. The most common:

| Option | sing-box | Xray |
|--------|----------|------|
| Transports for VMess, VLESS, Trojan | TCP, WS, HTTPUpgrade, gRPC, H2 with TLS, HTTP without TLS | TCP, HTTP header, WS, HTTPUpgrade, gRPC, XHTTP |
| Shadowsocks plugins | `obfs`, `v2ray-plugin`, `shadow-tls` | none |
| VLESS encryption | no | yes |
| Certificate pin (`fingerprint`) | no | yes |
| `skip-cert-verify` | yes | no; the node stays, but needs a valid certificate |
| VMess with `alterId` above 0 | yes | only on servers that also accept AEAD |
| VLESS without TLS, REALITY or encryption | yes | only to private addresses |

### REALITY and X25519MLKEM768

By default ssconv writes `support-x25519mlkem768: true` into the `reality-opts`
of VLESS REALITY nodes. It turns on the post-quantum key share in Mihomo's
handshake, for REALITY servers on Xray v26 and later. sing-box and Xray have no
such switch.

A value from the subscription is kept, `true` or `false`. It is read from
`reality-opts` in Clash YAML and from the `support-x25519mlkem768` parameter of
`vless://` links.

To leave the key out of nodes without a value, use `--reality-mlkem false`,
`reality_mlkem=false`, or `"reality_mlkem": false` in `clash_options`.

## Limitations

- **Output formats**: No V2Ray 5, Surge or others.
- **Rule formats**: Only YAML `payload:` and `.list` text rules. Binary formats
  (`.dat`, `.db`, `.mmdb`) are not parsed.
- **Node options**: Clash configs lose some options of `ss`, `ssr`, `vmess`,
  `vless`, `trojan`, `tuic`, `socks5` and `http` nodes, among them
  `dialer-proxy` (the node then connects directly), `smux`, `fingerprint`,
  client certificates, `ip-version`, `interface-name`, `routing-mark`, `tfo`,
  `mptcp`, `udp-over-tcp`, VLESS `encryption` and `xhttp-opts`, parts of
  `ws-opts`, and for VMess and Trojan `reality-opts`, `ech-opts` and
  `client-fingerprint`. sing-box and Xray configs use them where they can.
- **No regex filtering**: Proxy group node filtering uses substring match, not
  full regex.
- **DNS rule timing**: IP-CIDR/GeoIP rules cannot choose fake versus real DNS
  answers before resolution. Pair important direct IP rules with a domain rule
  set when real-IP application compatibility is required.
- **URL length**: The compressed `q` parameter may exceed browser URL limits for
  very complex configurations.

## License

MIT
