# ssconv-frontend

A lightweight rule-set explorer and request builder for the ssconv backend.

## Features

- Browse available rule sets with search and category filtering
- Highlighted major groups (China, GlobalMedia, Apple, Google, OpenAI, etc.)
- Compose conversion requests visually
- Choose standard provider, low-memory MRS provider, or inline rule mode
- Choose rule-aware `fake-ip` or compatibility-first `redir-host` DNS
- Add Tailscale outbounds and use `Tailscale` as a policy
- Generate:
  - Backend URL with encoded `q` parameter
  - CLI command example
  - Raw `q` payload for sharing
- Copy-to-clipboard for all outputs
- Zero build step — pure HTML/CSS/JS

## Quick Start

Serve the directory with any static file server:

```bash
# Python
python3 -m http.server 8080 -d ssconv-frontend

# Node.js (npx)
npx serve ssconv-frontend

# Or just open index.html directly (note: fetch for rulesets.json
# requires a server due to CORS on file:// protocol)
```

Then open http://localhost:8080 in your browser.

## Architecture

- **`index.html`** — Single-page app with embedded CSS and JS
- **`rulesets.json`** — Curated metadata index of available rule sets

No build step, no node_modules, no framework. The encoding logic
(JSON → DEFLATE → base64url) uses the browser's native `CompressionStream`
API to match the backend's `flate2` + `base64url` encoding exactly.

## Rule Set Metadata

The `rulesets.json` file contains a curated list of rule sets with:

- `name` — display name
- `source` — backend shorthand value (e.g. `Clash:Apple`, `geosite:google`)
- `family` — source family (Clash, Surge, AdGuard, MetaRules, etc.)
- `category` — functional grouping (Big Tech, Video, AI, etc.)
- `highlight` — whether this is a major/important rule set
- `tags` — search keywords
- `inlineOnly` — if true, forces inline mode (e.g. AdGuard sources)

To add new rule sets, edit `rulesets.json`.

## Generated Request Format

The frontend generates requests matching the backend `ConversionRequest` schema:

```json
{
  "target": "clash",
  "subscriptions": ["https://example.com/sub"],
  "rule_sets": [
    {"source": "Clash:Apple", "policy": "Proxy", "inline": false},
    {"source": "AdGuard:Advertising", "policy": "REJECT", "inline": true}
  ],
  "final_policy": "Proxy",
  "clash_options": {
    "mrs_rule_providers": true,
    "dns": {"enhanced_mode": "fake-ip"}
  }
}
```

MRS provider mode upgrades compatible MetaRules `geosite:`, `geoip:`, and
`asn:` presets to precompiled `.mrs` files. Classical providers remain in
their normal YAML/text format.

In `fake-ip` mode, domain/classical rule sets whose requested policy is
`Proxy` return fake IPs; other rule sets return real IPs. IP-CIDR providers
remain connection-stage rules because they cannot classify a DNS question.

### Tailscale Outbounds

Each card in the Tailscale panel becomes one entry in `tailscale_outbounds`.
Only `name` and the values that differ from the defaults are written, and the
key is left out when there are no outbounds:

```json
{
  "tailscale_outbounds": [
    {
      "name": "home",
      "auth_key": "tskey-auth-x",
      "cidrs": ["192.168.1.0/24", "10.0.0.0/8"],
      "domains": ["home.lan"],
      "accept_routes": true
    }
  ]
}
```

The query-parameter URL and the CLI command carry the same outbounds as
`tailscale=` parameters and `--tailscale` options. Auth keys are saved in the
browser's local storage and are part of the generated URLs. See the main
[README](../README.md#tailscale-outbounds) for all fields.

The `q` parameter encoding is: `BASE64URL(DEFLATE_RAW(JSON))`.
