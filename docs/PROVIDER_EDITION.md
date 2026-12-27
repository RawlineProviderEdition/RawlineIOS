# Rawline Provider Edition (iOS)

`RawlineProviderEdition/RawlineProviderEditioniOS` is the Provider Edition fork of [ttrroyy/RawlineIOS](https://github.com/ttrroyy/RawlineIOS). It adds persistent provider-managed subscription enforcement, INCY/Happ autorouting, pre-tunnel bootstrap DoH server address resolution, locked subscription request identity, and Happ/INCY `serverDescription` rendering while staying cleanly mergeable with upstream.

## Managed Subscription Policy (`hide-url: 1`)

- **Activation & Non-Downgrade**: A subscription response carrying `hide-url: 1` (HTTP header case-insensitive, or `#hide-url: 1` / `//hide-url: 1` body comment fallback) permanently latches the subscription into provider-managed mode. Subsequent refreshes omitting `hide-url` or returning `0` never downgrade a managed subscription.
- **Independent Durable Ledger**: Managed subscription IDs and normalized URLs are persisted independently of `profiles.json` in the App Group container (`managed_subscriptions.json` via `ManagedLedger`). Stripping managed flags from `profiles.json` is automatically repaired on load; a corrupted ledger fails closed so managed protections remain active.
- **Configuration & URL Disclosure Prevention**:
  - Subscription URLs are hidden and non-editable; QR/copy/share actions for managed subscriptions and their member servers are blocked.
  - Managed servers cannot be edited, copied, exported, or moved across managed/unmanaged boundaries.
  - Diagnostic logs automatically force redaction and strip managed subscription URLs and hosts whenever any managed subscription exists.
- **Backup Isolation**:
  - JSON and `.rwlbackup` exports exclude managed subscriptions and their member servers.
  - Restoring a JSON or `.rwlbackup` preserves all live managed subscriptions verbatim and drops any incoming managed groups, corrupted group metadata (fail closed), or URL collisions with live managed subscriptions.

## INCY / Happ Autorouting & Hardened Provider Routing

- Supports remote INCY autorouting via `autorouting` HTTP header or inline `incy://autorouting/...` directives in addition to Happ inline `routing` headers and `happ://routing/...` links.
- Remote autorouting and provider geo fetches enforce HTTPS-only URLs, DNS-time SSRF public-IP validation (blocking loopback, RFC1918, CGNAT, link-local, ULA, and documentation ranges), manual HTTPS-only redirect validation (max 5 hops), 2 MiB streaming cap, HTTP/1.1 retry fallback, and atomic staged file replacement.
- Managed subscriptions require valid provider routing (retaining last-known-good routing across transient refresh failures and failing closed before tunnel start if none is available).
- Read-only `ProviderRouteDetailView` lets users inspect active provider routing rules without modifying them or exposing managed URLs.

## Runtime Security Locks & Landing Proxy

- **Unconditional Provider Edition Locks**:
  - `blockQUIC = true` and `bypassLAN = true` are enforced globally.
  - Subscription identity is locked to `Happ/3.0 RWPE-7XLESLA56TXZ44HQ92` (with `-<7-char-commit-hash>` appended on CI builds), HWID headers (`x-hwid`, `x-device-os`, `x-ver-os`, `x-device-model`) enabled, and strict TLS verification enforced (`allowInsecureRequests = false`). User-Agent / HWID / insecure-TLS UI controls are hidden or locked.
  - One-time `SecureDefaultsMigration` enables auto-update on open for fresh installs and locks provider security settings; `StartupRefreshDeduplicator` suppresses rapid duplicate refresh bursts.
- **Managed Runtime Locks**:
  - When connecting to a managed server, `lanShare`, `dashboard`, and `stats` are disabled in both Swift and Go (`BuildConfig`), user route profiles are ignored, and provider routing is mandatory.
  - **Landing proxy (Cloudflare WARP)** remains allowed in managed mode because traffic still exits through the provider server first.

## Pre-Tunnel Bootstrap DoH (`server-address-resolve-*`)

Supports INCY/Happ pre-tunnel bootstrap DNS-over-HTTPS headers (HTTP headers take priority over leading `#`/`//` body comments):

- `server-address-resolve-enable: 1` (or `0` / `true` / `false`)
- `server-address-resolve-dns-domain`: HTTPS DoH endpoint URL (defaults to known DoH for pinned IP or `https://dns.google/dns-query`)
- `server-address-resolve-dns-ip`: Optional pinned IPv4/IPv6 literal (defaults to `8.8.8.8` when domain is omitted)

Key guarantees:
1. Prefers IPv4 `A` records unless the active physical interface has a routable global unicast IPv6 address (excluding link-local, ULA, loopback, and documentation prefixes).
2. Preserves explicit SNI / transport `Host` headers untouched, and backfills empty SNI (`tls.server_name`, `tlsSettings.serverName`, `realitySettings.serverName`) and empty transport `Host` (`ws`, `http`, `httpupgrade`, `xhttp`, `splithttp`) with the original hostname before replacing the server address with the resolved IP.
3. Patches runtime deep clones only (never mutating stored/exported profiles on disk), skips literal IPs and native carriers, caches answers per TTL (15–300 s), and falls back gracefully to the original hostname on resolution error.
4. Binds DoH sockets directly to the physical non-`utun` interface on Darwin (`IP_BOUND_IF` / `IPV6_BOUND_IF`) before `connect()` so server switching while connected never loops through the active VPN tunnel.
5. Unconditionally updates or clears persisted bootstrap DoH settings on every subscription refresh (including empty/filtered refreshes).

## Server Descriptions (`serverDescription`)

Parses and strips `?serverDescription=<base64>` (and `&serverDescription=...` / percent-encoded variants) from server names and links, validating Base64/UTF-8 and displaying the sanitized description directly under each server name.

## Platform Notes (iOS vs Android)

The following Android-specific Provider Edition features are intentionally omitted on iOS:
- Per-app split tunneling / `VpnAppGuard` / Android `PackageCache` (consumer iOS `NEPacketTunnelProvider` does not support per-app VPN routing).
- In-app APK self-updater, APK ABI staging, and Android keystore signing (iOS distribution uses Xcode/TestFlight/sideloading).
- Android < 14 GlobalSign Root R46 CA bundle (iOS 16+ trusts GlobalSign Root R46 natively).
