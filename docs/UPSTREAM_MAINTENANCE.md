# Upstream Maintenance Guide (`RawlineIOS`)

This repository tracks [ttrroyy/RawlineIOS](https://github.com/ttrroyy/RawlineIOS) while maintaining Provider Edition security guarantees on `dev`.

## Automated Synchronization

`.github/workflows/upstream-sync.yml` runs every 6 hours (and via `workflow_dispatch`) to synchronize upstream changes:

- **Sync modes** (`UPSTREAM_SYNC_MODE` repository variable):
  - `release` (default): tracks the latest non-draft `v*` GitHub Release in `ttrroyy/RawlineIOS`.
  - `branch`: tracks `UPSTREAM_REF` (default `dev`).
- **CI Gate**: Every clean upstream merge is pushed to a temporary integration branch (`upstream-sync/<sha>`) and verified by dispatching `.github/workflows/ios.yml` (`go-test`, `config-check`, `core`, `aivpn`, `rust`, `app`). Only commits whose exact `head_sha` passes CI are promoted to `dev` (or opened as a PR when `AUTO_MERGE_UPSTREAM=false`).
- **Conflict Handling**: If a merge conflict occurs, the workflow aborts cleanly without touching `dev` and opens/updates an idempotent conflict PR on `upstream-sync/conflict`.

## Manual Conflict Resolution Checklist

When resolving upstream merge conflicts manually:

1. Fetch and merge into a fresh branch from `origin/dev`:
   ```bash
   git fetch upstream --tags
   git checkout -b upstream-sync/<target> origin/dev
   git merge --no-ff <upstream-ref>
   ```
2. Preserve all Provider Edition invariants:
   - `Shared/ProviderPolicy.swift` & `ManagedLedger` fail-closed reconciliation in `Shared/Models.swift`.
   - `go/rlios/incy_autorouting.go`, `go/rlios/managed_policy.go`, and HTTPS/SSRF hardening in `go/rlios/provider_geo_core.go` and `go/rlios/subscription_route.go`.
   - Managed disclosure blocks in `App/Mobile/MobileHome.swift`, `App/Subscriptions.swift`, `App/Views.swift`, `App/Diagnostics.swift`.
   - Managed backup isolation in `App/ManagedBackupPolicy.swift` & `App/Backup.swift`.
   - Runtime security locks in `go/rlios/config.go`, `App/VPNController.swift`, `App/Mobile/MobileSettings.swift`, `App/Mobile/MobileRouting.swift`.
   - Locked `RequestIdentity` (`Happ/3.0 RWPE-7XLESLA56TXZ44HQ92-<sha>`) and `RAWLINE_BUILD_COMMIT_HASH` injection in `project.yml` / `.github/workflows/ios.yml`.
   - Pre-tunnel bootstrap DoH (`go/rlios/server_address_resolve.go`, `go/rlios/bootstrap_doh*.go`, `go/rlios/server_address_patcher.go`).
   - Keep `Shared/ProviderPolicy.swift` listed under `RawlineWidget` in `project.yml`.
3. Verify Go formatting, vet, and unit tests:
   ```bash
   cd go/rlios
   test -z "$(gofmt -l .)"
   go vet ./...
   go test -count=1 ./...
   ```
4. Push the integration branch and wait for `.github/workflows/ios.yml` (including `tests/provider-policy/main.swift` and device/simulator builds) to turn green before merging into `dev`.
