# App Domains for Spitzli Cloud

![Plugin icon](assets/icon.svg)

The source release supplies the embedded App Domains plugin for Greenfield Core.

Hostname reservations, DNS ownership verification and route reconciliation for
Spitzli Cloud. Licensed under Apache-2.0.

This is the source repository for the embedded `spitzli-app-domains` plugin.
Core pins this repository in `plugins.lock.json`. The distribution builder fetches the exact commit.
The crate inherits Core's workspace dependencies so the plugin, storage
interfaces and hosting contracts use the same Rust types and lockfile.

## Hosting dependency

`plugin.yml` requires the `hosting` provider type and its `domain_routes`
capability. It does not name a particular hosting implementation. The logical
`hosting` dependency binds to Core's selected provider instance; configuration
can pin that instance with `hosting_instance`. Startup checks the actual hosting
contract and capabilities before activating the plugin.

```yaml
app_domains:
  dns_resolver: 127.0.0.1:53
  allow_site: false
  mode: routing
  # hosting_instance: your-hosting-installation
```

The API handles reservations and TXT ownership checks. The
`domain-route-worker` reconciles routes through the selected hosting provider.
Core's storage adapters enforce authorization, leases, fencing and audit
persistence. TLS and routing depend on the hosting provider's capabilities and
configuration.

`reservations_only` is an explicit mode for local reservation and TXT tests. It
does not require `domain_routes` and cannot run the routing worker.

## Development and verification

Work from a compatible Spitzli Cloud checkout and materialize its pinned sources:

```sh
just plugin-sources
cargo test --locked -p spitzli-app-domains
cargo clippy --locked -p spitzli-app-domains --all-targets -- -D warnings
just test-domain-routing
just test-demo-ui
```

The integration checks use disposable local services, including Minikube for
HTTPS route activation, worker restart, withdrawal and hostname reassignment.
Use the Core checkout's toolchain and dependency installation instructions.
A standalone clone is the source editing checkout; it does not contain a copy
of Core's SDK, Protobuf files or storage contracts, and is not a standalone
executable. When updating this repository, update the pin in Core's `plugins.lock.json` and
run these checks against that Core revision before releasing.

The initial extraction was qualified in the `feat/refactor` working tree on
10 December 2026. Its Core changes must be published before a fresh remote
Core checkout can reproduce that integrated build.

Use a Core distribution built with App Domains. The manifest requires an approved hosting binding with the domain_routes capability. The local reservation profile and the routing worker retain their separate configuration. The release lock records the tested Core revision and the exact plugin source.
