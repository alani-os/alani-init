# alani-init

First-userspace init and service-manager skeleton for the Alani MVK. This crate owns boot profile execution, service supervision, restart policies, and lifecycle events.

| Field | Value |
|---|---|
| Status | Experimental MVK skeleton |
| Tier | MVK required |
| Owner | Runtime team |
| Aliases | `alani-service-manager` |
| Architectural dependencies | `alani-runtime`, `alani-config`, `alani-policy`, `alani-observability`, `alani-audit` |

The Cargo manifest intentionally keeps sibling crates out of `[dependencies]`. Architectural dependencies remain in package metadata until the referenced repositories publish stable public APIs.

## Quick Start

```bash
cargo fmt -- --check
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
```

## Repository Layout

```text
src/
  boot_profile.rs  Borrowed key-value boot profile parser and execution plan
  error.rs         Init status and typed error mapping
  restart.rs       Restart policies, decisions, and fixed-capacity tracking
  service.rs       Service descriptors, authority sets, registry, lifecycle
  supervisor.rs    Dependency-aware startup, lifecycle events, supervision
  lib.rs           InitSystem facade and deterministic init phases
  main.rs          Minimal binary entry point
tests/
  smoke.rs         Host-mode coverage for public init contracts
```

## Boot Profile Format

The host-mode loader accepts deterministic `key = value` profiles with `#` comments. Required profile keys are `profile.name` and `profile.version`. Each service requires at least `service.N.name` and `service.N.command`.

```text
profile.name = mvk.host
profile.version = 0.1.0
profile.mode = host
service.0.name = runtime
service.0.command = /sbin/alani-runtime
service.0.kind = runtime
service.0.stage = early_runtime
service.0.start = required
service.0.authority = runtime.spawn,config.read,service.supervise
service.0.restart = on_failure
service.0.max_restarts = 1
service.0.backoff_ticks = 1
```

Services can declare dependencies with `service.N.after = other-service`. Unknown top-level or service keys fail closed.

## Feature Flags

- `std` is enabled by default for ordinary host builds.
- `--no-default-features` builds the library as `no_std` for bare-metal-facing integration work.

## Compatibility Notes

This is not a production init system. It is a dependency-free public API skeleton aligned with the Alani specification bundle, especially `docs/repositories/alani-init.md`, Doc 05, Doc 42, Doc 43, and Doc 63. Real runtime, config, policy, observability, and audit integrations should be wired only after those sibling repositories expose stable public contracts.
