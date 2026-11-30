# Trasporto local alpha specification

Status: implementation candidate; not a public release, production migration approval, or claim of high availability.

## Purpose

Provide a standalone Python CLI/library for planning and validating controlled single-writer OpenClaw migration. One public engine, private per-deployment profiles, no dependence on a named agent fleet, private knowledge base, private plugin, NAS, or LLM. Fresh users can run the synthetic demonstration without credentials or an OpenClaw installation.

## Supported candidate scope

- Python 3.11+ and POSIX offline core. The intended first production platform is macOS with SQLite, but real two-host acceptance remains pending.
- Exact source/target OpenClaw version matching. Capability adapters must reject unsupported versions rather than guessing command flags.
- Private inputs and operation files are outside the source tree and emitted with restrictive permissions; reports never dump config values or credentials.
- No service is stopped, installed, started, reconfigured or remotely contacted by the demo or default CLI. Operator actions are separate from data restoration. The alpha's service operation adapter emits a reviewed command plan; it does not claim actual handoff based on an exit code or a user-supplied boolean.
- No active-active, automatic failover, automatic rollback, runtime-state merge, direct SQL production modifications, public upload, telemetry or private fixture import.

## Architecture and interfaces

1. `profiles.py`: strict versioned JSON deployment profile with machine id, explicit source state/workspace roots, destination staging root, exact OpenClaw release, declared resources and required/optional status. Unknown keys, unsupported schema, malformed ids, ambiguous overlap or symlinked roots fail before writes. No secret literals are accepted as configuration fields. Discover agent ids from an explicitly supplied OpenClaw JSON object without requiring private plugin keys or reading auth bodies.
2. `inventory.py`: metadata-only deterministic resource inventory. Distinguish include/rebuild/reauth/external/exclude/blocker. Never follow directory symlinks or mounted filesystems by default. Paths must be safe relative paths. Unsupported required external links are blockers, never silently dropped. Private paths and agent ids may appear in private receipts but shareable output is redacted.
3. `plans.py` / `integrity.py`: stable canonical JSON hashing, exact versions, immutable content-bound migration plan and generation, explicit resource coverage and blockers. No same-directory checksum is described as authentication. An explicit trusted digest from the operator/control channel binds received inputs. Per-run state files cannot overwrite an existing operation.
4. `archive.py`: safe offline synthetic fixture transport and extraction with bounds on member count and expanded bytes, duplicate-member/path traversal/symlink/hardlink/device/sparse-file rejection. It must never deserialize or modify production OpenClaw databases. Production archive verification/restore is delegated to the official CLI adapter, not reimplemented using the synthetic archive format. Fresh private staging, atomic publication, no live-root containment or ancestor symlink, no partial success. No arbitrary deletion of pre-existing target directories on failure.
5. `lifecycle.py`: a pure state machine `ACTIVE -> FREEZING -> CUTOVER -> VERIFYING -> ACTIVE`, with `ROLLBACK_REQUIRED` on failure; exact operation/generation/source/target/epoch and plan bindings. Reject wrong/stale identity, wrong phase, incomplete source-release/activation evidence and changed authorization. Zero-writer evidence is typed, timestamped, bound to the instance and explicitly labeled externally attested; it is not itself a distributed fence or signature. A missing/unknown writer count blocks. Cancellation closes the instance explicitly. No execution of service commands in state transitions. Atomic state writes with a local lock, no unbounded wait; lock is local-only, not quorum.
6. `openclaw.py`: official argv-only command-plan adapter for supported 2026.10.5 create/verify/restore, profile isolation, and lifecycle commands. Never use shell strings or a user-provided executable from archive metadata; executable/profile are operator-owned. Explicit warning that `gateway install` starts a service. Unsupported release/capability rejects. Run adapters in tests with fake command backends, not against the developer's installed Gateway. A real data command backend, if exposed, requires explicit selection and writes only after authorization checks; no hidden default-state fallbacks.
7. `cli.py`: JSON and concise human results, no tracebacks or input dumps by default. At minimum `version`, `validate-profile`, `plan`, `verify-plan`, `commands`, `demo`, `check-release`. `--help` describes what is synthetic, what is plan-only, and what remains operator-executed. Every mutating command takes an explicit fresh output directory. `demo` creates its own synthetic source/target with generic agents, config placeholders, a SQLite fixture and workspace text, then round-trips in offline staging and verifies exact fixture bytes. It does not read HOME, live state or credentials. It exits nonzero on failure and clearly labels service/Channel/multi-host checks as unverified.
8. `release.py`: allowlist export of tracked public files to a fresh directory; refuse private runtime artifacts, local paths/identifiers, embedded keys, SQLite/database/archive payloads and symlinks. Inspect content and path names, not only `.gitignore`. Deterministic file manifest and digest. Refuse repository history export. A local release check is not a claim of exhaustive secret detection. No GitHub access or push.

## Privacy and provenance

Start with a clean repository and generic synthetic fixtures, not a filtered copy of private history. Code is written from this behavior contract; do not copy actual private deployment files, production manifests, old receipts or historical bundle contents. Examples use generic host and agent names. Keep research notes with private paths outside the exportable public tree. MIT is a candidate license; retain provenance declarations and do not claim third-party material ownership.

## Release acceptance

- Tests first, observed failure before implementation, then green regression.
- CLI demo works in a fresh environment and two different fixture root paths, including spaces/Unicode; inventory supports varying agent count.
- Corrupt inputs, traversal/links, existing destinations, stale/changed plans, wrong versions/phase/epoch, missing writer evidence and source-unknown all refuse.
- Default CLI cannot accidentally start/stop/install a Gateway. Actual lifecycle/Channel/backend tests stay explicitly unverified until separately authorized two-host operation.
- Build wheel and sdist in isolated tooling, inspect expanded contents for private material, install wheel into a clean environment, run CLI and tests there.
- No remote, no public upload, no production files modified. Freeze exact candidate and perform separate spec then quality/security review before delivery.

## Deliberate unfinished gates

Real two-host service custody, encryption/transport using actual recipient keys, official archive round-trip against an isolated real OpenClaw installation, real Channel tests, optional plugins and production adoption require separate fixtures/environments and authorization. Do not mark them complete from the synthetic demo. The alpha is a reviewable implementation step toward the previously described public beta, not a replacement for that beta acceptance.
