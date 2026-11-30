# Trasporto

**An offline alpha for explicit OpenClaw migration planning.** It runs without
OpenClaw, credentials, an LLM, a private plugin or any particular agent fleet.
Python 3.11+, standard-library runtime, macOS and Linux offline filesystem core.
The intended first real platform is macOS with SQLite; production acceptance is
**not complete**. This repository is a clean, generic implementation candidate,
not a copy of a private deployment or its history. MIT is the candidate license.

**Development status:** this checkout is being extended with S07 manual operation
and acceptance support. Those changes have not been tested or accepted, and no
new distribution has been built. The version string does not make these bytes
identical to an earlier wheel. Existing active deployments are not replaced.

Start with the [compatibility boundaries](docs/compatibility.md),
[manual operation guide](docs/operator-guide.md),
[offline coverage map](docs/requirements-coverage.md) and
[local release procedure](docs/release-guide.md). Code completion, tested package
readiness, public publication and a real migration are separate milestones.

## Try the synthetic demonstration

From a checkout:

```sh
PYTHONPATH=src python3 -m trasporto --help
PYTHONPATH=src python3 -m trasporto version --json
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Choose an explicit, **new absolute output directory**, whose parent exists:

```sh
PYTHONPATH=src python3 -m trasporto demo --agents 2 --output /srv/example/new-demo --json
```

Use a directory you own in place of the example. On macOS, use its physical path
(e.g. resolve your temporary directory before calling); symlink ancestors are
intentionally refused. Spaces and Unicode are supported. Output cannot already
exist. All fixture bytes are generated inside that directory, including generic
agent config, a tiny SQLite database and workspaces. The archive is extracted
into fresh private staging and exact file-byte identity is checked. The demo
does not read HOME, installed OpenClaw state or credentials, and executes no
service or channel commands. Agent counts 1, 2 and 10 are covered by tests.

Install a locally built wheel to use the equivalent `trasporto` console command.
There are no runtime package dependencies. Build tools are separate:

```sh
python3 -m build
python3 -m pip install dist/trasporto_core-0.1.0a10-py3-none-any.whl
```

## Public engine, private deployment

Keep deployment profiles and operation output **outside the source repository**.
There is no implicit profile and no live default-state fallback. The generic
[example](examples/deployment.json) contains fake paths; it is not a complete
production inventory or ready-to-run deployment.

A schema-1 profile has exactly these fields:

- `machine_id`: operator/controller identifier.
- `source`, `target`: each has `machine_id`, `state_root`, `workspace_root` and
  `openclaw_version`. Both exact versions must be `2026.10.5` for this alpha.
- `staging_root`: explicit private staging path, disjoint from all other roots.
- `resources`: nonempty list of objects with exactly `id`, `root` (`state` or
  `workspace`), safe relative `path`, `policy` and boolean `required`.

Roots are **local materialized snapshot namespaces**. Source and target roots
must be disjoint on this filesystem; these fields do not resolve remote hosts
or permit two hosts with identical path strings. Within either namespace an
explicit workspace may nest in state. Resource declarations must have unique
physical ownership across both root aliases: a state subtree and its workspace
alias cannot both be transported. Symlink ancestors, filesystem-root inputs,
unknown keys, secret fields, wrong types and overlapping staging are rejected.
Containment uses inspected device/inode ancestor identities and remaining path
suffixes. Exclusion checks conservatively reject NFC/case aliases, including
missing suffixes; positive staging admission requires actual shared identity
and exact unresolved suffixes. Repeated separators (including `//`) and unknown
ancestor lookup errors fail closed. No symlink is resolved to establish safety.

Policies are `include`, `rebuild`, `reauth`, `external`, `exclude`. Inventory is
metadata-only and preserves the disposition of every **declared** resource.
It is not a discovery guarantee for undeclared deployment data: operators must
declare the complete intended scope. Symlinks, mount boundaries and unsupported
file types are never traversed. Missing/unsupported required includes and
required external/excluded resources become explicit `blocker` records. Optional
unavailable includes become `exclude` with a reason. Rebuild/reauth are declared
operator work, not operations performed or acceptance proved by this alpha.
Agent discovery accepts an explicitly supplied config object's `agents.entries`
mapping (ids from its keys), or an explicit legacy `agents.list` of id-bearing
objects. Ambiguous dual forms fail. It does not inspect authentication bodies.

```sh
trasporto validate-profile --profile /srv/example/private/deployment.json --json
trasporto plan --profile /srv/example/private/deployment.json --operation migration-1 --output /srv/example/new-operation --json
trasporto verify-plan --plan /srv/example/new-operation/plan.json --trusted-digest OPERATOR_TRUSTED_SHA256 --json
```

Plan output is private and immutable: operation files use exclusive creation
with restrictive permissions; an existing output directory cannot be reused.
A plan hashes its canonical JSON content and generation. This binds the plan's
metadata document, **not current source file bytes**. The synthetic artifact's
trusted digest binds actual fixture bytes. Pass the trusted digest separately
through an operator-controlled channel; a checksum next to an archive is not
authentication. Blocked plans are written for diagnosis and return nonzero.
Verification never silently re-inventories changed live files.

## Official command plans: nothing is executed

This legacy command-plan adapter uses OpenClaw **2026.10.5**. Other versions
fail closed. The executable and named isolated profile are explicit operator
inputs, never values read from archive metadata. Plans contain argv arrays and
explicit `OPENCLAW_STATE_DIR` / `OPENCLAW_CONFIG_PATH` overrides. Command output
contains private paths; do not publish it as a shareable report.

```sh
trasporto commands --profile /srv/example/private/deployment.json --action backup-create --executable /opt/example/bin/openclaw --openclaw-profile migration-lab --archive /srv/example/staging/new-backup.tar --json
```

Supported argv plans:

- `backup create --output PATH --verify --json`
- `backup verify ARCHIVE --json`
- `backup restore ARCHIVE --target FRESH_STAGING_CHILD --json` (staged only)
- `gateway status`, `gateway stop`, `gateway start`
- `gateway install --wrapper PATH --port PORT --runtime-path PATH`

**`gateway install` installs and starts the service when an operator executes
it.** No command plan proves service release, fencing, activation or data
acceptance. Source is selected for create/verify/status/stop; target for
restore/start/install. Review paths, selected side and supported upstream help
before any separately authorized real operation. The `commands` adapter never executes. The separate explicit generated lab
below executes only pinned local backup/age tools. Neither path invokes a
shell, daemon, automatic rollback or remote connection.

## Explicit official backup and age laboratory

The `lab` command requires **all four absolute paths**; no live input profile,
config, archive, credentials, default executable lookup or service action is
accepted. Choose a fresh directory whose parent you own. The optional external
programs must be OpenClaw **2026.10.5**, age **1.3.2** and age-keygen **1.3.2**.
They are operator-trusted executables, not bundled or downloaded by this package.
Use physical executable paths without symlink ancestors. If the upstream launcher
is a Node script whose runtime is outside the constructed PATH, explicitly add
`--node-executable /opt/example/bin/node`. This runs `[node, launcher, ...]`
without inheriting NODE_OPTIONS or searching the operator's ambient PATH. The
opt-in test equivalent is `TRASPORTO_TEST_NODE`.

```sh
trasporto lab --output /srv/example/new-lab --openclaw-executable /opt/example/bin/openclaw --age-executable /opt/example/bin/age --age-keygen-executable /opt/example/bin/age-keygen --json
```

Every child receives a constructed, isolated HOME/config/state environment and
an explicit named OpenClaw profile. All inputs are generated inside that root:
generic config, workspace text, a closed SQLite fixture and independent native
X25519 keys. The lab runs official **full** backup create and verify, age seal
and unseal, official verification of the decrypted archive, and official restore
into fresh staging. It compares exact config/workspace/database bytes, SQLite
integrity and ordered logical fixture rows. Restored resources are addressed
using exact official asset mappings, never filename search or synthetic archive
extraction. No Gateway, Channel, cron, daemon, plugin installation or model
command is executed.

This proves only the three named generated fixture classes on one host. The
custom SQLite fixture is **closed and archived as opaque bytes**; this does not
prove official online snapshots or genuine Session/Channel/provider semantics.
Service custody, Channel behavior, multi-host execution and production adoption
remain unverified. Private receipts, keys, original/decrypted archives and
restored plaintext stay under the protected lab output. They are disposable
fixtures, not securely erased material. Keep the root outside source/export;
keys are outside the ciphertext subdirectory.

The reusable `transport.seal_file` / `transport.unseal_file` APIs also require
explicit file paths, native recipients/identities, byte limits and timeouts.
Unseal requires an **independently trusted receipt digest plus expected
operation, generation and plan digest**, then checks both encrypted and recovered
plaintext metadata. Receipts are path/key-free canonical versioned documents.
No SSH, plugin, passphrase mode or ambient key discovery is supported. age
provides ciphertext integrity/confidentiality; it does not authenticate a sender.
Streaming, restrictive native identity permissions, disjoint physical paths,
private staging and atomic no-replace publication apply. The caller protects
ancestor directories against concurrent hostile mutation. A digest beside a
ciphertext file is not an independent trust channel.

Default tests remain offline. Actual external-tool tests run only when explicitly
selected; there is no PATH discovery or fake integration pass:

```sh
TRASPORTO_TEST_AGE=/opt/example/bin/age TRASPORTO_TEST_AGE_KEYGEN=/opt/example/bin/age-keygen PYTHONPATH=src python3 -m unittest discover -s tests -p test_transport_real.py -v
TRASPORTO_TEST_OPENCLAW=/opt/example/bin/openclaw TRASPORTO_TEST_AGE=/opt/example/bin/age TRASPORTO_TEST_AGE_KEYGEN=/opt/example/bin/age-keygen PYTHONPATH=src python3 -m unittest discover -s tests -p test_lab_real.py -v
```

A private deployment consumes an exact installed public wheel version and digest
with external profiles/adapters. Do not copy this kernel or alter frozen
historical scripts. Lab acceptance, shadow integration and production adoption
are separate gates; a real migration follows successful integration only.

## Schema-1 read-only authority verification (unchanged)

```sh
trasporto authority-demo --json
```

This deterministic command takes **no data inputs** and creates only fixed
in-memory synthetic documents. It calls all five real verification APIs without
files, service commands, network, process probes or system-clock discovery.
`cli.authority_demo()` exposes the same pure demonstration to pinned consumers.
Its synthetic checkpoint is generated solely for the illustration and has no
external provenance. No sample here is production authority.

`authority` verifies strict schema-1 registry chains, externally supplied trusted
checkpoints, time-limited permits, exact launch requests and gate projections.
Every historical state and supported transition is checked, including declared
roles and operation bindings. The authority phases are
`ACTIVE -> FREEZING -> RELEASED -> PERMIT_ISSUED -> VERIFYING -> ACTIVE`;
`PERMIT_ISSUED` correctly declares **zero** writers. A failure preserves all
previous facts in terminal `ROLLBACK_REQUIRED`. Recovery, renewal, same-phase
updates and history compaction are unsupported. This separate read-only schema
does not change the existing operation `lifecycle` API or its `CUTOVER` phase.

Hash validity proves document integrity, **not identity or current authority**.
The caller must obtain the **exact current complete snapshot checkpoint** through
an independently trusted external control path before permit or launch checks.
An anchored old prefix or valid successor proves lineage only: someone who
knows the prefix can invent a valid suffix. The library cannot determine the
provenance of supplied checkpoint bytes, or detect a stale checkpoint that the
caller incorrectly supplies as current. There is no `trusted: true` field.
`verify_permit` and `evaluate_launch` revalidate the **raw registry**, never a
caller-provided "verified" summary.

All permit bindings are explicit: registry, operation, epoch, target host and
generation, plan, release, environment, prestage, physical identity, executable
path/bytes, command kind and complete argv digest. The caller supplies trusted
identity/file observations and gate data; lexical path checks do not inspect
an executable. A mandatory policy names allowed command kinds and a finite
positive lifetime limit of at most 86400 seconds. Explicit timezone-aware
`issued_at`, `expires_at` and caller-supplied `now` require
`issued_at <= now < expires_at`; legacy permits without time fields have no
inferred lifetime and are unsupported for authorization. Historical records
are never rewritten.

Inputs are bounded: 8 MiB canonical JSON per document, depth 32, 100000 JSON
nodes, integers up to 4096 bits, 1024 events, 256 hosts, 256 command kinds,
256 argv strings / 65536 total UTF-8 argv bytes and a 4096-character executable.
Unknown fields, non-JSON/cyclic input, duplicate host ids, invalid schemas and
bool-as-integer confusion fail safely. Checkpoints and verifier reports are
metadata, not capabilities. Every successful report includes `executed=false`,
`runtime_observed=false`, `distributed_fence=false` and
`production_authorization=false`, even if `structurally_admissible=true`.

See the [exact contract](docs/authority-specification.md) and
[implementation plan](docs/authority-plan.md). Live authority adoption/revocation,
trusted checkpoint delivery, guard deployment, layered restore, relocation and
real business validation remain separate unimplemented production gates.

## Schema-2 evidence, proposals and explicit local fixture store

The `0.1.0a4` candidate adds pure `evidence.verify_evidence_set` and
`authority_events.propose_event/verify_proposal`. Supply complete raw evidence,
an action-scoped caller authorization descriptor, policy and an aware `now`.
The kernel checks per-kind producers, every writer category, physical identity,
operation/generation/plan/epoch bindings, observation windows and content hashes.
It cannot authenticate a producer or observe a runtime from those bytes.
Existing authority APIs explicitly dispatch schema 2; schema 1 retains its exact
older contract, with no conversion, legacy TTL inference or summary bypass.

Schema 2 distinguishes zero-writer `PERMIT_ISSUED` from observed-target
`VERIFYING`. Explicit renewal preserves phase/epoch/writer declarations and
replaces the current permit; the old permit immediately fails new admission.
Revocation invalidates new launch permission, preserves every writer fact and
enters `ROLLBACK_REQUIRED`. It does not stop a process. Recovery out of that
phase, failback and production guard enforcement are unsupported and refuse.

`authority_store.AuthorityStore(root, allowed_parent=..., protected_roots=...)`
has explicit `initialize`, `read` and `commit` methods; `commit_event` is the
same commit interface. Use generated data in a fresh private local root with
an owner-controlled 0700 parent and disjoint explicit protected roots. No HOME,
config path or real authority discovery occurs. Initialization rejects even an
empty preexisting root. No CLI exposes store creation or issue/renew/revoke.
The existing pure `authority-demo` is unchanged.

A stable nonblocking local OS lock, expected-head CAS and immutable objects
precede the **sole** commit point: atomic replacement of `authoritative-head`.
Files and directories are fsynced and fully reread before ACK. Exact committed
token replay returns the original receipt even after later heads; changed
content rejects. Unreferenced prepared objects never become authority by epoch,
mtime or retry guessing. Missing/corrupt/partial/uncertain state is blocked.
Local integrity/durability does not authenticate the external current checkpoint
or provide a cross-machine fence. Required fsync/no-follow primitives must work;
unsupported filesystems fail closed. This is not a hostile-root sandbox.

New schema-2 reports also retain `production_adoption_ready=false`. All five
no-execution/no-runtime/no-fence/no-production flags remain false. Read the
[exact schema and crash contract](docs/authority-store-specification.md) and
[tests-first plan](docs/authority-store-plan.md). No production adoption,
migration, service action or public release follows from this fixture slice.

## Library boundaries

- `profiles`, `inventory`: strict explicit inputs, declared-resource coverage.
- `integrity`, `plans`: canonical JSON, immutable documents, trusted-digest check.
- `archive`: bounded **SYNTHETIC ONLY**, uncompressed tar fixture format with a
  mandatory marker. Duplicate/traversal/link/device/sparse and oversized members
  fail. Extraction uses fresh private staging, no archive-controlled permissions,
  no overwrite of existing destinations and atomic no-replace publication
  (`renamex_np` on macOS, `renameat2` on Linux; other platforms fail closed).
  This is not an official archive parser; do not feed production state into it.
- `lifecycle`: pure `ACTIVE -> FREEZING -> CUTOVER -> VERIFYING -> ACTIVE`
  bookkeeping bound to operation/generation/hosts/epoch/plan digest. Release
  requires an externally attested zero-writer count; activation requires one
  target writer; verification requires external integrity/isolation checks.
  Typed evidence includes host, observer and timezone-aware timestamp, must be
  no more than 300 seconds old, and cannot be future-dated. Missing/unknown
  counts block. These are operator attestations, not signatures or distributed
  fences and not real Channel tests. Successful verification closes the instance.
  Cancellation is allowed only before release (`ACTIVE`/`FREEZING`). After
  release record failure as terminal `ROLLBACK_REQUIRED` and reconcile manually;
  neither cancellation nor failure restarts or restores anything. `StateStore`
  uses atomic state replacement and a nonblocking **local-only** advisory lock.
- `release`: local tracked-file allowlist and content-pattern scan, optional
  fresh export with deterministic manifest. Untracked/ignored files and `.git`
  are never exported. It rejects nonpublic tracked paths, symlinks, binary data,
  common credential patterns, personal home paths and non-placeholder emails.
  The library also accepts operator-specific forbidden terms. This is not an
  exhaustive security guarantee or a history-scrubbing tool.

```sh
trasporto check-release --repository /srv/example/public-source --output /srv/example/new-export --json
```

The scanner reads current tracked working-tree bytes, including modifications;
its manifest identifies those exact bytes. It does not assert a clean commit,
review git history, publish, push, or access a network. Run a separate history
and provenance review before considering a public release.

## What remains unverified

Real two-host service custody; real Channel/provider behavior; optional plugins;
real macOS/SQLite production migration. Official backup/age tests are explicit
opt-in generated-fixture evidence only, not general production acceptance. No active-
active, automatic failover, automatic rollback or runtime-state merging is
provided. The demo reports all these production acceptance gaps explicitly.
Do not call this alpha a production-ready beta or a high-availability system.

## 中文摘要

这是可离线运行的迁移规划 alpha：公共核心与私有部署配置分离，默认不读取
真实状态，不执行服务命令。演示只生成自己的 Agent、SQLite 和工作区样本，
验证字节一致性。`commands` 仍只生成官方 CLI 参数计划；显式 `lab` 可在全新隔离目录中生成
假数据并执行官方完整备份、age 加解密和恢复校验。该结果仅覆盖生成样本，
真实双机、服务、Channel 与生产迁移验收仍待单独完成。私有配置和输出放在仓库外。


## Request-bound shadow guard (0.1.0a5)

`operator.make_operator_plan` and `make_guard_request` produce pure bounded
plans with exact package/tool/physical-identity/argv bindings. `evaluate_guard`
revalidates raw schema-2 authority and evidence through the existing kernel;
no supplied report or `passed` flag authenticates transport or measurements.
`AuthorityStore.read_current()` reads complete marker-selected local content under
the existing lock and durability barrier. It does not authenticate a remote head;
`read(trusted_checkpoint=...)` retains its original semantics.

The deployment fixture path is one-shot and synthetic only. OpenSSH operational
transport, real Darwin probes, executable guard installation and lifecycle
execution are unavailable. All execution/observation/authentication/distributed-
fence/production/admission flags remain false. A current local read is a bounded
point-in-time observation; it cannot fence later concurrent authority changes.
Existing profile/lab version compatibility remains unchanged; an independently
selected capability digest fixes the exact verified version/tool format.

See [guard specification](docs/guard-specification.md) and
[tests-first plan](docs/guard-plan.md). The documented official installation
recipe starts the service and is not executed by this package or these fixtures.


## Packet-bound offline capture (0.1.0a6)

The separate programmatic capture API adds strict schema-2 profiles and source
inventory, native database generations, official full-archive audit restore,
nonDB semantic payloads and exact-set coverage. It does not add a capture CLI,
remote transport, live target restore, projection execution or service actions.
Source roots are inspected on the source host; target identity/formal-root
receipts remain foreign facts and are not resolved on the source filesystem.

- `inventory.inventory(profile2, binding=..., policy=...)` requires explicit
  finite budgets and physical root receipts; it hashes permitted nonDB bytes
  without dumping configuration/auth bodies. Every object needs a disposition.
- `capture.plan_capture` and `verify_capture_plan` carry/recompute full raw
  inputs. Missing capabilities return blockers before backend/output access.
- `capture.capture_layers` requires explicitly constructed first-party backends
  and `CaptureExecutionContext` with independently anchored S03 checkpoint/head,
  a fresh freeze observer, namespace guard and caller clock. `read_current()`
  alone does not authenticate a current checkpoint. No JSON callback, dynamic
  provider loading, manifest executable or trusted boolean is supported.
- `verify_capture_set` verifies the exact-file manifest SHA separately from
  canonical document digests and walks every required DAG/payload join. Success
  is **prepared, committed=false**, raw audit-only. The Controller alone owns
  subsequent expected-head CAS. No new HEAD is created here.

Official global schema20/agent schema25 use the fixed pinned OpenClaw native
create/independent verify/fresh-restore interfaces. The narrow first-party
`trasporto-quarantine-sqlite-v1` supports only exact quarantine schema2 for
2026.10.5 and 2026.10.9, using SQLite Online Backup with all typed rows preserved
in both tables. It is not official OpenClaw quarantine backup support. **Only
DELETE journal quarantine sources are supported; all WAL shapes fail closed.**
Unknown required DBs (including SQLite under another extension) block; there is
no opaque/archive fallback. Required symlinks, mount/hardlink/portable aliases,
unknown schemas and unexplained archive leaves also block.

Profile2 requires equal source/target exact releases and policy-selected package
compatibility receipts. Version9 requires its own installed-package generated
integration before policy admission. Legacy schema1 and legacy lab remain exact
2026.10.5. A historical CLI capability receipt cannot enable profile2 version9.
No receipt makes this alpha production-ready.

Original official archives/provider manifests remain immutable. NonDB layers
are separate files derived from a verified official full audit restore through
its explicit assets mapping, never repacked original tar bytes. Native DBs and
all DB sidecars are audit-only there. Explicit source directory scaffolds retain
inventory modes; extractor-created parents are not claimed as original members.
Git/Delta/external work is explicitly deferred: source coverage can be true
while restore coverage is false. Projection/target-proof APIs only validate data
joins; raw state never yields operational readiness. Projection execution and
formal-root target verification belong to later slices.

Child environments are constructed from nothing. CPU/file/process deadlines and
command bytes are bounded. RSS/scratch are sampled by a short-lived watchdog;
Darwin has no supported kernel RSS ceiling in this contract, so **zero transient
overshoot is not claimed**. Operator platform policy must accept that precise
watchdog contract or refuse execution. No daemon or installed hook is added.
Unknown fsync/no-clobber durability refuses. Failed prepared artifacts are private
orphans, never automatically current, and are not silently retried/replaced.

Actual generated tests (keep outputs outside the checkout):

```sh
TRASPORTO_TEST_OPENCLAW=/opt/example/openclaw/openclaw.mjs TRASPORTO_TEST_NODE=/opt/example/bin/node TRASPORTO_TEST_CAPTURE_ROOT=/srv/example/private-labs PYTHONPATH=src python3 -m unittest discover -s tests -p test_capture_real.py -v
```

Run this separately with `TRASPORTO_TEST_CAPTURE_RELEASE=2026.10.9` and its exact
launcher. The version9 test first demonstrates the fixed low-level backend
interfaces, then admits a separately receipt-bound full capture plan. Never run
the legacy exact5 lab against9. Default opt-in skips are explicit, not functional
passes. See [capture contract](docs/capture-specification.md) and
[tests-first plan](docs/capture-plan.md) for schemas, digest domains and limits.


## Layered encrypted offline staging (0.1.0a8)

Public `capture_repositories` captures bounded local Git supplements without
changing source index/config/refs/working bytes. `seal_layers` encrypts every
plaintext shard independently with the existing native age format and returns
trust material for the already trusted SOURCE Controller to select before
transport. `plan_restore` is pure; `restore_layers` authenticates/reconstructs
all full payloads before materializing semantic files, unique-authority native
DBs, optional target-only quarantine projection, Git index/worktree deltas and
typed links into a fresh staging tree. No archive DB/WAL/SHM fallback exists.

The operator constructs pinned tool/currentness/floor/space/namespace contexts;
JSON cannot select commands, environment, callbacks or SQL. Transfer canonical
hash, exact file hash, capture-set hash and complete receipt vector are distinct
independently selected anchors. Receiving them together from an untrusted target
directory does not authenticate them.

The Git subset is full SHA1, normal stage0, ordinary and linked/detached
worktrees, complete local refs/upstreams and symbolic remote HEAD, separate
binary staged/unstaged patches, NUL records, untracked/empty files/directories,
tombstones and safe full POSIX permissions. Required shallow/promisor/alternate,
sparse/unmerged/intent/skip/assume, submodule/LFS/filter/transforming-attribute or
ignored-but-uncaptured state refuses. There is no fetch or network access. The accepted S04 source-capture symlink refusal remains unchanged. S05 admits
only backward-bound additive disjoint external-reference roots, preserving the
exact base profile/inventory and every existing DB/resource rule; relative and
absolute typed links are never followed or flattened into bulk content. Standalone nonDB tombstones have no inherited
inventory type and refuse; no empty-file-as-delete encoding is invented.
Source configuration is inspected with includes disabled before status/diff;
fsmonitor/hooks/helpers/global attributes and optional index writes are disabled.
Generated worktree pointers are checked again at their actual published staging
locations after the atomic move.

Raw quarantine keeps every typed column/row of both STRICT tables, including
source cache. Optional projection uses Online Backup and the one fixed cache
DELETE; decisions remain intact. Independent worker readback and actual staging
inode bindings never establish formal-root materialization or operational health.
Unresolved historical decisions remain unresolved. Copy/move requires fresh proof.

Resource ceilings are finite and conservative: full coexistence per-filesystem
peak, retained deployment floor, one worker, total deadline, bounded commands,
rows/pages/output and sampled RSS/scratch watchdogs. Sampled limits are not a
zero-overshoot kernel memory guarantee. An unavailable stronger contract refuses.
Only unchanged identity-ledger-owned scratch is cleaned; unknown/replaced entries
remain. Post-rename durability uncertainty is publication-unknown, never retry.

All receipts are nonlive: operational_ready=false, formal_runtime_materialized=false,
activation_allowed=false, writers_started=[], committed=false. Profile1/lab remain
exact2026.10.5. New profile2 integration tests exercise exact2026.10.5 and
exact2026.10.9 separately. See [restore specification](docs/restore-specification.md)
and [implementation plan](docs/restore-plan.md).

Real opt-in tests require explicit `TRASPORTO_TEST_GIT`, `TRASPORTO_TEST_AGE`,
`TRASPORTO_TEST_AGE_KEYGEN`, `TRASPORTO_TEST_OPENCLAW`, `TRASPORTO_TEST_NODE`,
`TRASPORTO_TEST_CAPTURE_ROOT`, `TRASPORTO_TEST_RESTORE_ROOT`,
`TRASPORTO_TEST_CAPTURE_RELEASE` and `TRASPORTO_TEST_RESTORE_RELEASE`.
No tool discovery, downloads or substitute native versions occur.

## S06 fixture-only relocation and environment materialization

The Python APIs in `relocation`, `environment` and `materialize` implement
closed field-level JSON-pointer CAS, constructor-selected environment proofs,
inert native-rebuild/Fish/zsh wrapper plans, and a durable isolated multi-root
fixture transaction. See the [adopted specification](docs/relocation-environment-materialization-specification.md)
and [implementation plan](docs/relocation-implementation-plan.md). There is no
live-path switch, shell/config execution, installer, service start or runtime
publication grant. The fixed backend accepts only explicitly selected generated
temporary sandboxes. Current Packet/head/identity, independent TARGET-zero-writer raw
observations and authenticated SOURCE-online facts, physical namespace, per-filesystem coexistence floors and the
remaining outer deadline/resources are checked throughout. Unknown or partial
publication retains evidence and data without automatic retry or rollback.

Every final root receives new full content, mode/empty-directory/link, database
all-row/schema/integrity/FK, Git topology and selected-tool readback. Quarantine
cache projection preserves every historical decision; unresolved decisions
block acceptance. Success remains fixture-scoped, operationally unready,
activation false and writers empty. Four shell/agent/service contexts are inert
selection proofs; native Node builtin SQLite and exact OpenClaw/age/Git fixture
interoperability are tested separately. No real login or production migration
is performed. This candidate stops before any GitHub or other public upload.
