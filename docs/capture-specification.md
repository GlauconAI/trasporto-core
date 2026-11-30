# S04 capture-set, native authority and coverage specification

Status: **producer candidate; independent specification/security review pending**.
This is the generic public contract for the S04 offline slice. It neither grants
production admission nor represents completion of later migration slices.
Tool paths, host facts, raw official outputs, generated databases and receipts
stay outside public source.

## 1. Goal and non-goals

Implement the existing S04 responsibilities: strict source inventory/profile dispatch, migration-Packet-bound capture-set, one native authority per required database, full source-leaf disposition and deterministic non-database derivation from an official verified audit restore. S04 supplies safe, versioned inputs to S05 layered restore; it does not implement Git restore, target materialization, remote ingress, environment reproduction, runtime activation or lifecycle commands. No daemon, scheduler, second head, generic database framework, automatic upgrade or new control plane.

Supported database types are `global`, `agent`, and the independently reviewed narrow `quarantine-schema2`. The first two retain official OpenClaw capture/verify/restore. Quarantine uses the separately maintained SQLite Online Backup provider, **not** claimed official OpenClaw quarantine support. Unknown plugin, Codex or generic SQLite types block; archive bytes never substitute for native authority.

## 2. Accepted baseline: reuse actual APIs, preserve older meaning

This additive slice preserves the schema1/lab exact-version contract and the
schema2 AuthorityStore/S03 current-read, expected-head CAS and failure outcomes.
No capture function replaces the existing Controller or marker.

| Existing module/API | Reuse | Explicit limit |
|---|---|---|
| `integrity.canonical/digest/fields/identifier/relative/safe_path/contains/overlaps` | Strict documents, canonical digests and physical-ancestor checks | No authentication; protected ancestors remain caller responsibility; `safe_path` is not a race-proof sandbox |
| `profiles.validate_profile`, `discover_agents` | Explicit schema dispatch and supplied-config agent discovery | Existing schema1 and `SUPPORTED_VERSION='2026.10.5'` remain unchanged; no silent reinterpretation |
| `inventory.inventory` | Legacy metadata interface stays intact | Add separate schema2 inventory path, bounded scan and source DB binding; do not broaden the legacy scanner silently |
| `openclaw.command_plan` | Preserve plan-only behavior; add separately versioned native capture action plans | Never turn old plan-only methods into command execution; no service actions in capture backend |
| `transport._run/_metadata/_bounds`, `archive._publish` | Existing bounded process streaming, stable file hashing, no-replace platform primitive | Promote shared helpers only after focused tests; `_publish` alone does not provide directory fsync or the whole durable transaction |
| `lab.run_lab` | Keep existing generated opaque-fixture lab and its claims | It is not core-owner native DB proof and remains exact-version5; new native integration tests are separate |
| `AuthorityStore`, `commit_event` | Existing Controller single-writer/expected-head commit contract | No schema expansion or new parallel capture HEAD; prepared capture bytes do not become current by timestamp or filename |
| `release` | Add exact public filenames after code review | Never export generated fixtures, raw receipts or private staging documents |

Profile2 dispatch never mutates schema1 SUPPORTED_VERSION or lab.VERSION.
Source/target exact releases must match in both directions. The candidate shape
supports releases2026.10.5/2026.10.9 under explicit policy receipts; version9 needs
its own installed-package generated integration, including native global20,
agent25, quarantine2, full audit composition and independent all-row readback.
Historical CLI receipts are not that package compatibility evidence.

## 3. Minimum public surface and ownership

Keep the locked design signatures:

```python
reconcile_layers(inventory, layers, *, policy) -> dict
plan_capture(profile, inventory, *, capabilities, policy) -> dict
capture_layers(plan, *, trusted_plan_digest, backends) -> dict
```

Add strict read helpers `verify_capture_plan(plan, *, trusted_digest)` and `verify_capture_set(manifest, *, trusted_digest, files, binding, policy)`; they parse/check only supplied documents and explicitly rooted owned files. `trusted_digest` for an in-memory plan is `integrity.digest(plan)`; for a manifest file, use the independently trusted **exact-file** SHA256. These distinct domains are never compared interchangeably.

Backends are explicitly constructed, operator-owned objects passed through a fixed mapping: `official-openclaw-v1` and `trasporto-quarantine-sqlite-v1`. Two small first-party implementations suffice; no dynamic imports, registry plugins, network service, arbitrary SQL callback, manifest-selected executable, shell or generic provider loader. The private consumer chooses paths/identity/probes/policy and supplies the existing authenticated current-checkpoint reader; it does not reimplement capture, coverage or derivation.

A backend has narrowly named methods `capture_database(requirement, context)`, `verify_database(capture, context)`, `create_archive(context)`, `verify_archive(archive, context)`, `restore_archive_audit(archive, context)` where supported. The quarantine backend only supports native quarantine methods, not archive operations. NonDB derivation is kernel code reading the official-restored tree. A Controller callback `check_current(expected_binding, phase)` supplies newly authenticated S03 evidence before initial I/O and final commit; data fields such as `trusted=true` do not establish this. `CaptureExecutionContext` invokes the actual `read_current()` signature and independently validates its registry against constructor-selected checkpoint/head anchors.

`plan_capture` performs bounded read-only validation and returns a plan with blockers for known missing capabilities, unaccepted versions or unsupported DB coverage; malformed/unknown schema raises `SafeError`. `capture_layers` first verifies the independently trusted plan digest and refuses any blockers **before** making a backend call or creating output. It owns ordered capture/prepared artifacts, not service lifecycle or authority takeover. It returns `{manifest, manifest_file, manifest_sha256, committed: false}` after preparing a durable capture-set; the existing Controller subsequently commits it through its current authority contract. It never reports that a prepared orphan is the current committed generation.

## 4. Exact machine schemas and non-circular hashing (I01)

The staged `schemas/` directory is normative for exact structural keys/types/enums. Its JSON Schema draft2020-12 `$ref` links describe documents; runtime uses standard-library strict validators with unknown-field rejection. No `jsonschema` runtime dependency is required. Semantic joins below are equally mandatory; accepting shape alone is not acceptance.

Documents: `source-inventory-v2`, `capture-plan-v1`, `native-verification-v1`, `native-generation-v1`, `layer-manifest-v1`, `capture-set-v1`, `coverage-report-v1`, and the scoped quarantine projection/target-proof records. Each wrapper file points to an exact common definition. `additionalProperties=false` is universal for defined records. Exact integers reject booleans, all strings/collections/byte sizes are bounded, times are canonical UTC, missing/unknown fields fail. POSIX is the currently declared platform family; unsupported filesystem/platform identity semantics refuse.

- `*_digest` is SHA256 of `integrity.canonical(value)` for the named parsed document/array, without newline. `File.sha256`, `*_sha256` and Packet SHA256 cover exact file bytes. New manifest files use canonical JSON plus one newline when written with `exclusive_json`; file SHA256 includes that newline. No digest is guessed from a basename.
- No document stores its own final hash. Parent containers refer to child exact bytes after children are closed, verified and durable. In particular native verification records bind binding/plan/artifact/provider-manifest, **not** enclosing native-generation or capture-set hashes.
- DAG: fixed approved Packet/policy/plan -> native artifact/provider-manifest -> independent native verification -> native generation -> official archive/create+verify/audit receipts -> derived layer manifest+payload hashes -> coverage -> capture-set -> outer Controller commit/receipt. Native layer entries refer backwards to generation; semantic layers additionally refer backwards to the archive. No child points to a future parent hash.
- A layer's `entry_manifest_digest=digest(entries)`; its capture-set descriptor additionally binds exact layer-file bytes/hash, ID/kind/sequence/roots. Descriptor and parsed layer must agree. There is no layer selfhash field.
- An outer commit may bind complete generation/capture-set hashes; those hashes are never embedded back into generation entries or verification records. Projection content verification binds projection artifact, then the projection receipt binds that verification; a **later** target proof may bind the projection receipt. Do not make the projection verification bind the receipt that contains it.

The `Binding` object is exact across inventory, plan, native generation, native verification, layers and capture-set: migration namespace, migration/operation/generation IDs, approved parent plan digest, epoch/current checkpoint, Packet canonical path+exact digest, freeze watermark/policy/provenance, physical source/target identity digests. Legacy `operation/generation` names remain legacy; any conversion is an explicit public versioned mapper after verifying the old document, never private-field guessing.

Profile2 is exactly the `Profile` schema, separately dispatched by `schema=2,profile_kind=capture`. Source roots are machine-local physically inspected namespaces. Target identity/version/formal-roots digest are authenticated foreign-host facts, not paths silently inspected on the source machine; target formal paths/identity are verified on that host by S05/S06. All output/audit/forbidden-root checks concern the current execution host and include every declared source/agent root. The `Policy` schema fixes explicit now/expiry, release/receipt allowlists, budgets, scope, roots and adopted amendment digest; no boolean can self-certify authentication. Schema inclusion of version9 describes its candidate shape, not a bypass of package compatibility admission.

A Packet path/hash change, same ID/different hash, capture plan change, epoch/head change, mismatched tool/provider policy, missing/duplicate extra DB or mixed generation rejects the **entire** set. Monthly generations are not eligible for relabeling. Native artifacts are not considered accepted solely because a receipt says `ok`.

## 5. Source inventory and exact coverage

Schema2 inventory is deterministic, bounded and physical-root aware. It lists root identity receipts, every declared leaf and empty directory, relevant directory mode metadata, explicit per-object disposition and each known native DB source/type/provider/owner contract. A regular file key is `(root_id, safe_relative_path)`; portable NFC/casefold aliases reject while content bytes and original spelling are preserved. Native DBs have unique logical ID and unique physical source/destination; SQLite magic, known database extensions/layouts and declared provider policy are jointly checked; header-detected SQLite cannot evade classification by a different extension. Absence of that header is not proof that arbitrary encrypted/unknown storage is nonDB: unexplained storage has no default include-as-opaque policy and must be classified or blocked.

Source scan uses no-follow traversal and never descends symlinks, child mounts, unknown cloud-sync or package/cache exclusions. A known external symlink is recorded with a policy-bound target digest/availability evidence, never traversed; unsafe or unexplained links block. Scan has explicit time/count/byte/depth/root bounds, stable identity checks, hardlink/alias refusal. Metadata inventory must not dump config/auth bodies or link destinations; any content digests are bounded and policy-permitted, not presented as atomic live DB hashes.

Schema2 header classification and every necessary nonDB/sidecar content hash run
in one fixed bounded isolated Python worker per inventory, including the capture
preflight rescan. The controller never opens/closes those source content files:
a raw descriptor close could release an existing same-process POSIX SQLite lock,
even on an unknown-DB refusal. Parent traversal/stat checks remain; worker checks
descriptor/named identities and metadata before/after reading, then the parent
rechecks all file and directory/root identities. The worker uses `-I -B`, a
minimal environment, bounded metadata-only request/result, and owned0700
temporary scratch outside source/output/audit roots. No source SQL or sidecar
creation is performed. Existing stricter budgets may refuse the fixed scratch
overhead; no entry/byte/deadline bound is silently expanded.

Dispositions: `native-db`, `non-db-base`, `git-base`, `delta`, `external`, `rebuild`, `reauth`, `discard`. `discard` is the explicit schema2 term, not a silent reinterpretation of schema1 `exclude`. Every required object must be accounted for by a policy-owned disposition; required business DBs cannot be waived into discard/rebuild/opaque archive. Unknown DB type always blocks. Unexplained archive/source leaves, source required omissions, conflicting metadata and unsafe aliases reject.

`reconcile_layers` compares exact key sets, not fixed historical shard/DB counts. It requires:

1. Every declared native DB has exactly one generation entry, independent verify receipt and authority=`packet-native-sqlite-generation`; extra/missing DBs refuse.
2. Official archive duplicates and sidecars are audit-only/excluded-from-runtime; no archive or Delta DB base. Unknown SQLite in an official-restored tree blocks even when `sqliteInventoryVerified=true` only covers canonical owners.
3. Every nonDB base has one authority; Git-managed bases are excluded from semantic-base output if planned for Git. Delta can only overlay a declared nonDB predecessor with exact base hash and acyclic sequence; it cannot overlap DB/sidecars or silently provide a second base.
4. Directory scaffold metadata can coalesce only when identical and owned; never use shared directories to permit duplicate leaf authority.
5. Source-capture coverage may include explicit S05-deferred Git/Delta/external work with complete source policy/provenance. It reports `source_coverage_complete=true` and `restore_coverage_complete=false`. A deferred key cannot satisfy restore-complete coverage; a source-capture receipt never claims full migration readiness.

## 6. Backend capabilities, execution and audit writes

Capabilities bind exact release, backend code hash, executable/runtime identity, integration receipt, allowed actions, environment/platform contract, observation interval/freshness and (for quarantine) adopted amendment digest. `observed-only` cannot execute. An official release9 receipt without accepted profile2 package compatibility still yields `profile-version-unaccepted`; changing the schema1 constant does not solve it. Unknown or extra actions fail. Backends receive no arbitrary CLI tail or raw SQL from a manifest.

Official fixed actions are native create global/agent, native verify, native fresh restore, archive create, archive verify and audit restore. Source/staging/output/repository/scratch paths are checked for physical containment/overlap/aliases before command launch and again before publication. Commands use explicit pinned Node/launcher where applicable, a named lab/operator profile and a constructed minimal HOME/OPENCLAW_HOME/state/config/XDG/TMP/PATH environment for every child, no inherited NODE_OPTIONS/credentials/remote endpoints. Existing bounded process behavior is reused; stdout/errors remain private and bounded, user-facing errors carry stable codes.

Native capture precedes archive capture. Each DB's compact portable official artifact and strict original official snapshot manifest are retained unchanged under its entry. Official independent native verify validates owner/schema/hash/integrity/FK; source expected owner and artifact manifest identity must match. Independent readback uses only trusted, bounded provider-specific query IDs; do not build a generic manifest-supplied SQL runner. Official global/agent sanitizer semantics are recorded, not confused with raw live equality. Quarantine raw transformation is `none-preserve-quarantine-schema2`.

Creating official native/archive backups can write best-effort backup ledger rows in the source shared DB. Controller freeze policy must enumerate exact allowed audit changes and observe actual provenance/ranges; it must not silently accept every `backup_runs` or config-health change forever. Native view consistency and source physical binding do not establish a cross-layer freeze. Unexpected drift or failed freshness invalidates the entire prepared set; no replace-one-DB retry or source service action.

Budgets are mandatory numeric policy inputs: total deadline, busy timeout, pages per step/work/retries, rows/row bytes, entries/depth/bytes, command output, memory, scratch peak and WAL growth, freshness/clock skew. No implicit unlimited default. Time spent integrity/hash/readback/fsync counts. Quarantine step/retry/page-work fields apply to the first-party SQLite engine; official CLI has no invented page-control flags. Its source-size/page-count admissibility, artifact/output/scratch bounds and total process deadline must be demonstrated through the exact backend/platform contract. If policy demands an unavailable control, reject that capability rather than claim enforcement. Unknown free space or unsupported atomic/no-clobber/directory fsync blocks. Existing AuthorityStore durability/CAS semantics are preserved, not recreated as an unauthenticated capture head.

## 7. Official archive -> independent nonDB semantic layer

There is no assumed `--exclude-db` restore flag or original tar-member-list JSON API. The supported composition is:

1. Independently official-verify the exact immutable archive, then official full restore into a separate new owned audit tree outside every live source/target/agent root.
2. Read only the official-restored root manifest and its explicit `assets{kind,sourcePath,archivePath}`, configured agent-root and canonical DB inventory mappings. Validate origin and source-root equivalence against Controller inventory; do not infer offsets by counting private absolute path components or assuming two assets.
3. Enumerate bounded materialized payload leaves without following links, retain each exact archive-relative source-member path, kind/mode/bytes/hash and logical root/key. Original `entryCount` is a tar count; implicit parent directories created by extraction are not invented original members. Record enumeration scope accurately.
4. Detect/reconcile **all** DB-like payloads, exclude every known DB/sidecar/journal/runtime lock, and reject unknown DBs. Other exclusions are explicit policy-owned Git/rebuild/reauth/external/discard dispositions with provenance. Do not silently drop unexplained required files.
5. Write a new versioned semantic layer manifest and independent regular-file payload set with verified hashes. It is **not** an official archive, is not passed to official restore and does not use the synthetic-archive marker format. S05 consumes this schema with its own safe materializer; original official archive is never rewritten/repacked as a substitute.
6. Safe symlink entries remain explicitly typed, policy-bound and not followed; if the current backend cannot demonstrate exact safe link semantics it refuses those shapes rather than flattening/copying link targets. S04 records precise unsupported subsets; it cannot claim complete coverage while refusing required shapes.

The `File` descriptors bind payloads separately, allowing S05 to stream/encrypt bounded pieces rather than require a new custom compression container. Capture-set layer descriptors use filename/bytes/hash/roots/entry-manifest digest; native payloads and semantic payloads cannot alias. Actual S05 extraction, transport peak calculations, Git effects and final target restore remain S05 work.

## 8. Quarantine raw provider and readiness states (I02)

Only adopted exact schema2 contracts for separately accepted version5/version9 are eligible. Controller canonical path+physical binding+schema contract establishes a bounded ownership claim; no fake schema_meta owner, generic fallback or production internal initializer. Preserve every row/column of both known STRICT tables. `verified_generation` and old paths remain evidence, not commands or target-health proof; never open referenced quarantined DBs.

Source URI is `mode=ro&cache=private`, never immutable/nolock/create. Same explicit read transaction covers schema/full typed rows/integrity/FK and SQLite backup. Completed artifact is compared with that pinned view, not a changing live file hash. Live WAL is eligible only under actually demonstrated platform read-only side-effect/sidecar contract; needing source recovery/new persistent sidecars blocks. DELETE may be the first accepted subset; unsupported WAL does not get an escape hatch. Worker watchdog, page-work/size/time bounds, source namespace immutability premise, owned fresh target, independent verify and durable publication follow the accepted amendment. No source business SQL, persistent pragma, repair, chmod, checkpoint or sidecar writes. Connection-local query_only/limits and read-only schema/integrity pragmas are explicit.

`raw_audit_only` is the default state of capture-set/native artifacts/raw restores. It preserves all source cache rows, but **never** yields operational-ready. Cross-host same path/dev/ino/version/clean_close collisions cannot reuse source proofs.

S05's explicitly versioned `runtime_projection` derives into a different fresh nonlive target from the same raw authority. Only `agent_integrity_verifications` may be cleared there; quarantine decision schema/rows must remain exactly equal. The projection receipt binds raw parent, exact transform code/policy, before/after typed digests/counts, target host/formal roots/actual physical DB, independent verification and unresolved decisions. It is not another base, generation capture or Delta overlay. No target proof is embedded back into the projection receipt.

The later target readiness predicate must require all of: exact projection/parent/Packet bindings; same expected target physical host, **formal** runtime root mapping and actual DB file identity; independently sourced current full integrity/FK/owner/schema proof; cache nonreuse; zero unresolved decision path/file-generation semantics; freshness/current epoch/head. Missing proof, raw-only state, unresolved decisions, cross-host cache collision, tampered transform, or materialization that changes DB identity/root without re-verification denies ready. Clearing cache is not proof, source marker success is not proof, and same numbers across hosts are not identity. S04 only serializes/denies unsafe readiness claims; S05 implements projection; S06/S07 consume final-root proof. No function in this slice grants activation or starts writers.

## 9. Errors, cleanup and completion

Use stable SafeError codes: `invalid-schema`, `binding-mismatch`, `profile-version-unaccepted`, `capability-unaccepted`, `unknown-database`, `coverage-conflict`, `source-drift`, `path-unsafe`, `budget-exceeded`, `backend-refused`, `verification-failed`, `durability-unknown`, `cleanup-unknown`, `target-proof-required`. Never embed input documents, secret stdout/stderr or path/reason bodies in public diagnostics.

Only tracked operation-owned partials with unchanged physical identity may be removed. Unknown/preexisting/replaced paths remain untouched; cleanup uncertainty is reported, no success. Immutable orphan artifacts remain prepared, not current. An acknowledged durable commit followed by delivery failure is reported as committed/unacknowledged through the existing Controller contract, not retried as if nothing happened.

S04 exit requires strict versioned schemas; exact source coverage; native/official archive/nonDB composition under generated actual dependencies; expected negative cases; provider scope honest; locked clean candidate reviews; no unexpected integration skips. It does not require live migration, but must not mislabel an incomplete/unsupported source subset as complete. All receipts remain `activation_allowed=false,writers_started=[]`.

## Implementation clarification

Plan.inputs contains the complete bounded Profile, Inventory, Capability array and Policy. Every plan projection and input digest is recomputed before I/O. The parent approved_plan_digest remains a separate migration-plan digest. Budget.max_depth is mandatory (1..256); all time/byte/count bounds are finite. Exact schemas are bundled under src/trasporto/schemas for identical installed-wheel validation.

CaptureExecutionContext is explicitly operator-constructed, bound to exact inputs and an AuthorityStore.read_current-compatible authenticated reader plus an independently trusted freeze observer. It is supplied as backends["execution_context"], never selected from JSON. The observer must return fresh Binding equality and a bounded provenance receipt; the caller owns authentication and namespace exclusion. No generated receipt self-certifies authentication.


## Concrete supported execution contract

- `inventory(profile2, *, binding, policy)` is additive; both explicit inputs are
  mandatory because profile2 contains neither a Binding nor execution budgets.
- Bundled exact13 schemas live in `src/trasporto/schemas`; package data/export
  allowlists enumerate exact names. Runtime validators consume those same bytes.
- Required symlinks are presently unsupported and fail closed. Explicit deferred
  Git/Delta/external source dispositions do not satisfy restore coverage.
- Quarantine currently supports DELETE journal only. All WAL shapes refuse;
  no prior source-code observation enables them. Its raw receipt and fresh restore
  are audit-only, preserving both complete tables without touching row paths.
- Watchdogs enforce sampled RSS/scratch bounds (<=100ms plus bounded inspection
  cost for both official children and fixed isolated SQLite workers).
  Darwin kernel RSS/AS limits are unavailable; zero transient overshoot is not
  promised. An operator policy requiring that stronger ceiling must refuse.
- Audit restore uses a fixed zero child umask inside the official fresh0700 audit
  target, preserving file modes. All other children use restrictive077 umask.
  Scaffolds derive from authenticated source-inventory metadata, not invented
  original tar entries. Original archives/manifests remain exact unchanged bytes.
- `verify_projection_data` and `evaluate_target_readiness_data` in quarantine.py
  are strict joins only; their reports always retain operational_ready=false,
  activation_allowed=false,writers_started=[]. Target materialization/projection
  execution, authenticated final-root proof acquisition and activation are later
  work. A joined proof cannot execute or start a writer.
- Capture always returns prepared/committed=false. The outer Controller uses the
  unchanged `store.commit(proposal, expected_head=..., operation_token=...)` and
  preserves committed_unacknowledged/unknown outcomes. Capture never retries an
  acknowledged commit or manufactures a parallel marker.
