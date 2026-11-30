# Adopted S05 layered restore contract

This generic candidate extends the accepted profile2 capture pipeline. Offline fresh staging only; no activation, authority commit, live migration, services or network. Prior capture/archive/authority contracts remain unchanged.

## Public signatures

- `verify_layer_manifest(manifest, *, trusted_digest, binding)` validates accepted Layer or new TransferSet canonical digest.
- `plan_restore(profile, manifest, *, inventory, policy)` is pure and embeds all raw inputs for recomputation.
- `restore_layers(plan, *, trusted_plan_digest, backends)` uses fixed constructor-bound providers and currentness.
- `restore_repositories(specs, *, staging, backend)` restores only the explicitly supported Git subset.
- `capture_repositories(profile, inventory, *, capture, policy, backend)` captures Git and nonDB supplements into an exclusive sibling output selected in SourcePolicy. `capture` contains exact S04 capture root, manifest and trusted exact capture-set file hash. GitBackend is operator-constructed and owns executable/hash, minimal environment, authenticated CaptureExecutionContext, clock and finite budgets. SourcePolicy binds binding, capture-policy, output root, configuration-policy digest and repository root/location mapping. No serialized tools, callbacks, argv or SQL.
- `seal_layers(capture, supplement, *, policy, backend)` validates the immutable complete S04 set and source supplement, splits each complete payload into plaintext shards, and invokes existing seal_file separately per shard. SealPolicy fixes binding, capture-policy, output root, recipient, chunk bytes and finite limits. AgeBackend constructor pins native executable/hash, environment and currentness. Result contains transfer document, exact descriptor and independent receipt-vector for trusted SOURCE Controller selection before transport. Target metadata cannot confer trust.

## Reconciled accepted APIs

The schema registry is only bundled src/trasporto/schemas. Restore wrappers reference capture-common.schema.json, not private preparation dependencies. Strict schema objects reject unknown fields and booleans in integer slots. Existing capture._shape is reused through resolved schema fragments; no parallel schema framework. Accepted CaptureExecutionContext.check_current(binding, phase, capture_policy) remains the sole authenticated current-reader route. It binds approved parent-plan (not capture/restore-plan), expected HEAD/checkpoint and freeze provenance.

OfficialCaptureBackend supplies create/verify/audit restore and separate bounded readback_database. Add only fixed restore_database using its existing verified sqlite-restore command. Quarantine uses accepted restore_raw/describe and fixed Online Backup projection, never archive fallback or received SQL. Preserve all source cache/decision typed rows in raw artifacts. Projection clears only verification cache in a fresh target; separate-process readback precedes inherited ProjectionVerify then Projection. No future-parent digest.

## Transport and restore invariants

TransferSet and RestoreInput include exact complete S04 documents, native artifacts/provider manifests, audit archive, semantic files, supplement/Git records, patches and working payloads. Exact ciphertext set and complete independently selected receipt vector must match. One zero-byte file has one independent empty plaintext shard. Canonical document digest differs from exact file SHA256. All authenticated shards and reconstructed full payload bytes verify before any runtime file write.

Execution fixed order: verified nonDB semantic payloads; every native database from exactly one Packet generation; optional target-only projection; Git baseline/index/worktree and ordered nonDB delta/tombstones; typed links; independent full content/modes/Git/all-row native coverage; durable fresh no-clobber staging publication. Original archive DB/WAL/SHM stays audit-only. Blocked plans create nothing. No partial-success plaintext or receipt. All receipts remain operational_ready=false, formal_runtime_materialized=false, activation_allowed=false, writers_started=[], committed=false.

Finite total deadline covers hashes/workers/readback/fsync/cleanup. Per-filesystem peak is max over full coexistence stage sums, never ciphertext size alone; retained private floor cannot decrease. Unknown/one-byte-short blocks. Concurrency1. Sampled RSS/scratch watchdog contract is not a zero-overshoot kernel bound; stronger unavailable policies refuse. Protected operator namespace is required, identity-ledger cleanup retains replaced/foreign entries. Post-rename fsync uncertainty is publication-unknown, never retry.

## Git fidelity and safe execution

Full SHA1 normal stage0 ordinary plus named/detached linked worktrees, all local required objects/refs/upstreams, distinct staged and unstaged binary patches, NUL status/index, untracked/empty dirs/tombstones and complete safe POSIX modes0000..0777. Refuse shallow/promisor/alternates/replace/grafts/unmerged/intent/skip/assume/sparse/submodule/LFS/filters/transforming attributes/uncaptured ignored files before writes. No source chmod or index refresh. Capture compares inventory and exact source administration/index/config/refs/working bytes before/after. Local/worktree config inspected with includes disabled BEFORE status/diff. Clear ambient environment, disable fsmonitor/optional locks/hooks/global attrs/pager/helpers/ext diff/textconv. Clone only verified local bundle, never fetch; replay only approved inert remote/branch config and remove invented origin. Recreate pointers in owned admin roots. Patch paths including binary/rename/copy preflight reject traversal/absolute/.git/native DB/symlink pivots. Independent readback compares full vector, not counts.

## Acceptance

Nine TDD tasks: strict contracts; complete joins; native-age all-payload stage; pure finite planning; guarded transaction; fixed restore ordering/readback; exact Git; quarantine projection; installed generated integrations/build/privacy. Each task retains intended RED then GREEN evidence. Preserve all existing tests. Exact release5 full suite/legacy lab separate from new profile2 release9 integration. Public source APIs produce the positive chain, not handcrafted-only test records. Private adapter only chooses fixed backend/tools/environment. No active pin/adoption change. Producer lock precedes independent SPEC then QUALITY then parent QA.

## Exact source contracts

Bundled restore-common SourcePolicy, SourceRepository, SourceWorktree, SealPolicy and SourceSupplement define all exact request/result keys. Source capture argument is strict `{root, manifest, trusted_sha256}`; root is operator-selected, manifest is accepted Set. Supplement argument is strict `{root, document}`. Sealing result is `{manifest, manifest_file, manifest_sha256, trusted_receipts, restore_input}`, with exact transfer file at transfer-set.json. Constructors select executables/environment/currentness; serialized documents cannot select them. SourcePolicy worktree locations map to explicit profile source roots; all locations are checked against inventory. Backend constructor context selects the only current/freeze reader.

## Constructor and projection reconciliation

`GitBackend(executable, *, tool_sha256, environment, timeout, max_stdout_bytes,
execution_context, scratch_parent, budgets)` pins the fixed supported tool and
accepted capture budgets. System-owned executable hardlinks are admitted only
by its separate no-follow stable inode/hash reader; input/key/payload single-link
guards remain unchanged. `AgeBackend(executable, *, tool_sha256, environment,
execution_context, identity=None, recipient_digest=None)` pins the native tool
and operator key context. `RestoreExecutionContext(*, capture_context,
expected_floor_policy, free_space_reader, namespace_guard, capture_policy)`
binds raw accepted capture policy and a retained deployment-floor document at
construction. Floor document is strict `{schema:'trasporto-deployment-floor-v1',
deployment_lower_bound_bytes:<positive exact integer>}`. JSON never supplies
these constructors or callbacks.

`SourcePolicy.delta_keys` is an optional bounded array of explicit nonDB keys
with existing exact S04 semantic bases. Base-less required delta refuses. Git
staged/unstaged deletion tombstones have exact recovery/readback. Inherited S04
inventory has no standalone nonDB tombstone type; no empty-file-as-delete
encoding is invented. The inherited S04 default source-capture symlink refusal remains unchanged.
S05 uses the additive SourceSupplement contract below, with no mutation of the
base Set, profile, inventory, generation or capture plan.

`project_quarantine` request context physical identity pins its existing raw
input. The derived inherited ProjectionVerify/Projection always bind the actual
new projection file, never that raw identity. After staging publication changes
the pathname, a NEW independent published-staging verification and receipt are
produced against the actual output identity. Earlier scratch proof is not reused.
Both stages remain operationally unready. Historical decisions are never rewritten.

Move-stable generated linked-worktree forward pointers are relative; exact owned
backpointers bind the planned fresh output. Post-publication actual worktree list,
HEAD/index/status/diffs/refs and administrative pointer checks are mandatory before
success. Failure after publication is publication-unknown, never an automatic retry.

## Additive external-reference inventory contract

SourceSupplement is persisted at supplement/source-supplement.json. It contains
strict raw base_profile/base_inventory plus full profile/inventory and their
canonical profile_digest/inventory_digest, backward-bound exact capture_set,
child layer/file descriptors, GitSpecs and observed interval. Its files list
excludes its own document, so it never hashes itself. TransferSet includes a
source_supplement exact-file descriptor; RestoreInput includes its exact parsed
Document. Whole-set verification includes that mandatory encrypted payload.

The full profile preserves every base source root, resource rule and database
requirement. Additional physically disjoint roots contain only typed external
symlinks and directory scaffolds. Extra entries in existing roots are limited to
known official DB audit sidecars explicitly discarded; no arbitrary business file
or new DB authority is admitted. Old entries are compared exactly except known
permitted native audit sidecar effects and macOS directory link counts. Both
source capture and sealing re-observe the full inventory and constructor-bound
current/Packet/freeze state. Restore recomputes the additive projection and full
coverage before I/O. The base S04 Set and schemas are immutable and are still
verified using their original raw profile/inventory/capture policy.

Links carry a complete exact key/target-digest/kind/availability/metadata vector.
Relative internal targets must remain in the declared captured root. Absolute
external targets get lstat-only existence/type probes; their content is never
opened or transported. Missing/extra/mismatched vectors refuse before writes,
and individual vectors are checked again after link creation. No count-only
acceptance or readiness claim exists.

Native age calls reuse seal_file/unseal_file with optional accepted capture
resource_budget. The existing command executor shares the accepted sampled
RSS/owned-scratch watchdog, fixed kernel file/CPU limits, total remaining timeout
and identity-ledger cleanup. Git scratch monitoring covers only command-owned
scratch during source reads and all owned generated output during mutations,
never scanning source symlink targets as if they were temporary outputs. Git
baseline/index blobs and output bytes are inspected for SQLite/LFS disguises;
blob inspection is bounded by max_command_stdout, and oversized blobs refuse.


## Exact result and target execution contracts

RestoreCommon.Result is the strict return wrapper for restore_layers:
`{schema:'trasporto-restore-result-v1', receipt, committed:false, git_readback,
native_readbacks, target_tool_proofs}`. Receipt remains the strict nonlive
RestoreReceipt. Native all-row and Git readback records and actual target CLI
version output are durably retained under the reserved _audit directory; their
exact file descriptors are included in the receipt. Native audits explicitly
state verification occurred before final restrictive permissions. They do not
claim formal-root materialization or readiness.

SourceSupplement.root_metadata records every source root's safe POSIX mode and
is bound by the immutable supplement. Existing-root and entry permissions are
read back, with file and directory FDs pinned before final chmod. Directory
modes, including0000 for nonempty directories, are finalized through those FDs
after logical/Git/native readback and currentness checks. No source permission
is widened; output directory mode durability is fsynced through its pinned FD.

Source capture capability code/environment digests describe the historical
producer. They are not relabeled as the new target restorer. The new fixed
restore provider validates the independently accepted source capability and
pins its own code/runtime/launcher, probes the actual exact native version and
uses only fresh private target state/config/HOME. Original source state/config
is never passed to a target native restore invocation. Original S04 capture and
verification calls retain their accepted environment contract.

`ProjectionExecutionContext(*, capture_context, capture_policy, expected_context,
budgets)` is constructor-selected trust. QuarantineCaptureBackend has an optional
constructor-only projection_context slot; JSON cannot populate it. The guard
checks Packet/current/freeze plus every independently selected raw generation,
artifact, policy, schema, code, host, planned-root and raw identity anchor. The
fixed transform-policy digest is derived from the one admitted statement and
accepted amendment. Derived verification binds the actual new file identity;
copy/move needs a fresh independent proof. No result promotes a source cache,
empty cache or unresolved decision history into readiness.

Cleanup process-group denial is an explicit backend-cleanup-unknown refusal.
The fixed executor attempts bounded direct-child termination/reap and closes its
pipe even when group termination is denied; it never claims that an uncertain
descendant group was stopped or that cleanup succeeded. No success or automatic
retry follows that outcome. This also preserves the original source/key inputs.
