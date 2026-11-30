# Evidence and Local Authority Store Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development
> to implement this plan task-by-task, with specification review followed by
> quality/security review against each exact clean candidate. This is already
> scoped offline engineering; do not create a repeated user approval gate.

**Goal:** Implement the exact schema-2 evidence/event contract and a crash-consistent
explicit local generated-fixture store without changing schema-1 semantics.

**Architecture:** Pure evidence and event reduction feed the existing authority
verifier through explicit version dispatch. A separate local store validates
raw proposals and persists immutable objects before the sole authoritative-head
replacement. Deployment adapters remain responsible for input authentication,
observations and current-checkpoint delivery.

**Tech Stack:** Python 3.11+, standard library, unittest, POSIX dir_fd/O_NOFOLLOW,
fcntl nonblocking local locking and file/directory fsync. No new dependency.

---

## Preconditions and phase boundary

The normative contract is `docs/authority-store-specification.md`, sections 1–9.
Its schemas, algorithms, bounds, failure outcomes and filesystem trust model
are decisions, not implementation options. This plan and its paired spec are
the only files in the specification commit. No package version, runtime code,
test, release allowlist, private consumer, pin or production state changes in
that commit. Stop after the clean spec commit and return its SHA/digests to the
parent engineering controller; implementation starts only on its follow-up.

At implementation entry, verify clean branch/candidate, current allowed write
scope and applicable state gate. Keep all work in the designated worktree and
all tests in generated ephemeral roots. No services, agents, network, install,
real authority, production profile or credential reads during coding tasks.
Use generic contributor author/committer metadata. Do not edit the earlier
authority/data-plane/general design documents as a shortcut for compatibility.

Baseline evidence to retain: 141 total tests, 139 passing and two explicit
external-dependency opt-in skips in the default environment. Those are not
real-dependency passes. Keep the existing pure authority_demo byte-for-byte
behavior unchanged; this plan adds no CLI command, including no fixture-store
CLI and no real issue/renew/revoke/execute command.

## File map and exact interfaces

| File | Responsibility |
| --- | --- |
| `src/trasporto/evidence.py` (new) | strict requirements/binding/evidence validation, explicit time, supplied-data report |
| `src/trasporto/authority_events.py` (new) | strict schema-2 actions/policy/authorization, deterministic reducer/permit construction/proposal revalidation |
| `src/trasporto/authority_store.py` (new) | all store I/O, protected path model, lock/CAS, records, durability, replay and typed failures |
| `src/trasporto/authority.py` (modify) | explicit schema dispatch and shared bounded/hash/time/state/checkpoint/launch primitives; schema-1 behavior preserved |
| `tests/authority_store_fixtures.py` (new) | only generic deterministic in-memory schema-2 builders, independently recomputed hashes; no verifier bypass exported by package |
| `tests/test_evidence.py` (new) | evidence rules, observation windows and pure/no-discovery checks |
| `tests/test_authority_events.py` (new) | routes, bindings, permits, immutable history, schema dispatch and pure/no-discovery checks |
| `tests/test_authority_store.py` (new) | explicit temp roots, disk formats, CAS/replay, concurrency, malicious paths and exhaustive boundary faults |
| `tests/test_authority.py` (modify) | shared APIs dispatch schema 2; all old tests/fixtures remain |
| `tests/test_release.py`, `tests/test_cli.py` (modify) | exact reviewed doc allowlist and alpha-version assertions only |
| `pyproject.toml`, `src/trasporto/__init__.py` (modify) | target version `0.1.0a4` |
| `README.md`, `SECURITY.md` (modify) | new bounded fixture capability, strict schema compatibility and remaining limits |
| `MANIFEST.in` (modify) | include exactly the two reviewed store docs in source distributions |
| `src/trasporto/release.py` (modify) | add exactly the two reviewed authority-store document names to DOC_FILES |

Public signatures:

```python
# evidence.py
def verify_evidence_set(evidence, requirements, *, binding, now): ...

# authority_events.py
def propose_event(registry, action, *, evidence, authorization, policy, now): ...
def verify_proposal(proposal): ...

# authority_store.py
class AuthorityStore:
    def __init__(self, root, *, allowed_parent, protected_roots): ...
    def initialize(self, genesis_proposal, *, operation_token): ...
    def read(self, *, trusted_checkpoint): ...
    def commit(self, proposal, *, expected_head, operation_token): ...

def commit_event(store, proposal, *, expected_head, operation_token): ...

# authority.py: signatures unchanged; raw schema dispatch added
def verify_registry(document, *, trusted_checkpoint): ...
def verify_successor(previous, candidate, *, trusted_previous_digest): ...
def verify_permit(permit, *, registry, trusted_checkpoint, policy, now): ...
def evaluate_launch(registry, permit, request, *, trusted_checkpoint, policy, now): ...
```

Here the ellipses denote signatures, not permission to leave implementation
stubs. Launch policy schema=2 has the same exact three keys as schema 1's permit
policy, with integer lifetime and strict schema=2. Event Policy embeds that
object under permit_policy. No API silently accepts the full event Policy as
a launch policy. Schema-2 gate fields/request fields are locked in the spec.

Internal factoring: leave schema-1 entry/reducer semantics intact; move shared
non-I/O field/hash/path/time/bounds helpers only as needed. Schema-2 uses one
single-event reducer with prior state plus accumulated operation-id/current-
permit context; full registry verification performs a bounded forward replay.
authority_events may import those shared helpers; authority.py's dispatch into
schema-2 implementation uses function-local imports to avoid import cycles.
The event reducer must not call verify_registry on every historical prefix;
enforce the spec's 128 MiB cumulative prefix-hash byte budget as well as the
single-document bounds.
Store calls verify_proposal and registry helpers, never duplicates admission.

## Task 1: Lock strict evidence validation with RED/GREEN

**Files:** create `tests/authority_store_fixtures.py`, `tests/test_evidence.py`,
then `src/trasporto/evidence.py`.

- [ ] Write a small fixture vocabulary: fixed aware UTC time; generic two-host
  ids; independent D(value) via integrity.digest; complete binding; requirements
  with two writer classes and two hard checks; exact evidence builder. Builders
  never call propose_event/verify_evidence_set to manufacture their expected
  hashes. Changes to a record require independently recomputing its self digest.
- [ ] Write `test_zero_source_requires_all_writer_classes` and
  `test_target_one_is_separate_from_category_counts`. Each mutates one field,
  rehashes, and asserts SafeError. Category counts can exceed one for target
  while its authority writer_count is exactly one; do not sum overlapping classes.
- [ ] Run `PYTHONPATH=src python3 -m unittest discover -s tests -p test_evidence.py -v`.
  Observe RED caused by missing evidence API, not an unrelated syntax/import bug.
- [ ] Implement strict exact-key/type/bounds checks, requirements self hash,
  canonical sorted evidence set digest, per-kind result dispatch, binding/host/
  physical identity/producer comparisons, aware UTC interval and common-window
  rules. Return only the exact schema-2 report and five false flags.
- [ ] Add the full matrix below as table-driven tests with each rejection
  independently rehashed where necessary; run the same command GREEN.
- [ ] Commit only this task's files after inspecting diff and no private data.

Evidence matrix (each numbered family must name its subcases in test output):

1. Accepted zero source, zero target, observed one target, matching environment,
   prestage and complete hard check set; arbitrary generic class/check ids.
2. Missing, duplicate, unknown and surplus kind/rule; missing/extra class or
   hard check; duplicate class/check/producer ids; unknown fields at each level.
3. bool-as-int for every count/duration/epoch/schema; negative/overflow/count
   >1,000,000; invalid id/hash; floats/nonfinite/custom containers/cycles; depth,
   nodes, bytes, list lengths at boundary and boundary+1.
4. Every binding field separately changed, wrong host/physical identity,
   wrong producer, modified evidence/result/requirements self hash. Rehashing
   evidence cannot overcome a mismatch to independently supplied binding/policy.
5. from>until, until>now, stale by one microsecond, exact age boundary accepted,
   naive now/timestamps, non-UTC string, wrong timestamp syntax, duration just
   short/exactly sufficient, disjoint common intervals, hard common window short.
6. All source classes must be zero; target writer_count=0 requires all classes
   zero, target writer_count=1 requires exact target_class_counts and at least
   one nonzero class. Truthy PASS/1 and verified-summary-shaped input refuse.
7. Permuting input evidence gives identical sorted report/digest and does not
   mutate input; raw_result_digest is never described as authenticated proof.

Representative assertion style (fixture names become real helpers in this task):

```python
bad = copy.deepcopy(zero_source)
bad['result']['classes'].pop('scheduled')
bad['evidence_digest'] = digest({k: v for k, v in bad.items()
                                if k != 'evidence_digest'})
with self.assertRaises(SafeError):
    verify_evidence_set([bad], source_requirements, binding=binding, now=NOW)
```

## Task 2: Deterministic schema-2 event reduction and proposal

**Files:** extend fixture helper; create `tests/test_authority_events.py`, then
`src/trasporto/authority_events.py`; factor shared pure helpers in authority.py
without changing schema-1 behavior.

- [ ] Write RED tests for genesis, freeze and release proposal output/digests
  using independent expected state construction. Freeze gets the complete new
  operation except release_digest; release_digest equals canonical evidence-set
  digest. Test proposal input immutability and verify_proposal recomputation.
- [ ] Run `PYTHONPATH=src python3 -m unittest discover -s tests -p test_authority_events.py -v`;
  observe meaningful RED, then implement exact policy/action/authorization
  validation and deterministic single-event reducer from spec sections 3–5.
- [ ] Add issue and renewal construction RED tests BEFORE permit construction.
  Implement predecessor-only permit references, then event hash, then snapshot
  hash, then proposal self hash. No successor reference in permit or receipt.
- [ ] Add observe-activation/hard-accept/failure/revoke RED tests before their
  reducer branches. All unsupported actions and recovery routes raise SafeError.
- [ ] Implement schema-2 full registry replay through the same reducer, checking
  historical evidence against admitted_at; no implicit now and no prefix recursion.
- [ ] Run focused suite GREEN, run unchanged test_authority.py to protect shared
  helpers, then commit the bounded pure event task.

Route/binding matrix:

1. Normal genesis -> freeze -> release -> issue -> observe-activation ->
   hard-accept; zero declared writers at PERMIT_ISSUED, observed target one only
   at VERIFYING. A pure launch-admission report cannot substitute for activation.
2. Unique operation id across all history, epoch exactly+1 only on freeze;
   immutable host list/other roles, prior active source/generation, target prior
   inactive allowed role (PREPARED_OFFLINE, HIBERNATED_STANDBY, RELEASED or
   RECOVERY_TARGET accepted; ACTIVE_WRITER, UNKNOWN and RETIRED refused),
   generation inequality and source physical continuity.
   Rehash every forbidden role/op/epoch change and confirm rejection.
3. Exact stage/action/operation/predecessor/evidence/policy/authorization digest
   bindings; each mismatch separately rehashed; unallowlisted principal, bool
   authorization, expired/future/unbounded descriptor; no current checkpoint,
   prefix-only checkpoint, newer checkpoint versus old registry, forked history.
4. Per-action exact required kinds cannot be weakened by an empty policy list.
   Source all-zero for release/issue/activation/hard-accept/renew; target zero for
   release/issue/PERMIT_ISSUED renew and one for other renewal/activation/hard-accept.
5. Issue issued_at==now, explicit finite expiry; expiry boundary, naive times,
   missing fields, legacy TTL, unknown command kind; old/current permit bytes
   independently reconstructed and selfhash checked.
6. Renew in each of three allowed phases, same epoch/phase/role/op; expired old
   permit can renew only with fresh evidence/authorization and later expiry.
   Old permit/gate invalid immediately. Shorter/equal expiry, changed immutable
   binding, empty evidence, rollback-phase or initial-ACTIVE renewal reject.
7. Revoke current permit into ROLLBACK_REQUIRED while preserving epoch/op/hosts/
   active_host/generation. VERIFYING and ACTIVE target writer remains declared.
   Wrong digest, absent permit, second new-token revoke reject; revoke of current
   permit already in failure phase is allowed without claiming recovery.
8. Fail from initial ACTIVE and each normal phase preserves all state fields
   except phase (including incomplete release and any active permit). No fail
   from failure, fake zero facts, recovery, source reactivation or bypass flags.
9. Historical evidence/authorization expiration does not invalidate persisted
   history. New events still check explicit now, nondecreasing admitted_at and
   fresh evidence. A rehashed edited historical event cannot match anchored prefix.
10. Proposal tampering for every top-level output (event/registry/permit/limits/
    predecessor/time/digest) refuses; verified summary cannot replace raw input.

## Task 3: Explicit authority dispatch and unchanged legacy behavior

**Files:** `src/trasporto/authority.py`, `tests/test_authority.py`,
`tests/test_authority_events.py`.

- [ ] Add schema-2 verify_registry/verify_successor/verify_permit/evaluate_launch
  tests RED, through existing public names, not direct private reducer calls.
- [ ] Implement exact schema dispatch and version-aware common state/checkpoint/
  permit/gate primitives. Schema-1 OP_FIELDS, _transition, false report flags,
  accepted fixtures, TTL semantics and pure authority-demo remain unchanged.
- [ ] Verify schema-2 launch binds every raw permit field/operation and exact
  argv/gate/current checkpoint. Replay of an old permit after renew/revoke or
  changed gate refuses, including valid self hashes. Request/gate must be raw.
- [ ] Add mixed-schema and bool schema tests. Successor only proves exact
  append-only lineage, never suffix/current trust. Shared hash canonicalization
  must be a single primitive, not a duplicate algorithm.
- [ ] Install failing sentinels around file opens, subprocess, socket/network
  functions and datetime.now/time.time discovery during all pure functions.
  Patch the module's clock access without preventing explicitly constructed
  aware datetime comparisons. Existing generic CLI output remains identical.
- [ ] Run `PYTHONPATH=src python3 -m unittest discover -s tests -p 'test_authority*.py' -v`
  and test_evidence.py GREEN; then full default suite. Commit.

## Task 4: Store path model and full validated read

**Files:** create `tests/test_authority_store.py`, then
`src/trasporto/authority_store.py`.

- [ ] RED: constructor never creates anything; initialize requires fresh explicit
  root/parent/protected roots; read requires external exact-current checkpoint.
  Add acceptance test with a generated physical temp parent, disjoint protected
  directory, and all file modes/links/ownership checked.
- [ ] Implement fd-relative no-follow path walk, inode/device identity checks,
  exclusive fresh initialization and bounded canonical I/O. Define exact error
  subclasses/outcomes and safe messages before catching OS exceptions.
- [ ] RED: fixed marker -> content-addressed commit -> exact snapshot/optional
  permit/predecessor chain; no directory scanning/head guessing. Implement
  full record validation and proposal reconstruction from the chain; every
  stored hash, receipt binding and prefix must be checked.
- [ ] Add unsafe filesystem matrix GREEN using generated temp paths only:
  existing root (empty or populated), root==parent, outside parent, protected
  overlap in either direction, case/NFC aliases, ancestor/final symlink, hardlink,
  FIFO/device mock, bad mode/owner, replaced inode, device mismatch, missing
  ancestor, inspection permission error, missing/corrupt marker, unknown fields,
  duplicate JSON keys, truncated/oversize files and 128 MiB read-budget exhaustion.
- [ ] Confirm unsafe input does not create a root or touch protected sentinels.
  Root/candidate paths with Unicode/spaces are accepted when unambiguous.
- [ ] Run store-focused suite GREEN and commit.

Use existing integrity containment/overlap rules, not os.path-prefix matching.
Do not weaken protected_roots to an optional argument. Directory creation before
all path checks is a failure. Tests never chmod/chown unrelated system paths;
mock fstat ownership/device for those negative scenarios.

## Task 5: CAS, stable local lock, receipt identity and replay

**Files:** `authority_store.py`, `tests/test_authority_store.py`.

- [ ] RED tests for fresh initialization receipt, one-event commit, stale head,
  wrong predecessor, damaged proposal and wrapper/API parity. Implement
  LOCK_EX|LOCK_NB and exact expected-head comparisons under lock.
- [ ] Implement immutable permit/snapshot/commit publication and sole atomic
  marker replacement exactly in spec section 8; validate bytes before ACK.
  Never use os.replace on immutable objects; link-exclusive publication is
  required. Receipt hashed before commit, commit before marker.
- [ ] RED tests for same-token exact replay, same token altered action/evidence/
  authorization/now/head, retry after later committed heads, orphan token,
  genesis replay via commit Z/Z, and repeated initialize on existing root.
- [ ] Implement committed-chain token lookup BEFORE new-event CAS. Only full
  exact proposal + original predecessor returns original receipt. A changed
  token with absent permit cannot manufacture repeated revoke. Distinct tokens
  sharing a stale expected head conflict; no implicit rebase/reissue.
- [ ] Verify stable lock inode persists, no lock deletion, no waiting; a second
  process holding lock gives StoreBusy and no partial/final publication.
- [ ] Spawn two local fixture-only processes behind a barrier, each with a
  distinct valid proposal/token but identical expected predecessor. Exactly one
  commit succeeds and one returns HeadConflict (or StoreBusy before admission).
  Reopen confirms one appended event and one committed token. A StoreBusy loser
  retry with same stale predecessor must return HeadConflict; not a second win.
- [ ] Repeat concurrency case for identical token+content: one original success,
  the other busy or exact replay; after lock release, both obtain byte-identical
  receipt and chain advances once. Different content/same token never succeeds.
- [ ] Run store/evidence/authority suites GREEN and commit.

Representative replay assertion:

```python
first = store.commit(proposal, expected_head=before, operation_token='step-1')
store.commit(next_proposal, expected_head=after_first, operation_token='step-2')
again = store.commit(proposal, expected_head=before, operation_token='step-1')
self.assertEqual(again, first)
self.assertEqual(canonical(again), canonical(first))
```

Here before/after_first are fixture-supplied validated head pairs; they are not
discovered by choosing maximum epoch or creating a trusted sidecar.

## Task 6: Crash/fault injection at every persistence boundary

**Files:** `authority_store.py`, `tests/test_authority_store.py`.

- [ ] Add private `_boundary(label)` no-op hook for test injection only. It is
  neither a public backend option nor environment-controlled production bypass.
  Call before/after EACH actual mutation/fsync/readback/ACK, including each
  short-write iteration. Test code can patch it in a child process.
- [ ] Build independent expected old/new marker/receipt fixtures before running
  the crash child. Use an ephemeral subprocess and `os._exit(91)` at the selected
  hook to bypass finally cleanup. Its only data is generated fixture JSON/root.
  Do not mock a normal exception and claim that demonstrates crash behavior.
- [ ] Enumerate executed labels for initialize, no-permit commit, issue and renew
  commit. Assert the matrix has no untested executed boundary; each run chooses
  one unique label/ordinal. Run process crash before and after each operation.
- [ ] Cover file create, every short write, file fsync, object readback, exclusive
  link, pending unlink, destination-directory fsync, root fsync, marker create/
  write/fsync/readback, pre-CAS recheck, marker replace, final root fsync, final
  complete readback and ACK. Include initial parent/subdirectory/lock fsyncs.
- [ ] Add OS-failure injection separately: short write then success, zero write,
  ENOSPC/EIO, fsync/link/unlink/replace/read failure, directory fsync unsupported,
  existing exact object versus mismatched object, and ambiguous replace outcome.
- [ ] For every crash child, reopen ONLY selected marker and references. Assert
  complete old or complete new validated result, or typed blocked/unknown;
  never a half-valid receipt, orphan auto-promotion, higher-epoch/mtime selection,
  automatic retry completion, source action or deletion of unknown files.
- [ ] Specifically crash after link/before unlink (two-link inode), before marker
  replace, after replace/before directory fsync, after fsync/before readback,
  before/after ACK; verify failure outcome and exact token replay semantics.
- [ ] Corrupt/miss referenced objects after crash: blocked, even when a plausible
  newer orphan exists. A bad unreferenced orphan never becomes a head; no scan.
- [ ] Test durability barrier on a selected valid unacknowledged head: successful
  file/dir fsync + full reread can return its original receipt without marker
  replacement; any barrier failure emits no receipt. Original caller outcome
  remains unacknowledged/unknown until it obtains verified replay.
- [ ] Bound cleanup to owned pending inode with nlink=1. Swap that pathname or
  replace it with unknown link and assert no unlink; immutable objects, receipt
  history and local.lock stay unchanged. Never auto-remove a blocked root.
- [ ] Run the complete store matrix GREEN, then entire default suite and commit.

This harness verifies software ordering on the test filesystem, not arbitrary
hardware power-loss durability, remote filesystems or hostile-root resistance.
Report those limits explicitly. The implementation must still fail closed on
unsupported filesystem primitives and uncertain fsync/replace outcomes.

## Task 7: Package surface and precise security documentation

**Files:** version files, README/SECURITY, release.py,
tests/test_release.py, tests/test_cli.py.

- [ ] RED test: `_allowed` accepts exactly
  `docs/authority-store-specification.md` and `docs/authority-store-plan.md`;
  `docs/authority-store-private.md` remains rejected. Add ONLY those two names
  to DOC_FILES; do not broaden to all docs or rename existing locked files.
  Add the same exact two document names to MANIFEST.in for source distributions.
- [ ] RED assertions for version 0.1.0a4; modify only version declarations and
  README's wheel example. Retain every earlier CLI command and authority demo.
- [ ] Document new pure schema-2 APIs and explicit fixture-store limitations;
  distinguish current checkpoint authentication from integrity/local durability,
  renewal from TTL retrofit, revocation from stopped-process facts, and new
  store from unchanged legacy StateStore. Update SECURITY's read-only limits
  with separate schema-1 and schema-2 sections; do not claim no issuer-like
  proposal API exists after this addition, or that any real issuer is deployed.
- [ ] State no command execution, network, real issue/revoke CLI, recovery exit,
  production adoption, migration or publication. No real roots/ids appear in
  docs; caller chooses explicit protected local fixture paths in their code.
- [ ] Run full default suite and `PYTHONPATH=src python3 -m trasporto --json authority-demo`.
  Verify existing demo false flags and output are unchanged.
- [ ] Stage exact changed files; run `PYTHONPATH=src python3 -m trasporto check-release --repository <absolute-candidate-root> --json`
  against tracked final candidate. Confirm only precise reviewed public members.
  A spec-only commit before this task is intentionally not check-release eligible
  because its new doc names are not yet in the locked old allowlist; do not
  modify that allowlist during specification merely to get a green scanner.
- [ ] Inspect candidate diff, generic author metadata and privacy patterns; commit
  clean implementation candidate. No remote/push/upload or private pin update.

## Task 8: Exact-candidate reviews and parent release handoff

- [ ] Record clean git SHA and test counts, default external skip names, focused
  matrix case counts, crash labels/ordinals and filesystem/platform limits.
- [ ] Request specification compliance review on that exact SHA first. Review
  checks every section of the spec and all R13/R15/R17 contracts; rework any gap,
  rerun affected tests, commit and bind the next review to the new exact SHA.
- [ ] After specification PASS, request independent quality/security review of
  the same candidate. No parallel candidate edits during a review. Fix findings
  in the same owner, rerun meaningful checks and update exact candidate SHA.
- [ ] Producer returns clean SHA, source-file digests, test evidence, limitations
  and explicit no-live-mutation statement to parent. No new user gate is added
  for this already-authorized engineering handoff.
- [ ] Parent builds wheel/sdist from the reviewed clean source using already
  available trusted build tooling and a fresh explicit output directory; no
  installation or download is implied by a build command. Build command shape:
  `python3 -m build --wheel --sdist --outdir <fresh-output> <candidate-root>`.
- [ ] Parent checks archive members, exact source parity and hashes, heuristic
  private data scan plus independent manual privacy/license review. No generated
  store/receipt/fixture database, private profile, cache, history or environment
  may enter source distribution. Scanner success is not exhaustive proof.
- [ ] Parent creates a fresh isolated environment OUTSIDE checkout, installs
  exact wheel with `python3 -m pip install --no-deps <exact-wheel>`, and runs
  `python3 -I -m trasporto --json authority-demo` plus installed tests with no
  PYTHONPATH/editable/source fallback. Verify metadata version, module origin
  outside checkout and bytes matching wheel members before trusting test output.
- [ ] Parent runs actual external-dependency regressions using explicitly selected
  trusted local binaries and generated roots; report actual counts separately
  from default skips. Do not invoke a live service or production archive.
- [ ] Parent records release/adoption evidence in its own authorized private
  control plane. This plan does not change the private pin or imply its acceptance;
  production_adoption_ready remains false and S03/S04+/S07 boundaries remain.

## Exit checklist and coverage map

- [ ] Spec §2–3 -> Task 1: exact evidence shapes/types/digests/required sets,
  producers, aware intervals and all writer categories.
- [ ] Spec §4–5 -> Tasks 2–3: immutable operations, phase routes, exact current
  checkpoints, strict schema dispatch, complete permits, explicit renew/revoke,
  pure proposal trust boundary, no circular digest, no recovery invention.
- [ ] Spec §6–7 -> Tasks 4–5: safe explicit roots, regular-singlelink bounded I/O,
  stable nonblocking lock, full marker/chain/receipt validation, CAS and replay
  after later heads without rewritten history.
- [ ] Spec §8 -> Task 6: unique marker replacement, immutable publication order,
  every boundary crash, typed durability/ACK distinction and scoped cleanup.
- [ ] Spec §1/9 -> Tasks 7–8: 141 prior regressions retained, exact allowlist,
  future version, clean reviews and installed-wheel verification, no production.

Exit requires no failing regression, no unexplained new skip, no untested
persistence label, no accepted false-evidence/old-permit/forged-summary path,
one concurrent CAS winner, exact original receipt on committed replay, and
explicit remaining limitations. Store implementation completeness must not be
confused with authenticated control-channel/real guard/operational recovery.
