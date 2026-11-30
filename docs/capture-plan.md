# S04 Capture and Coverage Implementation Plan

> Tests-first implementation/review checklist for the generic S04 slice. This document grants no production, service, target or publication authority. Process evidence and generated data remain outside public source.

**Goal:** Produce an exact Packet-bound immutable source capture-set with native per-DB authority, official archive audit provenance, deterministic nonDB semantics and full source coverage, without production or service actions.

**Architecture:** Keep the accepted package kernel and schema1 behavior. Add strict profile2/inventory2, pure coverage, a bounded capture orchestrator and two fixed operator-owned backends. Reuse existing path/digest/process/publication primitives, and hand prepared immutable bytes to the existing Controller commit contract; no new HEAD or daemon.

**Tech Stack:** Python standard library, existing unittest suite, exact supported OpenClaw CLI, Python sqlite3/SQLite Online Backup API for the narrow quarantine schema2 case. No installed dependency or provider framework is introduced.

---

## Admission and evidence

The producer candidate is additive to the existing S03 contract. Independent specification review, independent quality/security review and installed-distribution acceptance remain separate checkpoints. Official CLI capability observations are inputs; new-package version9 compatibility requires its own generated installed integration. Legacy profile/lab version9 remains unsupported.

- [ ] Verify the current accepted baseline, clean implementation worktree ownership and no shared-write collision. Read only the actual accepted S03 API at that time; do not invent imports based on a moving candidate. Preserve current main checkout unchanged.
- [ ] Fresh-read applicable live write gate and use the existing Project/Controller contract. Prepare a new private evidence directory with `progress.json`; retain every RED/GREEN log, exact command/tool/module hash, candidate SHA and final receipt. Never track raw fixture DBs, archives, official outputs, executable paths, host facts or keys in public Git.
- [ ] Each task observes an intended unittest **FAIL**, implements the smallest behavior, observes GREEN, then commits that bounded source/test change. Import absence should be converted into `self.fail('missing S04 API')`, not misreported as a meaningful runtime failure. Do not prewrite implementation from this plan before RED.
- [ ] A task's public test code uses `TemporaryDirectory` and synthetic identities. Logs live outside public Git. Do not run real input capture, network, package install, service/agent/channel/cron actions or source repair.

## File ownership map

Create `src/trasporto/capture.py` (strict schemas, plan/verify, ordered capture, prepared set), `coverage.py` (pure exact-set joins), `capture_backends.py` (fixed official bounded backend and safe nonDB derivation support), `quarantine.py` (one known SQLite-native type, not a framework). Add `tests/test_capture.py`, `test_coverage.py`, `test_capture_backends.py`, `test_quarantine.py`, opt-in `test_capture_real.py`, and generic `capture_fixtures.py`/`capture_worker.py` test support if genuinely shared. No internal OpenClaw initializer is a production dependency.

Modify `profiles.py`/`inventory.py` only with explicit schema dispatch/additive schema2 functions, `openclaw.py` only additive plan-only native command vocabulary, and `release.py`/MANIFEST/README/SECURITY plus exact capture docs/schema allowlists at completion. Leave `lab.VERSION`, schema1 `SUPPORTED_VERSION` and old `command_plan` behavior intact. S05 owns `layers.py/restore.py/git_restore.py` and actual layered restore/projection orchestration; do not start those modules to hide S04 omissions. Avoid refactoring unrelated accepted modules.

## Reusable test conventions

All pure tests obtain input dictionaries matching the staged exact schemas. `capture_fixtures.py` should expose only `inputs(root, release='2026.10.5', agents=1)` returning `(profile, inventory, capabilities, policy)` and `layers_for(inventory)` returning strict generated layer documents. It creates a temporary Packet and source files under `root`, computes real file hashes, canonical document digests and protected paths, and supplies test-only capability receipts plainly labelled synthetic. It never claims those doubles are official native integration. Vary agents and logical roots; do not encode historical counts.

Useful complete assertion pattern, repeated per missing API until implemented:

```python
import copy
import unittest
from trasporto.integrity import SafeError, digest

class PlanBinding(unittest.TestCase):
    def test_unknown_binding_field_refused(self):
        try:
            from trasporto.capture import plan_capture
        except ModuleNotFoundError:
            self.fail('missing S04 API')
        from capture_fixtures import inputs
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            profile, inventory, caps, policy = inputs(Path(directory).resolve())
            bad = copy.deepcopy(inventory)
            bad['binding']['unexpected'] = 'value'
            with self.assertRaises(SafeError):
                plan_capture(profile, bad, capabilities=caps, policy=policy)
```

The fixture helper's output shape is defined by `capture-specification.md` and `schemas/`, not arbitrary mock flags. Create the helper alongside its first consumer test; do not create a test-only alternate kernel.

## Task 1 — Freeze schemas, digest DAG and legacy dispatch

**Files:** `capture.py`, `profiles.py`; `tests/test_capture.py`, `test_profiles.py`; generic capture docs and the exact schema JSON set.

- [ ] Write `test_unknown_binding_field_refused`, `test_no_boolean_integer_coercion`, `test_plan_digest_is_canonical_document_not_file_hash`, `test_native_verification_cannot_contain_generation_or_capture_set_hash`, and `test_schema1_exact_version_behavior_unchanged`.
- [ ] Run `PYTHONPATH=src python3 -m unittest discover -s tests -p test_capture.py -v`; retain the feature-absence/strict-field assertion failure. Run old `test_profiles.py` as baseline, not as new-feature evidence.
- [ ] Implement strict shape/type/bounds dispatch using existing `fields/identifier/relative/digest`; pure validators reject unknown fields, duplicate parsed JSON keys, bool-as-int, nonfinite values and selfhash/forward-parent fields. All file SHA256 values cover exact bytes; canonical document digests have a distinct domain. Do not add a selfhash field to any new serialized object.
- [ ] Add profile2 dispatch without touching schema1 constant; source roots are machine-local, foreign target root digest is not locally resolved. Exact source/target release mismatch refuses in both directions. Version9 remains unaccepted without the separate profile2 package compatibility evidence.
- [ ] GREEN `test_capture.py` and `test_profiles.py`; commit only these contracts/tests and staged public-safe docs/schema changes. Record draft schema hashes.

Required digest mutation assertions include swapping artifact bytes after verification, verification's artifact parent, generation's verify hash, capture-set's generation/layer parent, and same generation ID with altered digest. The serialization order is artifact -> verification -> generation -> layer/coverage -> capture-set -> outer commit; the coverage report cannot embed capture-set's final hash.

## Task 2 — Bounded source inventory v2

**Files:** `inventory.py`; `tests/test_inventory.py`, `test_capture.py`.

- [ ] Write tests for deterministic leaves/empty directories/modes, configurable roots and agents counts `(1,2,4)`, hardlinks, ancestor symlinks, child mounts, root aliases, case/Unicode collision, unknown lookup, entry/depth/size/deadline bounds, and SQLite header under a nonstandard extension.
- [ ] RED `PYTHONPATH=src python3 -m unittest discover -s tests -p test_inventory.py -v` for the new schema2 path.
- [ ] Implement separate bounded schema2 traversal: no symlink following, no DB live-file copy, no credentials dump, no unbounded recursion. Bind each known DB to Controller root/path/physical-identity/type/schema receipt and reject unknown SQLite before capture. Preserve existing `inventory(profile_schema1)` output unchanged.
- [ ] For declared external links, record bounded policy/evidence metadata only; unsupported link shapes block, not recurse. Recheck physical identities at read/publication boundaries and preserve exact source spelling/content.
- [ ] GREEN new tests and legacy inventory suite; commit.

Concrete negative test:

```python
def test_sqlite_header_cannot_hide_as_text(self):
    import sqlite3
    from contextlib import closing
    from trasporto.inventory import inventory
    path = self.root / 'source-state' / 'unclassified.txt'
    with closing(sqlite3.connect(path)) as database:
        database.execute('create table sample(value text)')
        database.commit()
    profile, _, _, _ = inputs(self.root, agents=1)
    with self.assertRaisesRegex(SafeError, 'unknown-database'):
        inventory(profile)
```

Here `self.root` comes from the existing `Fixture`; the new inventory API dispatches on profile2. This is unknown-type rejection, not an owned native DB proof.

## Task 3 — Pure unique-authority and coverage joins

**Files:** `coverage.py`; `tests/test_coverage.py`.

- [ ] Write exact-union success for variable inventory sizes, and one failure each for missing required key, extra unknown DB, duplicate DB ID/physical source, duplicate leaf base, archive DB as runtime authority, DB Delta overlay, wrong Delta base/order, portable alias and contradictory directory metadata.
- [ ] RED `PYTHONPATH=src python3 -m unittest discover -s tests -p test_coverage.py -v`.
- [ ] Implement only `reconcile_layers(inventory,layers,*,policy)` and strict record helpers. Use sets/maps keyed by logical root+safe path and DB identity; never count historical constants. Archive DB duplicates are explicit exclusions; declared S05-deferred resources are accounted source disposition, not restored content.
- [ ] Include separate `source_coverage_complete` and `restore_coverage_complete`; deferred Git/external work means the second remains false. Reject a caller changing report scope to mask missing restore content.
- [ ] GREEN coverage suite; commit.

```python
def test_archive_database_cannot_be_second_base(self):
    from trasporto.coverage import reconcile_layers
    profile, inventory, caps, policy = inputs(self.root, agents=2)
    layers = layers_for(inventory)
    database_entry = next(e for layer in layers for e in layer['entries']
                          if e['database_id'] is not None)
    duplicate = copy.deepcopy(database_entry)
    duplicate['authority'] = 'archive-derived-non-db'
    layers[-1]['entries'].append(duplicate)
    with self.assertRaisesRegex(SafeError, 'coverage-conflict'):
        reconcile_layers(inventory, layers, policy=policy)
```

Fixture layers contain distinct native/nonDB layers; recompute unrelated layer hashes if the validator correctly catches an earlier hash mismatch, so the regression actually reaches the unique-authority condition.

## Task 4 — Additive official native command plans

**Files:** `openclaw.py`; `tests/test_openclaw.py`, `test_capture_backends.py`.

- [ ] Write exact argv tests for global/agent create, native verify with private scratch, native fresh restore, archive create/verify/audit restore; reject missing agent, both/neither selectors, unknown flags/actions, implicit executable/profile and overlap/existing targets.
- [ ] RED only the new command-plan test cases. Old `command_plan` tests must continue proving no process invocation.
- [ ] Add a new strict action planner (separate method from schema1 `command_plan`) accepting explicit runtime/launcher/profile/environment context from the constructed backend. Fixed allowed actions only; no generic arbitrary argument list, service command or `--exclude-db` fiction. Query current exact help during private integration, not by guessing flags.
- [ ] GREEN exact argv and old plan-only regressions; commit.

## Task 5 — Official bounded backend and native independent verification

**Files:** `capture_backends.py`; `tests/test_capture_backends.py`, `capture_worker.py`.

- [ ] Write generated fake-executable process tests for action allowlist, environment noninheritance, runtime/executable hash mismatch, wrong official role/agent/schema, malformed native manifest, artifact bytes/size/hash mismatch, successful exit without independent verify, deadline/output overflow and descendant-pipe hang.
- [ ] RED `PYTHONPATH=src python3 -m unittest discover -s tests -p test_capture_backends.py -v`.
- [ ] Implement `OfficialCaptureBackend` with fixed methods from the specification, reuse bounded `_run/_metadata` where suitable. Record create then independent native verify, source/capture intervals, original provider manifest and stable artifact file identity. Read `artifact.sizeBytes`, never invent `artifact.bytes`.
- [ ] Keep original snapshot directory/manifest immutable; wrapper verification record references artifact+provider manifest but no future generation hash. Confirm Controller expected owner/DB source maps exactly to official response. Backend content probes are trusted first-party IDs, not manifest SQL strings.
- [ ] GREEN process/unit suite; commit. These doubles prove refusal logic, not official native acceptance.

## Task 6 — Packet-bound plan, generation assembly and stale-head denial

**Files:** `capture.py`; `tests/test_capture.py`.

- [ ] Write blocker-prevents-I/O tests, changed trusted-plan digest, Packet canonical path/hash mutation, old monthly namespace, stale checkpoint/epoch/freeze/provenance, duplicate/missing native entry, wrong provider capability and one-DB replacement/mixed-generation refusal.
- [ ] RED capture suite.
- [ ] Implement `plan_capture`: validate profile2, inventory, receipt allowlists and finite policy, assign required DBs/actions, return plan with explicit blockers. No default real execution; operator-source scope requires Controller authorization contract in addition to document shape.
- [ ] Implement `capture_layers` in ordered phases: trusted plan check -> fresh current-checkpoint callback -> whole-output preflight -> every native capture and independent verify -> immutable generation -> remaining archive/derive/coverage phases -> fresh current check -> durable prepared capture-set. No alternative HEAD. Do not create output if plan blocked.
- [ ] Produce native-generation only after all expected native verifications exist; journal partial subjects privately. Any freeze/tail disallowed drift invalidates whole set; do not retry a single DB into the existing generation.
- [ ] GREEN; commit. Add a recording backend test proving no create call occurs on invalid plan:

```python
def test_blocked_plan_never_calls_backend(self):
    from trasporto.capture import plan_capture, capture_layers
    profile, inventory, caps, policy = inputs(self.root)
    caps[0]['status'] = 'observed-only'
    plan = plan_capture(profile, inventory, capabilities=caps, policy=policy)
    self.assertIn('capability-unaccepted', plan['blockers'])
    class ForbiddenBackend:
        def __getattribute__(self, name):
            raise AssertionError('blocked plan invoked backend')
    with self.assertRaises(SafeError):
        capture_layers(plan, trusted_plan_digest=digest(plan),
                       backends={'official-openclaw-v1': ForbiddenBackend()})
    self.assertFalse((self.root / 'capture-output').exists())
```

## Task 7 — Official audit restore and nonDB semantic derivation

**Files:** `capture_backends.py`, `capture.py`; backend/capture/coverage tests.

- [ ] Write tests for explicit assets mapping, agent roots covered by state, more/fewer/nested declared assets, outside source/target mapping, missing original manifest, changed archive hash, materialized unknown DB, missing required nonDB leaf, links/alias/cross-root escape, payload path swap and cleanup uncertainty.
- [ ] RED relevant tests; fake official output is only unit input, labelled as such.
- [ ] Independently verify then official-restore exact archive into new audit tree. Enumerate materialized payload leaves under explicit manifest assets; do not parse official tar with the synthetic extractor, invent original tar entries from parent directories or rewrite official archive.
- [ ] Reconcile all DB/source keys first. Emit versioned semantic layer plus independently hashed file payloads; exclude DB/WAL/SHM/journal/locks and explicit policy-owned Git/rebuild/reauth/discard/external content. Preserve exact provenance/modes/link payloads as permitted; unsupported required link semantics fail.
- [ ] Bind layer entries to raw archive/gen parents, close/hash/fsync outputs and retain original archive byte identity. Reconcile full source coverage; do not falsely claim S05 restore-complete.
- [ ] GREEN; commit.

## Task 8 — Quarantine-only SQLite-native capture/verify/raw restore

**Files:** `quarantine.py`; `tests/test_quarantine.py` and a worker-only test helper.

- [ ] Write schema2 generated-fixture tests preserving both tables, all columns, NULL/empty/non-ASCII/long reasons, historical missing paths, nonempty generation text and clean_close values. No schema_meta is forged. Add bad type/version/owner path/extra table-column-trigger-index, corrupt SQLite, unknown store, hardlink and source identity mutation refusals.
- [ ] RED `PYTHONPATH=src python3 -m unittest discover -s tests -p test_quarantine.py -v`.
- [ ] Implement the narrow exact schema contract and typed canonical row digest; explicit read-only URI/query_only/BEGIN pins the same source view for schema/full rows/integrity/FK/backup. Do not open rows' referenced DB paths. No source SQL writes/DDL/repair/persistent journal-mode pragma/checkpoint/chmod/sidecar creation or deletion; connection-local query_only and read-only inspection pragmas are permitted. DELETE is initially accepted only after its complete platform tests.
- [ ] Implement target-exclusive native backup, finite progress/pages/work/busy/timeout/rows/bytes/scratch handling, own worker watchdog, closed connection cleanup, independent snapshot verify and fresh engine raw restore. Raw artifact/raw restore preserve both tables. Never use live file/WAL copy or immutable source URI.
- [ ] Add synchronized concurrent WAL commit and busy/locked/incomplete backup tests using a separate fixture writer process. The pinned source view and artifact rows must agree; a new reader sees post-view commit without asserting source file hash stable. WAL remains capability-blocked if no-sidecar-write contract cannot be demonstrated.
- [ ] Inject timeout, corruption, fsync/no-clobber failure, unknown cleanup and source replacement; no success/unsafe deletion. GREEN all narrow-provider tests; commit. This is still no real-source admission.

## Task 9 — Durability, digest parentage and commit handoff

**Files:** `capture.py`, backend publication helpers; capture/backend/quarantine tests.

- [ ] Write fault injection at file fsync, child manifest fsync, directory fsync, publication, final current-checkpoint read and Controller commit boundary. Test same-ID/different-bytes, wrong parent and attempted hash-cycle fields separately.
- [ ] RED focused cases.
- [ ] Reuse no-replace primitive and owned FD/parent identity discipline; explicitly add missing directory fsync and required same-volume checks. No unsupported durability warning can become success. No override of `AuthorityStore` marker semantics.
- [ ] Return durable prepared manifest and its file SHA; no selfhash/automatic current selection. In a temporary store, test outer Controller handoff through the accepted S03/store bridge; changed expected head denies promotion, orphan bytes remain unselected. Current exact S03 signature is read at admission, not assumed here.
- [ ] Verify committed/unacknowledged outcome is preserved if delivery fails after Controller commit; never automatically replay into a new generation. GREEN; commit.

## Task 10 — Raw/projection/target-proof cross-slice closure

**Files:** S04 strict schema validators/tests; S05 projection orchestration remains its own admitted work.

- [ ] In S04 tests, raw native/capture-set with `operational_ready=true` or altered state must refuse. Projection schema requires exact raw parent/transform/cache-change/unchanged-decision digests and disallows embedded future target-proof hash.
- [ ] Build synthetic projection/target-proof records as data, test parent/Packet/digest mismatch, nonempty cache_after, changed decision rows, cross-host same path/dev/ino/version/clean_close collision, missing target proof, wrong target identity/formal-roots/actual file identity, stale proof and unresolved decisions. These are contract tests, not a claim that a runtime projection exists.
- [ ] Implement only necessary pure data joins for S04/S05 handoff; no ready=true path from raw capture. Independent target proofs are externally trusted observations, not self-authorizing bool fields.
- [ ] S05's next plan must implement the fresh target-only cache-clearing transaction plus independent schema/all-row readback and separately bound target-health proof; S06/S07 must reverify after final-root materialization changes physical identity. Mark these matrix rows deferred to their owning slice and never count them as S04 implemented features.
- [ ] GREEN S04 denials/data validators; commit. Keep all output activation flags false and writers empty.

## Task 11 — Actual generated dependency integration and explicit version9 dispatch

**Files:** `tests/test_capture_real.py`, isolated generic test support; profile2 compatibility dispatch only after observations.

- [ ] Generate genuine official global20/agent25 fixtures privately for each exact release with version-bound official fixture initialization or exact observed official schema. Internal initializer use remains lab-only. Do not substitute the old closed arbitrary `fixture_records` DB as native owner proof. Generate quarantine schema2 from its reviewed contract; retain all raw fixtures privately.
- [ ] Record RED for required native composition acceptance before running the implemented provider path, then run actual capture/independent verify/fresh raw restore/official audit/nonDB composition against generated homes. Use explicit existing dependency variables `TRASPORTO_TEST_OPENCLAW`, `TRASPORTO_TEST_NODE`, `TRASPORTO_TEST_AGE`, `TRASPORTO_TEST_AGE_KEYGEN`; no ambient executable lookup.
- [ ] Version5: run the new integration suite and existing full suite with compatible explicit dependencies. Version9: run **only** the new capture integration against the version9 launcher; do not run the legacy version5-only lab with9 and call its refusal a compatibility fix. Keep schema1/legacy-lab version9 refusal tests intact.
- [ ] Full package-level profile2 version9 compatibility requires installed candidate-wheel origin/hash and this candidate's tests, not prior CLI receipts. Write an explicit profile2 exact-version dispatch change only with a bound acceptance receipt, and test source/target5/9 mismatch in both directions and unknown patch/version refusal.
- [ ] Quarantine per-version integration receipt separately proves raw all-row preservation, source no-write/corrupt-path nonopen, DELETE platform path/durability/cleanup, independently verified fresh restore; WAL only if fully demonstrated. Small engine probes do not count. Unexpected skips or missing dependencies block the corresponding acceptance, not the whole already-supported independent subset.
- [ ] Exact commands (worktree root, explicit chosen interpreter):

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -p test_capture_real.py -v
PYTHONPATH=src python3 -m unittest discover -s tests -p test_quarantine.py -v
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The final command uses version5-compatible existing dependencies. Run version9 capture_real separately after switching only the operator-provided fixture dependency variables; record exact environment privately. Do not silently mutate production installation or profile defaults.

## Task 12 — Candidate review, distribution and scope reconciliation

**Files:** generic `docs/capture-specification.md`, `docs/capture-plan.md`, exact `docs/schemas/*.schema.json` list, `release.py`, MANIFEST, README/SECURITY and tests.

- [ ] RED a release-allowlist test proving the reviewed capture docs/schema filenames are currently refused; allow only those exact new files, never all JSON or arbitrary docs. Check docs have no private paths, names, host IDs, executable receipts, fixture bytes or credential patterns.
- [ ] GREEN new release test, focused S04 suites then one full justified suite. Do not repeatedly broaden tests after unchanged green results.
- [ ] Freeze clean exact candidate; specification review first, then separate fresh quality/security review. Any source/schema/test fix invalidates affected candidate bindings. Producer result is not independent PASS.
- [ ] Build wheel/sdist from a fresh export without modifying reviewed source; install exact artifacts in isolated consumer environment with source imports disabled. Re-run installed-origin/version/hash checks and generated integration there. Build tools/dependencies are separately prepared under existing authorization, never globally installed by this plan.
- [ ] Reconcile R04/R05/R06 as source-capture acceptance only, actual dependency counts and unsupported subsets; S05 Git/restore/transport and S06 materialization/environment obligations remain separately incomplete. No public push/upload or production adoption action is implicit.
- [ ] Persist final receipt before terminal handoff with candidate SHA, specification/schema/report digests, RED/GREEN paths, total/pass/fail/skip split, version5/version9/provider scope, source production unchanged, `activation_allowed=false,writers_started=[]` and one next slice. Only then apply Controller-approved integration.

Exact reviewed schema publication paths (only after candidate review):

- `docs/schemas/capture-common.schema.json`
- `docs/schemas/capture-profile.schema.json`
- `docs/schemas/capture-policy.schema.json`
- `docs/schemas/capture-plan.schema.json`
- `docs/schemas/source-inventory.schema.json`
- `docs/schemas/native-verification.schema.json`
- `docs/schemas/native-generation.schema.json`
- `docs/schemas/layer-manifest.schema.json`
- `docs/schemas/capture-set.schema.json`
- `docs/schemas/coverage-report.schema.json`
- `docs/schemas/quarantine-projection.schema.json`
- `docs/schemas/quarantine-projection-verification.schema.json`
- `docs/schemas/quarantine-target-proof.schema.json`

## Self-review checklist for the implementation owner

- [ ] Exact schema fields and all cross-document joins match this specification; every callable name above is defined here or in the accepted baseline, and no guessed S03 import is committed.
- [ ] Artifact/verify/generation/capture-set/commit hashing is a DAG; projection verify/receipt/target proof is a DAG.
- [ ] Unknown DB, required omissions, aliases, archive DB second authority, Delta DB overlay and mixed generations all have independent negative tests.
- [ ] Source freeze audit-write exceptions are explicit and bounded, not inferred from a successful prior run.
- [ ] Every execution path constructs environment, checks current authority before I/O/commit and has bounded timeout/output/cleanup.
- [ ] Source quarantine rows are never cleared, referenced DBs never opened, raw cache never reused, projection does not imply readiness, final-root identity changes require new proof.
- [ ] Legacy5 behavior and plan-only APIs remain unchanged; new9 compatibility and narrow-provider scope have separate current receipts.
- [ ] Staged schema structural checks and engine experiments are never reported as implementation or provider integration tests.
