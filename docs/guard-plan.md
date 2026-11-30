# Current-checkpoint and Shadow-Guard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use executing-plans for inline
> task-by-task work, or subagent-driven-development only where delegation is
> explicitly authorized. Perform specification review before quality/security
> review against the same clean candidate. Do not introduce a repeated user gate.

**Goal:** Implement the bounded S03 pure operator/guard contract and generated
endpoint/channel/probe-to-pinned-wheel shadow path, with no live launch authority.

**Architecture:** Reuse the schema-2 authority/evidence kernel. Add one current
local-store read using existing locked load/durability logic; a public pure
operator module binds raw plans, request freshness and measured inputs. Thin
private fixture adapters own provenance and route raw documents into that module;
operational transport, probing and process execution remain unavailable.

**Tech Stack:** Python 3.11+, standard library, unittest, existing canonical JSON,
SHA-256, explicit datetimes, POSIX store primitives, generated plist/filesystem
fixtures and an isolated installed wheel. No new runtime dependency.

---

## Preconditions and phase boundary

Normative contract: `docs/guard-specification.md`, sections 1–8. Its exact fields,
time rules, algorithms and unavailable operational backends are implementation
decisions. This specification commit changes only that file and this plan.
It changes no source, tests, package version, release allowlist, consumer, pin or
production state. Stop after the clean documentation commit and return its exact
SHA and both document hashes to the parent controller. Implementation begins on
the parent's follow-up after its dependency candidate verification; this is an
engineering dependency checkpoint, not a new user confirmation gate.

At implementation entry, verify allowed write scope, clean isolated worktree,
current applicable state gate and exact accepted schema-2 dependency candidate.
Record the baseline full/default suite and separately installed real-dependency
results; never turn opt-in skips into passes. Use synthetic ephemeral roots only.
No network/SSH, other agents, real host probe, credential, live authority, service
install/start/stop/restart, publication or production-adoption action is permitted.
Use generic contributor author/committer metadata for public commits. Keep raw
failures and private paths out of public history and distribution artifacts.

The S03 package target is the next prerelease `0.1.0a5`; version/packaging changes
occur only in the implementation's packaging task, never in this spec commit.
Do not advance the stable deployment dependency lock or adoption receipt. A
fresh explicit candidate-wheel lock in generated test state exercises the consumer;
complete stable pin adoption remains later integration work.

Existing profile/lab version allowlists are unchanged. The guard's independently
selected capability digest binds one exact verified official version/help/tool
format. Unknown/unverified versions fail closed. Checking newer CLI help does
not establish broader capture/restore/profile compatibility; that work belongs
to later capture/environment slices, not a silent S03 relaxation.

## File map

Paths marked **public** are relative to the package repository. Paths marked
**deployment** are relative to a separate private consumer repository; no local
root, account, host, store path or deployment identity enters public files.

| Boundary / file | Change and responsibility |
| --- | --- |
| public `src/trasporto/operator.py` | new pure schemas, plan/request/control/observation checks, shared raw guard evaluation |
| public `src/trasporto/authority_store.py` | additive `read_current()` only; factor shared read internals without changing `read(trusted_checkpoint)` |
| public `tests/operator_fixtures.py` | generic deterministic raw schema-2 guard inputs; reuse `authority_store_fixtures.py`, never ship a production backend |
| public `tests/test_operator.py` | pure positive/raw-recomputation, binding/time/boundary/injected-summary failures and no-I/O tests |
| public `tests/test_authority_store.py` | focused current-read, locked consistency, typed failure and existing-read compatibility tests |
| deployment `adapters/__init__.py` | package marker only |
| deployment `adapters/control_channel.py` | generated-store endpoint, one-use fixture channel/handle, explicitly unavailable operational channel |
| deployment `adapters/host_probe.py` | bounded fixture measurements and origin-bound handle; unavailable operational Darwin backend |
| deployment `adapters/launch_request.py` | operator-owned challenge/outstanding slot, pure mapping, fixture shadow coordinator; never execution |
| deployment `tests/guard_fixtures.py` | generated temp store, files, plist, fake clocks/channels/probes and candidate lock builders |
| deployment `tests/test_control_channel.py` | request-bound endpoint/receipt/current-head/provenance/offline denial tests |
| deployment `tests/test_host_probe.py` | identity/tool/service/writer measurement and drift/bounds tests |
| deployment `tests/test_launch_request.py` | installed raw public evaluation, challenge/handle consumption and zero-side-effect tests |
| deployment `consumer.py`, `test_consumer.py` | additive installed `guard-shadow-check`; retain existing read-only actions and pin verification |
| public `pyproject.toml`, `src/trasporto/__init__.py` | implementation-only prerelease version consistency |
| public `src/trasporto/release.py`, `MANIFEST.in` | add exactly the two reviewed guard documents to existing explicit source/doc allowlists |
| public `tests/test_release.py`, `tests/test_cli.py` | reviewed doc inclusion/version assertions only; no operational CLI command |
| public `README.md`, `SECURITY.md` | bounded synthetic capability, explicit operational/compatibility gaps |

Do not alter authority schema-1 or schema-2 document fields, reducers, event
routes, permit expiry semantics, legacy lifecycle APIs, accepted demos or existing
CLI behavior. Reusing/factoring private validators requires regression evidence,
not new private kernel code. No new daemon, framework, signing service, public
adapter registry or generic process runner.

## Exact callable interfaces

The public pure signatures are:

```python
make_operator_plan(inputs, *, capabilities, policy)
verify_operator_plan(plan, *, trusted_plan_digest)
make_guard_request(plan, *, trusted_plan_digest, challenge, requested_at, expires_at)
verify_control_record(record, *, request, plan, trusted_plan_digest, now)
evaluate_guard(registry, permit, request, control_record, observation, *,
               plan, trusted_plan_digest, permit_policy, now)
```

`verify_operator_plan` returns exactly the recomputed raw plan, a fresh builtin
copy; the others return the raw/report objects defined by the specification.
Never pass a report back in place of registry, permit, request or observation.
All pure refusal paths raise existing `SafeError` with fixed non-sensitive text.
Keep function-local buffers bounded before serialization or hashing.

`AuthorityStore.read_current()` has no caller checkpoint and no trust arguments.
It returns the exact extended local read object in spec 5.1; the original read
interface/output semantics remain unchanged. Existing typed `StoreError` classes
and unknown/durability outcomes apply. It never calls initialize/commit/repair.

Private signatures and ownership are concrete:

```python
# control_channel.py; endpoint has no network listener or background task
serve_current(request, *, plan, trusted_plan_digest, store,
              endpoint_identity, wall_clock)
FixtureControlChannel(endpoint, *, endpoint_identity, deadline_seconds,
                      wall_clock, monotonic_clock)
FixtureControlChannel.fetch_current(request, *, plan, trusted_plan_digest)
FixtureControlChannel.consume(result, *, request)
OpenSSHControlChannel.fetch_current(request, *, plan, trusted_plan_digest)

# host_probe.py
FixtureHostProbe(root, *, backend, deadline_seconds, wall_clock, monotonic_clock)
FixtureHostProbe.observe(request, *, plan, trusted_plan_digest)
FixtureHostProbe.consume(result, *, request)
DarwinHostProbe.observe(request, *, plan, trusted_plan_digest)

# launch_request.py
ShadowOperator(*, channel, probe, random_bytes, wall_clock)
ShadowOperator.make_request(plan, *, trusted_plan_digest, expires_at)
ShadowOperator.shadow_guard(modules, *, plan, trusted_plan_digest, permit_policy,
                           expires_at, now)
```

`consume` verifies the exact concrete handle, issuing-instance token, outstanding
request digest/challenge and unused status; marks consumed before returning raw
builtin copies. It has no deserialize/from-dict route. `ShadowOperator` obtains
one request, fetches and consumes its own channel/probe handles, checks provenance,
then calls `modules['operator'].evaluate_guard` with raw data. In `finally` it
invalidates the challenge and any issued handles, whether validation succeeded,
timed out or raised. `random_bytes` must be the operator's configured
`secrets.token_bytes` in a future operational context; tests inject deterministic
32 bytes only inside fixture mode. Callers cannot supply their own request or
handle to `shadow_guard`. Each operator instance is one-shot and becomes terminal after success/failure;
a second request refuses. A new attempt needs a new instance and fresh CSPRNG
bytes, never caller-supplied nonce JSON or an unbounded replay database.

`OpenSSHControlChannel` and `DarwinHostProbe` accept no enable/bypass flag and
raise a fixed `OperationalBackendUnavailable` before any process/socket/host
access. Neither class is selected from incoming JSON. Fixture code never imports
an SSH client, contacts a session, launches a service or claims authentication.
The controller's configured store/identity and endpoint are separate constructor
state; no request may select those resources.

## Task 1: Characterize the a4 read contract, then add current local read

**Files:** public `src/trasporto/authority_store.py`,
`tests/test_authority_store.py`. **Contract:** spec 5.1.

- [ ] Add failing tests beside existing `StoreTests` using its `initialized()`
  helper and independently built `checkpoint()` fixture:

  ```python
  def test_current_read_is_local_and_preserves_anchored_read(self):
      store, steps, _, _ = self.initialized('PERMIT_ISSUED')
      expected = steps[-1]['registry']
      current = store.read_current()
      self.assertEqual(current['registry'], expected)
      self.assertEqual(current['checkpoint'], checkpoint(expected))
      self.assertIs(current['current_snapshot_trusted'], False)
      anchored = store.read(trusted_checkpoint=checkpoint(expected))
      for key in anchored:
          self.assertEqual(current[key], anchored[key])
      with self.assertRaises(SafeError):
          store.read(trusted_checkpoint=dict(checkpoint(expected), head_hash='f'*64))
  ```

- [ ] Run the focused test before implementation:
  `PYTHONPATH=src python3 -m unittest discover -s tests -p test_authority_store.py -v`.
  Expected RED: absent `read_current`, while the existing anchored read tests pass.
- [ ] Factor the existing read's internal locked load/barrier/identity/return logic
  into one private helper, preserving its exception mapping. Both public readers
  enter that helper; current read derives the five-field checkpoint from the raw
  already replayed registry only after successful durability/identity checks.
  Use this complete algorithm, without adapter access to store internals:

  ```text
  acquire existing _session lock; set outcome unknown
  loaded = existing _load(root)
  if anchored: require existing _checkpoint(loaded.registry, supplied_checkpoint)
  loaded = existing _barrier(root, loaded), with identical durability errors
  existing _identity(root, parent)
  result = existing read result from loaded
  if current: append derived checkpoint and current_snapshot_trusted=false
  return result with existing cleanup and typed exception handling unchanged
  ```

- [ ] Add focused cases: newer orphan ignored; revoke gives active_permit=None;
  corrupt/missing marker/snapshot/object/predecessor; nonblocking busy lock;
  symlink/hardlink/owner/mode/path replacement; injected load/barrier/fsync/identity
  faults. Run existing exhaustive store boundary tests as well. A held store lock
  makes current read busy, never an unlocked cache read. Use generated concurrent
  commits to prove result is one fully committed predecessor or successor, never
  mixed head/registry/permit. Verify no writes except existing lock/barrier effects
  and no initialize/repair/orphan promotion.
- [ ] Run `test_authority_store.py`, `test_authority.py`, `test_authority_events.py`
  and `test_evidence.py` separately, then the full public suite. Expected GREEN:
  all logical tests pass, only documented opt-in dependency skips in default run.
  Record that this additive S02-store delta requires focused specification and
  quality/security re-review on the final S03 candidate, including unchanged CAS,
  replay, crash consistency and `read(trusted_checkpoint)` semantics. Commit the
  focused implementation/test change with generic contributor metadata.

## Task 2: Pure operator schemas and exact plans/requests

**Files:** public `src/trasporto/operator.py`, `tests/operator_fixtures.py`,
`tests/test_operator.py`. **Contract:** spec 2–4.

- [ ] Build `operator_fixtures.case()` returning exact raw keys `inputs`,
  `capabilities`, `policy`, `registry`, `permit`, `permit_policy`, `observation`,
  `now`, `requested_at`, `expires_at`, `challenge`. Use schema-2 issued history from
  `authority_store_fixtures.history('PERMIT_ISSUED')`; build all bindings from that
  raw history. Use generic fixed tools/identity/service, explicit UTC times,
  exact zero-writer records and independently sealed hashes. Return a fresh deep
  copy per call. Add `record_for(request, plan, *, checkpoint=None)` to produce
  explicitly unauthenticated synthetic raw control data, never a trusted handle.
  It defaults to the plan checkpoint, chooses bounded observed/expiry times and
  uses the fixture receipt digest. These helpers are tests-only and not packaged.
- [ ] Add a failing deterministic plan/request test:

  ```python
  from trasporto.integrity import digest
  from operator_fixtures import case

  def test_plan_and_request_are_pure_and_exact(self):
      c = case()
      p = operator.make_operator_plan(c['inputs'], capabilities=c['capabilities'],
                                      policy=c['policy'])
      checked = operator.verify_operator_plan(p, trusted_plan_digest=digest(p))
      self.assertEqual(checked, p)
      q = operator.make_guard_request(p, trusted_plan_digest=digest(p),
          challenge=c['challenge'], requested_at=c['requested_at'],
          expires_at=c['expires_at'])
      self.assertEqual(q['operator_plan_digest'], p['operator_plan_digest'])
      self.assertEqual(q['operation_id'], c['inputs']['launch_request']['operation'])
      self.assertEqual(p['wrapper_argv'],
          [next(t['path'] for t in c['inputs']['tools']
                if t['id'] == c['capabilities']['guard_tool_id']),
           *c['inputs']['launch_request']['argv']])
      for key in ('executed', 'runtime_observed', 'distributed_fence',
                  'production_authorization', 'production_adoption_ready',
                  'authenticated_transport', 'operational_admission'):
          self.assertIs(p[key], False)
  ```

- [ ] Run `PYTHONPATH=src python3 -m unittest discover -s tests -p test_operator.py -v`.
  Expected RED: absent module/API, not a passing synthetic report stub.
- [ ] Implement exact constant field sets and bounded dispatch, then the normative
  five-step plan algorithm and request construction in spec 3–4. Apply the existing
  validators before every digest. Do not use filesystem-aware `safe_path`, clock,
  randomness, process API or dynamic import in the pure module. Recompute the raw
  plan in `verify_operator_plan`; don't compare only its own self digest.
- [ ] Add table-driven mutators with independently recomputed hashes for every
  field/type/schema, package pin, capability digest/version, duplicate tool/path,
  each role ID, Node/application mapping, extra/reordered argv, service prefix,
  wrapper mismatch, cwd/environment and authorization/permit/checkpoint binding.
  Include unknown lifecycle kinds, custom container objects, floats, bool integers,
  invalid UTF-8, cyclic/deep/large values and exact argv count/byte boundaries.
  Patch `open`, `Path` I/O, socket/process APIs, `datetime.now` and randomness to
  fail in positive pure tests; there must be zero calls.
- [ ] Run focused then full public suite. Expected GREEN with deterministic byte
  output and unchanged old demos/CLI/schema behavior. Commit the pure planning
  portion; do not add a CLI command or accept execution callbacks.

## Task 3: Pure control/observation checks through the existing kernel

**Files:** public `src/trasporto/operator.py`, `tests/operator_fixtures.py`,
`tests/test_operator.py`. **Contract:** spec 4, 6, 8.

- [ ] Add a failing full raw-data test using the fixture builders from Task 2:

  ```python
  def test_supplied_data_success_never_authenticates(self):
      c = case()
      p = operator.make_operator_plan(c['inputs'], capabilities=c['capabilities'],
                                      policy=c['policy'])
      q = operator.make_guard_request(p, trusted_plan_digest=digest(p),
          challenge=c['challenge'], requested_at=c['requested_at'],
          expires_at=c['expires_at'])
      r = record_for(q, p)
      result = operator.evaluate_guard(c['registry'], c['permit'], q, r,
          c['observation'], plan=p, trusted_plan_digest=digest(p),
          permit_policy=c['permit_policy'], now=c['now'])
      self.assertIs(result['structurally_admissible'], True)
      self.assertIs(result['authenticated_transport'], False)
      self.assertIs(result['operational_admission'], False)
  ```

- [ ] Run `test_operator.py`; expect RED for absent control/guard evaluation.
- [ ] Implement spec 4's exact record validation and spec 6's five-step guard
  sequence, directly invoking `authority.evaluate_launch` and
  `evidence.verify_evidence_set`. Derive evidence binding from raw registry/permit,
  not a report or response-selected binding. Revalidate expiry against permit,
  complete expected checkpoint and every observed tool/identity/service byte
  binding. Use exact zero target and source writers with observations starting
  after request creation. Return only the exact specified limitation-bearing
  report; raw inputs are never mutated.
- [ ] Cover time endpoints individually: expiry equal now denies; exact max age
  passes; one microsecond older denies; future/naive/non-UTC string timestamps
  deny; request/control/probe ordering, permit-shortened expiry and zero TTL deny.
  Cover a stale but self-consistent registry against fresh current record, same
  epoch/different head, fork/rehashed prefix, revoke/renew, wrong operation,
  target identity/generation, authorization/permit hash, writer category and
  absent/unknown source or target. Recompute every tampered self digest.
- [ ] Inject dictionaries containing `passed=True`, `trusted=True`, authority
  summaries, guard reports, valid-looking transport receipts and nested unknown
  keys into every raw argument position; each refuses. Public pure success on
  otherwise valid supplied fields must still leave authentication/admission false.
- [ ] Run focused operator, authority/evidence/store and full suites. Commit
  only when raw recomputation and all existing semantics pass.

## Task 4: Private generated endpoint/channel and honest provenance

**Files:** deployment `adapters/__init__.py`, `adapters/control_channel.py`,
`tests/guard_fixtures.py`, `tests/test_control_channel.py`. **Contract:** spec 5.

- [ ] Create generated temp stores through the installed public schema-2 store
  and raw proposal APIs, not copied store algorithms. Provide a configured endpoint
  closure calling the exact `serve_current` signature, explicit controller/store
  identity and fake wall/monotonic clock providers. Keep paths out of public output.
- [ ] Add RED tests for endpoint exact shape/current data, fixture receipt nine-field
  control record, wrong endpoint/store/peer, deadline and handle ownership. The
  initial RED command is
  `python3 -m unittest discover -s tests -p test_control_channel.py -v` from the
  deployment repository with an explicit candidate installation supplied by its
  fixture harness. No stable pin is edited.
- [ ] Implement the endpoint flow exactly in spec 5: validate request and configured
  identity, call installed `read_current()` once, select post-read observation
  time, bound expiry to request/raw permit, return raw current object. Build the
  receipt and record without digest cycles. Store the issuing-instance token and
  outstanding request in a private concrete handle, never in caller JSON.
- [ ] Implement one-use fixture fetch/consume and unavailable OpenSSH entry.
  Before acceptance check exact handle type/origin, unused challenge/digest,
  endpoint-configured peer/store, complete raw response and receipt digest.
  On timeout/offline/error consume/invalidate state; do not read cached files or
  invoke any operational command. Operational constructor/entry cannot be enabled
  through data. Keep bounded fixed error strings and no raw private diagnostics.
- [ ] Exercise independent malicious endpoint/transport outputs: caller-fill every
  nine-field record value, recompute receipt hashes, label backend operational,
  set authenticated/passed true, substitute a public verifier summary, issue from
  a foreign channel, replay old handle, unknown host-key simulation and return
  old self-consistent data after advancing/revoking the generated store. All fail
  in the intended provenance/raw binding check; fixture positives remain explicitly
  unauthenticated. Patch all socket/process/session/service APIs to raise and
  assert zero calls, including operational-unavailable tests.
- [ ] Run focused tests and existing private boundary suite; record exact private-file SHA-256
  hashes and review evidence; private files belong to Workspace Git and must not
  be staged or committed by this task. Do not
  stage private files in the public repository or copy private endpoint policies.

## Task 5: Private fixture probe and exact service mapping

**Files:** deployment `adapters/host_probe.py`, `tests/guard_fixtures.py`,
`tests/test_host_probe.py`. **Contract:** spec 2, 3, 6–7.

- [ ] Add RED tests using generated tool files, UUID/Home/system-paths strings,
  bounded plist bytes, cwd/environment hashes and raw writer-class fixtures.
  Use `plistlib.dumps` to generate both direct guard and explicit environment-
  loader prefix variants, never a real LaunchAgent or host UUID. Run
  `python3 -m unittest discover -s tests -p 'test_*probe.py' -v`.
- [ ] Implement the explicit-root fixture measurement backend: read only generated
  roots, enforce file/stream/count/deadline budgets, reject unsafe files/ancestors,
  verify before/after file identity/metadata/byte hashes, parse duplicate-safe JSON
  and bounded plist, seal raw-result and observation digests. Hash identities using
  the spec's canonical inputs; map measurements to public objects, not decisions.
  Measure official_version separately and require the exact accepted capability
  version. Tool observations use the wheel-verified kernel's hashing/validators.
- [ ] Keep service `ProgramArguments` complete. Bind configured loader prefix,
  guard-received argv, runtime/app paths, cwd and environment digest. Do not parse
  shell strings, expand environment variables, discover PATH, or equate `gateway
  start` with Node/application `gateway --port` invocation. The public operator
  remains the only semantic decision point.
- [ ] Add wrong physical ID, Home/system paths, unsupported platform, blank UUID,
  package/tool/Node/app/guard/validator/loader change, extra/reordered argv, mismatched
  service prefix, missing writer class, unknown/running writer, timeout, oversized
  stream/file, duplicate keys, path replacement, symlink/hardlink and mutable-file
  race tests. Test serialized/foreign/replayed probe handle refusal. Patch real
  Darwin tools, all subprocess/network APIs and live filesystem entry points:
  operational `DarwinHostProbe` must raise before a read/probe occurs.
- [ ] Run focused and full private boundary suites and public operator regression;
  expected GREEN with generated measurements only. Hash-lock private adapter/test
  files in private evidence; do not stage or commit Workspace Git changes.

## Task 6: One-use shadow coordinator and pinned-package consumer

**Files:** deployment `adapters/launch_request.py`, `consumer.py`,
`test_consumer.py`, `tests/test_launch_request.py`, `tests/guard_fixtures.py`.
**Contract:** spec 4–6, 8.

- [ ] Add RED tests for operator-generated 32-byte challenge, positive fixture
  endpoint/probe-to-public-kernel path, simultaneous request refusal and mandatory
  challenge/handle invalidation on both success and every injected failure. Use
  a spy for the installed public evaluator to prove the exact raw objects and
  trusted plan digest, permit policy and explicit time are passed once.
- [ ] Implement the `ShadowOperator` methods defined above. Use the channel's
  returned raw registry/permit, never independently cached inputs. Compare handle
  provenance before the shared public guard call. Report the exact limitation
  flags and no execution path. There is no callback, `exec`, shell, process spawn,
  lifecycle action, activation record or retry branch, even on structural success.
- [ ] Load optional installed `operator`, `authority`, `evidence`, `authority_events`
  and `authority_store` only inside `guard-shadow-check`, after the existing
  package-origin/wheel-byte checks. Keep the original three actions compatible
  with the stable package; absence of the new feature refuses only the new action. Add only `guard-shadow-check` to its action
  choices; require the existing applicable gate and candidate-wheel lock. Under
  `-I`, load the private adapters explicitly from the fixed operator-owned sibling
  `adapters/` tree with `importlib.util.spec_from_file_location` and an explicit
  private package spec; reject symlink/ownership drift and never accept a module
  path from arguments. Do not alter `sys.path`/`sys.meta_path` or load public kernel
  source this way. The action builds generated fixture resources and invokes the
  shadow coordinator.
  Missing operator in an older pinned package refuses; no source-tree fallback,
  monkeypatch import or silent pin upgrade. Preserve prior consumer actions.
- [ ] Build a fresh candidate wheel for this test, install it into a generated
  isolated environment and create a temporary exact lock outside tracked public
  files. Run consumer with that environment's interpreter and `-I`, not `PYTHONPATH`:

  ```text
  CANDIDATE_PYTHON -I consumer.py --lock CANDIDATE_LOCK --gate FIXTURE_GATE guard-shadow-check
  ```

  Here the harness passes three absolute generated paths as argv elements, never
  shell-expanded user input. Assert wheel/version/origin verification, synthetic
  only, source_copy_used=false, production_writes=false, all seven false flags.
  Mutate the installed module or wheel, force a source-origin import, use the
  old stable pin and inject a valid-looking output report; each refuses. A package
  merely placed on the ignored source path under `-I` must never be imported;
  successful execution must still prove installed origin and source_copy_used=false.
- [ ] Run `python3 -m unittest discover -s tests -p test_launch_request.py -v`, the
  other two exact adapter test files, existing `python3 -m unittest discover -s .
  -p test_consumer.py -v`, then the entire private suite. In isolated tests patch
  `Popen/run/exec*/socket` to fail at runtime boundaries; permit only the harness's
  own explicitly generated interpreter test process outside the shadow call.
  Record no real SSH/session/host/service calls. Do not update stable dependency,
  adoption receipt, allowlist or production configuration as part of the consumer.

## Task 7: Packaging, focused review and isolated acceptance

**Files:** public version, README/SECURITY, release/manifest and corresponding
assertion files listed in the file map. Private evidence stays outside public git.
**Contract:** spec 1, 7–8.

- [ ] Add packaging RED assertions for next prerelease version and exactly the two
  reviewed generic guard docs in explicit doc/source manifests. Implement only
  those assertions/allowlist/version changes; no operational CLI or private adapter
  inclusion. README/SECURITY must state fixture-only transport/probe provenance,
  operational backend unavailable, current-read local-only, point-in-time race
  limitation and unchanged profile compatibility. Explain the later official
  install-and-start side effect without presenting the recipe as performed.
- [ ] Run full public/default suite once changes settle. Run focused store, operator,
  authority/event/evidence and all private boundary tests. Review exact same clean
  candidate first for specification compliance, then quality/security; include
  Task 1's additive store delta, not just operator changes. Fixes change SHA and
  invalidate byte-specific review/build claims; repeat only affected checks plus
  required final acceptance. Preserve each RED/GREEN and skip list privately.
- [ ] Build fresh wheel/sdist using the repository's documented release build
  command; inspect their exact contents and explicit allowlists. Scan source,
  archives, wheel metadata and public reachable history for private roots/accounts,
  keys/hosts, raw identity/probe data, private adapters, copied design and personal
  author identity. Install from the verified artifacts into a fresh isolated
  environment and execute the installed public suites/fixture shadow consumer.
  Separately run the repository's documented opt-in real-dependency regression;
  it verifies existing age/OpenClaw dependencies, not live guard authentication.
- [ ] Re-read generated-store head after a committed successor/revoke, demonstrate
  old-plan stale-head refusal through the installed shadow path, record exact
  receipt fields/schema/counts and all false flags. Confirm full store failure
  matrix, pure module no-I/O and no operational backend calls. Verify public git
  clean and each result bound to exact source SHA plus artifact/doc hashes.
- [ ] Write a private terminal receipt/report with implemented scope, exact SHA,
  public document/artifact hashes, separate public/private/default/real-dependency
  test counts, skips, review references, privacy findings and remaining gaps.
  Set authenticated_transport, operational_admission, production_adoption_ready,
  production_authorization, executed, runtime_observed and distributed_fence false.
  The exit means honest isolated S03 engineering evidence only; it does not mark
  the full feature milestone complete, install a guard or authorize activation.

## Specification-commit verification and handoff (this task)

- [ ] Read both documents end-to-end; map R16 to Tasks 1/3/4/6 and R18 to Tasks
  2/3/5/6. Check every exact schema/signature/name/time/binding and no digest cycle.
- [ ] Compare current store/authority/evidence interfaces and official install help
  against the planned calls. Record the current-read delta, unchanged exact-version
  compatibility and unavailable operational path as explicit review limits.
- [ ] Run `git diff --check`, verify exactly these two documentation files changed,
  scan them for private source roots/identities and accidental promises of real
  authentication, execution or service installation. Do not run implementation
  tests to claim this documentation already implements the feature.
- [ ] Commit only `docs/guard-specification.md` and `docs/guard-plan.md` using
  `Trasporto Contributors <contributors@trasporto.invalid>` as explicit author
  and committer. Verify clean SHA, parent/base, commit identity and document hashes.
- [ ] Persist private `progress.json`, terminal `receipt.json` and report before
  replying. Return the clean documentation SHA and limitations to the parent;
  stop here, with S03 implementation not admitted. No new user confirmation or
  delegation is part of this handoff.
