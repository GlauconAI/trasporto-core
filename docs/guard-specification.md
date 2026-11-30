# Current-checkpoint and shadow-guard specification

## 1. Scope, status and trust boundary

This is the S03 specification for R16 (request-bound current checkpoint) and
R18 (physical identity and exact launch arguments). Its dependency is the
schema-2 evidence/event/local-store implementation described in
`authority-store-specification.md`. This commit specifies work only; it does not
implement, install or activate it. Full migration/operator functionality remains
outside this slice; S07 may add separately versioned lifecycle plan kinds alongside this contract;
unsupported v1 kinds continue to refuse.

The public kernel validates raw bounded documents and makes pure plans. A thin
deployment adapter owns authentication, physical measurements and their delivery.
The kernel cannot distinguish identical bytes obtained from an authenticated
connection, a fixture or an attacker. No digest, producer name, `passed=True`,
summary, caller-selected backend name or serialized receipt supplies that proof.

S03 implements a generated-fixture endpoint/channel/probe path and a pinned-wheel
shadow consumer. The selected operational transport contract is an operator-owned
one-shot OpenSSH channel with pinned host key and endpoint/store identity; its
operational backend is **not implemented in S03**. Operational Darwin probing,
executable guard installation and lifecycle execution are also not implemented.
Their attempted use must fail before network, process or service I/O. Synthetic
success never enables them. There is no daemon, signing service, generic plugin
framework, automatic retry, failover, rollback or second authority kernel.

Every new public report and private shadow result carries the exact false flags
`executed`, `runtime_observed`, `distributed_fence`, `production_authorization`,
`production_adoption_ready`, `authenticated_transport`, `operational_admission`.
Fixture results additionally carry `synthetic_only=True`. Even the public pure
validator cannot set `authenticated_transport=True`: that is not a property of
JSON. An existing schema-1 or schema-2 report keeps its existing exact fields.
The additive raw store read in section 5.1 preserves the store LIMITS separately;
it is not a guard report and cannot authenticate a consumer.

## 2. Common values and bounds

Reuse `integrity.canonical/digest/identifier`, authority's bounded JSON,
exact-field/hash/lexical-path/checkpoint primitives and evidence's strict UTC
and integer validators. Do not duplicate event replay, permit reduction, hashing,
writer evidence policy or launch evaluation in adapters. New code may factor
shared private validators without weakening either accepted authority schema.

`ID`, `H`, `T` and `D(x)` have their meanings from the store specification:
exact ASCII identifier of length 1..64; lowercase 64-hex SHA-256; canonical UTC
`YYYY-MM-DDTHH:MM:SS[.ffffff]+00:00`; canonical-JSON digest. Self digests omit only
their own named field. Digest equality proves integrity, never authentication.
All new documents have exact keys and an exact string schema discriminator;
these are separate from authority's integer schemas 1/2. Unknown fields/schema,
bool-as-int, floats, nonbuiltin containers, duplicate JSON keys, nonfinite values,
cycles, bad UTF-8 and invalid calendar values reject. No coercion or legacy mapping.

Apply authority limits (8 MiB, depth 32, 100,000 nodes) to every raw argument and
result before hashing. New control/request/policy/capability documents are each
also at most 64 KiB; identity/package/service objects at most 64 KiB; observation
and plan at most 8 MiB. A tool list has 1..16 unique IDs and unique normalized
absolute paths; ID lists have no duplicates. File hashes are hashes of file bytes,
not `D(path)`. Tool/probe raw streams are at most 64 KiB each, all tool files at
most 128 MiB each and 512 MiB total. Fixture transport has one request, one response,
no retry and no cache; its bounded response including registry/permit is at most
16 MiB. A monotonic adapter deadline is explicitly supplied, 1..30 seconds; tests
use a fake monotonic clock, never sleep to prove freshness.

`ARGV` is an exact list of 1..256 strings, UTF-8 total at most 65,536 bytes, no NUL;
there is no splitting, interpolation, normalization or shell interpretation.
`PREFIX` follows the same limits but may be empty. Executable and other absolute
paths use authority's lexical normalized POSIX path rule (at most 4096 characters).
The private measurement boundary must additionally resolve and verify physical
files/ancestors; lexical acceptance does not establish filesystem safety.

Caller `now` is an explicit aware `datetime.datetime`, converted to UTC. No public
function reads a clock, random generator, environment, filesystem or process state.
Adapters receive explicit wall/monotonic clock providers; no implicit TTL, grace,
unbounded timeouts or future-time allowance. Expiry is exclusive; maximum age
is inclusive. Time subtraction overflow refuses.

## 3. Exact planning documents

All tables define complete key sets. A nested object uses its own exact schema.

| Name / schema | Complete fields and meanings |
| --- | --- |
| Package / `trasporto-package-v1` | `schema`, `distribution` (exact `trasporto-core`), `version` (ASCII release string matching `[0-9]+\.[0-9]+\.[0-9]+(?:a[0-9]+)?`, at most 64 chars), `artifact_sha256:H` |
| Tool (no discriminator) | `id:ID`, `path:PATH`, `sha256:H` |
| Identity / `trasporto-darwin-identity-v1` | `schema`, `platform_uuid_digest:H`, `home_digest:H`, `system_paths_digest:H`, `identity_digest:H` (self digest) |
| Service / `trasporto-service-binding-v1` | `schema`, `program_arguments:ARGV`, `working_directory:PATH`, `environment_digest:H` |
| Capabilities / `trasporto-guard-capabilities-v1` | `schema`, `platform` (exact `darwin`), `official_version` (1..64 printable ASCII chars), `help_digest:H`, `service_prefix_argv:PREFIX`, `required_tool_ids:[ID]` (1..16), `guard_tool_id:ID`, `runtime_tool_id:ID`, `application_tool_id:ID`, `validator_tool_id:ID`, `lifecycle_execution` (exact false) |
| Policy / `trasporto-guard-policy-v1` | `schema`, `authority_peer:ID`, `store_identity_digest:H`, `capabilities_digest:H`, `max_request_seconds:int` (1..300), `max_control_age_seconds:int` (1..300), `max_probe_age_seconds:int` (1..300), `clock_skew_seconds` (exact int 0), `evidence_requirements` (raw schema-2 requirements), `policy_digest:H` (self digest) |
| Inputs / `trasporto-guard-inputs-v1` | `schema`, `launch_request` (exact existing authority `REQUEST_FIELDS`), `expected_checkpoint` (existing exact `CHECKPOINT_FIELDS`), `permit_digest:H`, `authorization_digest:H`, `package`, `tools:[Tool]`, `identity`, `service` |
| Plan / `trasporto-operator-plan-v1` | `schema`, `kind` (exact `guard-shadow`), `inputs`, `capabilities`, `policy`, `wrapper_argv:ARGV`, `operator_plan_digest:H` (self digest), the seven false flags from section 1 |

No argument accepts a previously verified summary instead of its raw document.
The policy's evidence rules must contain exactly `source-writers` and
`target-writers`, with explicit nonempty writer classes, producers, bounded ages
and observation windows using the existing schema-2 requirements validator.
`hard_checks` and `target_class_counts` retain that validator's existing required
shape; a nonzero target profile describes a running target, not launch permission.
The guard separately requires both current writer results to be zero.

The four capability role IDs are distinct members of `required_tool_ids`, and
the input tools' ID set equals that list. A deployment includes hashes for any
service environment-loader executable/file and pinned import configuration in
that same list. No unknown dynamically discovered tool is allowed. All data is
operator-owned configuration, not advertised capability supplied by an endpoint.

`make_operator_plan(inputs, *, capabilities, policy)` performs these pure checks:

1. Validate all raw shapes/bounds, self digests and schema-2 launch gate.
   Require `D(capabilities) == policy.capabilities_digest`. This independently
   selected capability binding fixes the exact official version/help/tool format;
   unrecognized/unverified versions refuse. It does not broaden any existing
   profile/lab compatibility allowlist. Current CLI help is not a migration
   compatibility receipt; later capture/environment work must verify that separately.
2. Require input identity self digest to equal `launch_request.host_identity_digest`.
   Require checkpoint registry/epoch to equal launch registry/gate epoch and
   `permit_digest` to equal gate's permit digest. No minimum-epoch acceptance.
3. The launch executable equals the runtime tool's path and byte hash; argv[0]
   is that executable, argv[1] is the application tool path. The service path is
   the actual Node/application invocation, never the service-manager command
   `gateway start`. Arbitrary interpreter options and an omitted entrypoint refuse.
4. Set `wrapper_argv = [guard_tool.path, *launch_request.argv]`. Require exact
   `service.program_arguments == capabilities.service_prefix_argv + wrapper_argv`.
   An official environment-loader prefix, if present, is captured exactly; never
   strip a guessed shell prefix or treat a command string as an argv list.
5. Preserve every supplied binding in the plan and seal it. The operator plan
   digest is distinct from `launch_request.plan_digest`, which remains the
   schema-2 migration operation plan digest. There is no hash cycle or rewriting.

`verify_operator_plan(plan, *, trusted_plan_digest)` checks its external digest
and recomputes `make_operator_plan` from the raw embedded documents; it requires
canonical equality. The externally selected digest is not taken from the plan
itself. These routines return data only. Unsupported plan kinds (including any
lifecycle execution request) raise `SafeError`, not an empty/no-op command.

## 4. Guard request and nine-field control record

`make_guard_request(plan, *, trusted_plan_digest, challenge, requested_at,
expires_at)` verifies the plan and makes the exact object:

```text
schema: "trasporto-guard-request-v1"
challenge: H
operation_id: ID
target_identity_digest: H
operator_plan_digest: H
requested_at: T
expires_at: T
request_digest: H
```

`request_digest` is a self digest; operation and target identity are copied from
the raw launch request. Public code accepts a challenge as explicit input, never
creates one. The deployment operator creates 32 random bytes with `secrets` and
hex-encodes them immediately before this request; it owns a one-use in-memory
outstanding-request slot. It never accepts a challenge from an endpoint, report,
caller JSON or previous run. Deterministic test challenges are fixture-only.
Each ShadowOperator instance creates at most one request and becomes terminal
after success/failure. Reject a second request, reused handle or consumed slot;
a new attempt requires a new operator instance, fresh random bytes and measurement.
No caller-provided challenge or persistent cached request is accepted. Random
challenge uniqueness relies on the configured operator CSPRNG, not a JSON claim.
The duration must be positive and at most `max_request_seconds`.

The control record has **exactly these nine fields**:

```text
schema: "trasporto-current-checkpoint-v1"
challenge: H
operation_id: ID
target_identity_digest: H
checkpoint: {registry_id: ID, epoch: positive-int, sequence: positive-int,
             head_hash: H, snapshot_digest: H}
observed_at: T
expires_at: T
authority_peer: ID
transport_receipt_digest: H
```

`verify_control_record(record, *, request, plan, trusted_plan_digest, now)`
revalidates request/plan and all raw fields. It requires the record's challenge,
operation, target identity and peer to equal the outstanding request/plan policy;
record checkpoint equals the **entire** input `expected_checkpoint`; no prefix,
successor-only, minimum epoch, cached fallback or matching epoch alone suffices.
Require `requested_at <= observed_at <= now < record.expires_at <= request.expires_at`,
`now < request.expires_at`, record lifetime positive and no greater than request
policy, and `now-observed_at <= max_control_age_seconds`. The adapter also checks
the receipt digest and provenance against its own one-use channel handle;
public shape validation alone cannot do so. A new current head causes refusal
and explicit replanning, not a plan or permit rewrite.

Public output is exactly `schema="trasporto-control-check-v1"`,
`control_record_valid=True`, `request_digest:H`, `checkpoint_digest=D(checkpoint)`
and the seven false flags. This is a supplied-data report, never a transport token.

## 5. Current-store read and endpoint provenance

### 5.1 Minimal additive store API

Add `AuthorityStore.read_current()` to the public store. This is the only S03
store delta. Do not relax or change `read(*, trusted_checkpoint)`. Both use the
same existing nonblocking session lock, complete marker-selected `_load`, full
chain/object verification, durability `_barrier`, path identity recheck and
existing typed error/unknown-outcome handling. Factor their common internals;
do not create a second marker, scan for highest epoch, call private store methods
from the deployment or establish remote trust by reading a colocated checksum.

Return the exact existing read object (`schema=2`, `head`, raw `registry`, raw
`active_permit`, `receipt`, the existing five evidence LIMITS), plus `checkpoint`
(the five authority checkpoint fields derived from that validated raw registry)
and `current_snapshot_trusted=False`. The checkpoint represents current committed
**local store content at the locked read**, not a remote authenticity/freshness
claim. Do not label it trusted or override that false flag in adapters. Read failure,
lock contention, unknown durability, corrupt marker/object/history, path drift or
missing store has no fallback. Reads perform no commit, initialization or repair.

### 5.2 Endpoint and channel flow

A controller-owned endpoint is configured with one explicit existing store,
allowed/protected roots, a store identity digest and peer identity. The identity
digest is `D({schema:"trasporto-store-identity-v1", registry_id:ID,
store_id:ID, controller_identity_digest:H})`; this exact object is supplied by
operator policy, not derived from response paths or host aliases. The registry
ID must match `read_current()` and the plan. Store path/physical ownership is
privately fixed by endpoint configuration and read checks, never request fields.
No client-selectable store path, checkpoint, backend, executable or command.

Endpoint `serve_current(request, *, plan, trusted_plan_digest, store,
endpoint_identity, wall_clock)` validates the request/time, reads once with
`read_current()` and returns raw registry/active permit/local head/checkpoint plus
the request binding. `endpoint_identity` is controller-owned configuration with
exact `schema="trasporto-endpoint-v1"`, `authority_peer:ID`, `store_identity`
(the object above); no field is trusted because an incoming object names it.
The explicitly injected controller-owned wall_clock is read before validation
and again after the store read; the latter is observed_at. Clock rollback or an
expired request refuses. No response-supplied timestamp selects that clock. The
selected channel owns creation of the nine-field record and transport receipt.
The endpoint never takes or returns a verified registry/permit summary.

The private in-memory `ChannelResult` holds the raw response, control record,
receipt and an unexported per-channel origin token. A receipt's exact fields are
`schema="trasporto-transport-receipt-v1"`, `backend="fixture"`,
`authority_peer:ID`, `store_identity_digest:H`, `request_digest:H`, `challenge:H`,
`checkpoint_digest:H`, `observed_at:T`, `expires_at:T`,
`authenticated` (exact false). Record's `transport_receipt_digest = D(receipt)`.
The receipt omits the record itself to avoid a digest cycle. The channel checks
all bindings and its own endpoint result before creating the handle. Neither
`ChannelResult` nor an outstanding request has a deserialize/from-dict interface.
A serialized receipt (even correctly hashed) cannot recreate the handle.

`FixtureControlChannel.fetch_current(...)` is a concrete one-shot call to this
endpoint backed only by generated temporary stores. It is expressly unauthenticated.
The shadow coordinator accepts only handles issued by its own configured fixture
channel for its one outstanding request. A plain dict, foreign instance, replayed
handle, forged summary or public control-check report rejects. This protects
against accidental/malicious data injection in the adapter contract; Python
object privacy is not a sandbox against arbitrary code already in the process.

`OpenSSHControlChannel.fetch_current(...)` exists as an explicit unavailable
operational entry: raise `OperationalBackendUnavailable` before any spawn/socket.
Its future trusted-path contract is fixed, not claimed as operational evidence:

- An operator-owned absolute OpenSSH binary, identity file and known-hosts file
  are selected outside payloads, ownership/mode/byte identities verified.
- One explicit peer/user/port, exact host-key pin, `BatchMode=yes`,
  `StrictHostKeyChecking=yes`, `IdentitiesOnly=yes`, `UpdateHostKeys=no`, no
  agent/port forwarding, no password fallback, no PTY, no ambient SSH config,
  proxy/jump/remote command interpolation, and bounded stdout/stderr/deadline.
- The key is restricted to an operator-installed fixed endpoint command; request
  JSON travels on stdin, not shell command text. The endpoint is bound to the
  configured store identity and verifies its physical store. Remote endpoint
  bytes/interpreter/package pin require an independent operator-owned deployment
  receipt; a response's claimed tool hash or peer name does not attest itself.
- Local successful authenticated channel completion/host-key verification supplies
  peer identity; payload `authority_peer` must match it, never select it. A network
  error, unknown/changed host key, exit failure, malformed/extra output, unconfirmed
  endpoint deployment or offline/cache response denies without fallback/retry.

The fixture exercises the same request/endpoint/raw-verifier data flow, but does
not simulate that authentication happened. Live transport requires later concrete
implementation and platform validation; it cannot be enabled by setting a bool,
changing a backend name or reusing the fixture's receipt format.

## 6. Probe, shared verification and shadow result

A private fixture host backend supplies bounded raw outputs for Darwin platform
UUID, canonical Home/system-paths, file identities/bytes, exact generated service
argv/working directory/environment digest and writer-class measurements. Hash
UUID/Home canonical strings with `D(value)`, hash parsed system-paths with
`D(document)` and seal the identity object. A missing/blank UUID, wrong platform,
unknown Home/path base, symlink/alias, changed file while hashing, nonregular or
multiply-linked file, unsupported ownership/mode or unbounded input refuses.
Never emit credential contents, raw UUID, private environment or home paths in
public fixtures or reports. The concrete `FixtureHostProbe.observe` returns a fixture-origin-bound observation
handle; its matching `consume` validates origin/request and returns raw data once.
The operational `DarwinHostProbe.observe` raises
`OperationalBackendUnavailable` before probing a real host in this slice.

`HostObservation` exact fields: `schema="trasporto-host-observation-v1"`,
`identity`, `package`, `tools`, `service` (section 3 objects),
`official_version` (capabilities version format), `observed_at:T`,
`raw_result_digest:H`, `writer_evidence` (exact two raw schema-2 records),
`observation_digest:H` (self digest). The private backend computes raw-result
references from its captured fixture outputs, not from caller summaries.
Probe handles are one-use, fixture-origin-bound in the same manner as channel
handles. Files are only under explicitly generated temporary fixture roots.

Public signature:

```python
def evaluate_guard(registry, permit, request, control_record, observation, *,
                   plan, trusted_plan_digest, permit_policy, now): ...
```

All arguments are raw documents. The function performs this single deterministic
sequence; any failure raises `SafeError` and produces no affirmative report:

1. Recompute and verify operator plan, request, control-record shapes/time/bindings.
2. Require raw registry and permit schema 2. Invoke existing
   `authority.evaluate_launch(registry, permit, plan['inputs']['launch_request'],
   trusted_checkpoint=control_record['checkpoint'], policy=permit_policy, now=now)`.
   This supplies complete replay/phase/revocation/executable/argv/gate checking.
3. Require raw permit digest and authorization digest to equal plan inputs.
   Require record expiry no later than permit expiry. The plan's migration plan,
   generation, physical identity, environment, prestage and release bindings remain
   exactly those already checked by the schema-2 permit; do not re-reduce them.
4. Verify observation shape/self digest, `requested_at <= observation.observed_at
   <= now`, age at most `max_probe_age_seconds`; compare the **complete** identity,
   package, tools (sorted by ID for equality), and service objects to plan inputs.
   Require observed official_version to equal the exact verified capabilities version.
   Recheck wrapper/service argv composition and every file hash after measurement
   at the private boundary. No argv suffix/prefix/wildcard allowance.
5. Derive evidence binding from raw registry operation and raw permit:
   `registry_id`, `operation`, source/target, parent/target generations, plan_digest,
   epoch, source/target physical identity digests; predecessor_snapshot_digest and
   action_digest are the raw permit's corresponding fields. Call existing
   `verify_evidence_set(observation.writer_evidence, policy.evidence_requirements,
   binding=binding, now=now)`. Both writer counts must be exact zero; each record's
   `observed_from >= request.requested_at`. Missing classes, stale or unknown
   writers, one running target and hand-written aggregate counts deny.

Return exactly `schema="trasporto-guard-check-v1"`,
`structurally_admissible=True`, `operator_plan_digest:H`, `request_digest:H`,
`control_record_digest=D(control_record)`, `observation_digest:H`,
`permit_digest:H`, `checkpoint_digest:D(checkpoint)` and the seven false flags.
This result is not accepted as input to any validator or operational backend.

Private `shadow_guard(...)` owns the outstanding request, gathers channel and
probe handles from its own fixture instances, verifies their provenance/binding,
then calls this public function from the pinned installed package. It consumes
all handles/challenge in `finally`, including failure. Its exact report adds only
`synthetic_only=True`, `source_copy_used=False`, `production_writes=False` and
`origin_verified=True` to the public guard-check report. Errors return no PASS
object. Ordinary exceptions remain refusals; bounded stderr contains no raw
payload, credential, host key or private path.

## 7. Platform installation recipe: documented, not executed

The supported interface was checked against OpenClaw 2026.10.9 help and official
[Gateway service documentation](https://docs.openclaw.ai/cli/gateway/service).
`gateway install` installs **and starts** the service; `--force` may restart it.
`--wrapper` receives normal Gateway arguments; `--runtime-path` does not override
an explicit wrapper's runtime choice. These facts are part of the stop contract.
No command below is run by S03 or by `operator.py`.

The later real-platform procedure is ordered as follows:

1. From current official help/docs, independently fix exact runtime, application,
   wrapper/interpreter/package and environment-loader files. Privately record
   hashes, ownership/modes, physical target identity, current service definition,
   sanitized environment digest and exact argv. Capture any generated loader prefix
   as argv elements, not executable shell text. An unrecognized wrapper/loader or
   unsupported generator is blocked, not stripped or executed to discover it.
2. Prepare an absolute, operator-owned, pinned-interpreter guard entrypoint.
   It accepts only the expected exact runtime argv, takes a new challenge on every
   invocation/restart, verifies authenticated current store state and host probes,
   and finally execs the exact prechecked executable/argv with the fixed environment
   and working directory. No `eval`, `sh -c`, `env` shebang, PATH lookup, wildcard
   argv, auto-renewal, cached permits or direct unguarded fallback. S03 creates no
   such executable and has no allow-to-exec branch.
3. Treat the official argv template as a reviewable side-effect plan only:

   ```python
   [openclaw_cli_path, "gateway", "install", "--wrapper", guard_path,
    "--runtime", "node", "--runtime-path", node_path, "--port", port_text]
   ```

   All variables are separately pinned private configuration, not payload fields.
   Do not include a token in public argv/report. This command is not an inner
   permit argv. No `--force` is added implicitly. Installation is forbidden while
   another host can write or before the real cutover's applicable authorization,
   current source/target zero-writer evidence and authenticated backend exist.
4. Before a future real install, validate exact candidate-generated service format
   in an explicitly authorized isolated platform environment. Afterwards inspect
   the actual generated plist with bounded `plistlib` parsing; verify complete
   ProgramArguments, wrapper-received argv, loader/env inputs, hashes, cwd and
   environment against the fixed plan. If the installer cannot be shown to produce
   the bound format before its start side effect, real installation is blocked.
   Do not install first and repair an unguarded window afterwards.
5. Re-evaluate before every new launch/restart. Structural guard acceptance is
   separate from execution and from subsequent process/RPC/poller/Cron evidence.
   It never records activation, releases business work, kills an old process or
   performs rollback. Those remain later lifecycle/field acceptance responsibilities.

S03 verifies this recipe with generated plist/wrapper fixtures and the checked
CLI capability facts only. Actual installation, a live authenticated read and
physical runtime measurements are all **unverified / not implemented** at exit.
An attacker with host/operator-key control, or permission to bypass the wrapper,
is outside the library's enforcement promise. A current-head observation is a
bounded point-in-time read, not distributed fencing against a later concurrent
revoke/authority advance; real operational race policy remains blocked until a
separately validated deployment addresses its actual launch boundary.

## 8. Acceptance and public/private separation

Required synthetic failures: offline/timeout; stale but internally consistent
head; same epoch with different full head; fork/rehashed prefix; wrong/reused
challenge; request/record expiry equality; future observation; naive time;
unknown peer/store/host key; foreign/replayed handle; forged `passed=True`,
`trusted=True`, authenticated receipt or public summary; wrong physical UUID,
Home/system-paths, generation/operation/auth/permit/package/tool/Node/application
hash; source or target writer present/unknown/missing class; added/reordered argv;
`gateway start` substituted for runtime argv; wrong generated loader prefix,
wrapper/service argv, cwd/environment; replaced file/path during probe; malformed,
duplicate-key, oversized, excessive depth and schema-mixed inputs. Each denial
must happen before any real process/network/service action. Recomputed digest
on malicious changed data must not bypass raw binding/provenance checks.

Required positive path: generated schema-2 store through issue, locked local
`read_current`, one new fixture challenge, endpoint/channel handle, fixture host
probe, public raw guard evaluation via an isolated pinned wheel. Report every
limitation false and prove no source import, operational backend or live mutation.
Advance/revoke the generated store after planning and prove the old self-consistent
registry/permit cannot pass the next request. Keep schema-1/a4 semantics and store
CAS/replay/crash/path/durability behavior intact with focused regressions.

Public artifacts contain generic schemas, algorithms, synthetic fixtures and this
recipe only. Deployment endpoints, store paths, known-hosts/key configuration,
physical identities, actual account/host names, raw probes, locks and pin receipts
stay in the deployment repository/evidence boundary. Deployment code only maps
measurements and transport origin into the installed public API; it may not mint
permits, replay authority, decide freshness from summaries or copy the kernel.
No stable deployment dependency pin changes in S03: the shadow integration uses
an explicit isolated candidate-wheel lock. Complete adoption remains later work.

Implementation integration clarification: optional installed operator/guard modules
are loaded only for `guard-shadow-check`; existing consumer actions continue with
the stable package. Private consumer files are workspace-owned: review exact byte
hashes/evidence, never stage or commit them as part of public/package work.
