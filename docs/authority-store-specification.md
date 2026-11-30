# Evidence and local authority store specification

## 1. Scope and compatibility

This is the S02 contract for reusable evidence verification, controlled event
proposals and an explicit local generated-fixture store. It covers R13, R15 and
R17. The implementation target is `0.1.0a4`; this document does not change the
current package version. Production adoption remains false.

The public kernel owns the algorithms. Deployment adapters supply policy,
authenticated inputs and measured observations; they must not fork validation.
There is no process execution, probe, network, credential discovery, service
management, real issuer CLI, background worker or implicit clock. File I/O is
confined to `authority_store.py`. Evidence and event proposal modules are pure.
Only generated ephemeral stores are exercised in this slice.

`docs/authority-specification.md` remains the schema-1 contract. Every existing
accepted fixture and refusal remains unchanged. Schema 1 does not gain renewal,
revocation, new fields or inferred TTL. Dispatch uses an exact integer `schema`
of 1 or 2, never bool, coercion, fallback or conversion. Mixed registry/permit/
gate schema versions reject. Schema-1 successor semantics remain lineage-only.
Schema-2 successors must also have the same schema and are lineage-only.

Shared implementation must reuse `integrity.canonical/digest/identifier` and the
authority bounded JSON, exact field/type, hash, time, lexical executable,
operation/state and checkpoint primitives. Factor version-aware primitives when
necessary, retaining schema-1 behavior; do not implement a second hashing or
independent launch verifier. Do not reuse lifecycle's legacy implicit clock or
fixed evidence assumptions. Existing lifecycle APIs remain unchanged.

All new schema-2 pure reports and store receipts include these exact false flags
(schema-1 reports and the existing authority demo remain unchanged):
`executed`, `runtime_observed`, `distributed_fence`,
`production_authorization`, `production_adoption_ready`. Evidence reports mean
that supplied data passed checks, not that the kernel observed a process.
No report is accepted in place of any raw document.

## 2. Common value rules

All schemas below are exact-key objects; no optional extension keys. JSON input
must use exact builtin dict/list/str/int/bool/None, string keys, finite numbers,
valid UTF-8, no cycles, depth at most 32, at most 100,000 nodes and canonical
size at most 8 MiB per argument and per resulting document. A JSON reader also
rejects duplicate keys and nonfinite constants. Schema-2 integer fields are exact
int, not bool, in `0..2**63-1`, or `1..2**63-1` where positive. No schema-2 field
accepts float. Overflow on increment rejects. Chain length is 1..1024, host count
1..256, argv count 1..256 and argv UTF-8 total at most 65,536 bytes.

`ID` means an exact string accepted by `identifier`, at most 64 ASCII characters.
`H` means lowercase 64-hex SHA-256. `Z` means 64 zeroes. `D(x)` is the existing
SHA-256 of canonical JSON, not a signature. A self digest hashes the object with
only its own named digest field removed. All digests are verified before use.
Hashes of raw result data are opaque references: the kernel cannot reconstruct
the observation or authenticate its producer from them.

`T` is an exact string, at most 32 characters, in UTC form
`YYYY-MM-DDTHH:MM:SS[.ffffff]+00:00` (1..6 fractional digits when present).
Parse into an aware datetime; reject leap seconds, naive dates, offsets other
than UTC, alternate ISO shorthand and unrepresentable values. Caller `now` is
an exact timezone-aware `datetime.datetime` with a valid UTC offset; compare
after conversion to UTC. No default, system clock call or grace interval.
Freshness is inclusive at maximum age; expiry is exclusive. All duration policy
values are explicit integer seconds; timestamp differences may be fractional.

Lexical executable rules and argv checks match schema 1. Host roles and phases
are the schema-1 enums, not arbitrary user strings. Host ordering is preserved
through an operation; host ids and the complete host list cannot change except
roles of the source/target as expressly specified. No host enrollment API.

## 3. Evidence contract

### 3.1 Exact documents

`verify_evidence_set(evidence, requirements, *, binding, now)` takes the following
raw documents. It raises `SafeError` on the first deterministic refusal and
returns bounded metadata on success. No partial success capability is emitted.

Binding is exactly:

```text
{registry_id:ID, operation:ID, source:ID, target:ID,
 parent_generation:H, target_generation:H, plan_digest:H, epoch:positive-int,
 source_identity_digest:H, host_identity_digest:H,
 predecessor_snapshot_digest:H, action_digest:H}
```

Source and target differ. `host_identity_digest` is target physical identity;
source identity is separately bound. `operation` is the public canonical field
name; a deployment's `operation_id` must be translated explicitly at its input
boundary, never guessed by the verifier.
Binding may instead be null ONLY when both evidence and requirements.rules are
empty; the report's binding_digest then equals D(null). This is the explicit
genesis/fact-preserving fail/revoke case, not a binding bypass for any record.

Requirements are exactly:

```text
{schema:2, writer_classes:[ID,...], target_class_counts:{ID:nonnegative-int,...},
 hard_checks:[ID,...], rules:[Rule,...], requirements_digest:H}
Rule = {kind:Kind, producers:[ID,...], max_age_seconds:positive-int,
        min_observation_seconds:nonnegative-int}
Kind = "source-writers" | "target-writers" | "environment" |
       "prestage" | "hard-acceptance"
```

Lists are duplicate-free. Writer classes number 1..64, each target class count
is 0..1,000,000, keys exactly equal writer_classes, and at least one target
class count is nonzero. They are deployment-defined observation categories,
not a fixed fleet. Hard checks number 1..256. Rules number 0..5, kinds unique,
producer lists number 1..64. Max age is 1..86400 and minimum observation is
0..86400. `requirements_digest` is the self digest. Unknown kinds reject even
if no evidence for them is supplied. An empty rules list allows only an empty
evidence list; writer/hard policy remains structurally required.

Evidence is a list of 0..5 exact records:

```text
{schema:2, kind:Kind, producer:ID, binding:Binding, host:ID,
 physical_identity_digest:H, observed_from:T, observed_until:T,
 raw_result_digest:H, result:Result, evidence_digest:H}
```

Self digest is `evidence_digest`. There must be exactly one record for each
required rule and no other record: missing, duplicate, unknown or surplus kinds
reject. Producer must be in that rule's allowlist. There is no `trusted`,
`verified`, `attestation=PASS` or other truth-by-boolean escape hatch.

Result is selected solely by kind, with these exact keys:

| Kind | Result | Host and identity |
| --- | --- | --- |
| source-writers | `{writer_count:0, classes:{ID:0,...}}` | source / source identity |
| target-writers | `{writer_count:0-or-1, classes:{ID:count,...}}` | target / target identity |
| environment | `{environment_digest:H}` | target / target identity |
| prestage | `{prestage_digest:H}` | target / target identity |
| hard-acceptance | `{checks:{ID:true,...}}` | target / target identity |

`classes` must contain exactly all writer_classes, with bounded exact integer
counts. A source-writers record always has every class zero, without omissions.
Target-writers is either all-zero with writer_count=0, or classes exactly equal
target_class_counts with writer_count=1. No other mixture is accepted. The
writer_count describes one observed authority-writer instance; class counts
describe potentially overlapping categories (processes, consumers, scheduled
writers), so they are deliberately not summed. The adapter owns truthful
measurement and the meaning of the categories; policy cannot silently omit a
writer category. Hard checks contain exactly hard_checks and exact bool true;
missing/extra checks and truthy integers reject.

Every record's binding must equal the caller's binding, key-for-key and
type-for-type. Require `observed_from <= observed_until <= now`,
`now - observed_until <= max_age_seconds` and
`observed_until - observed_from >= min_observation_seconds`. All records in a
set must have a common observation interval: `max(from) <= min(until)`.
Hard acceptance additionally requires the common interval length to be at
least the hard rule's minimum; one long check cannot cover gaps in others.
No future skew allowance; adapters must resolve clock uncertainty before use.

Success report is exactly
`{schema:2,evidence_valid:true,evidence_set_digest:H,requirements_digest:H,
binding_digest:H,kinds:[Kind,...],<five false flags>}`. Evidence set digest is
`D(sorted evidence records by kind)`; order of the input is irrelevant. Kinds
are sorted ASCII. The report does not contain raw data or claim provenance.

### 3.2 Event-specific requirements

Event policy contains a requirements object for every action kind. Their rule
sets MUST be these exact sets; they cannot be weakened by configuration:

| Action | Required kinds | Additional conditions |
| --- | --- | --- |
| genesis | none | no observation is invented |
| freeze | environment, prestage | result digests equal new operation |
| release | source-writers, target-writers | both writer_count=0 |
| issue | source-writers, target-writers, environment, prestage | both zero; stage refs match operation |
| observe-activation | source-writers, target-writers | source=0, target=1 |
| hard-accept | source-writers, target-writers, hard-acceptance | source=0, target=1; checks/window pass |
| renew | source-writers, target-writers, environment, prestage | target=0 in PERMIT_ISSUED, otherwise 1; source=0 |
| revoke | none | preserve writer declarations, never imply stopped |
| fail | none | preserve all preceding facts |

For renew, stage refs equal immutable operation refs. It does not re-label an
environment change as compatible. The hard-accept rule must set its minimum to
at least policy.hard_window_seconds, and all three participating records must
cover the common hard window. This is a generic supplied-data check; complete
business acceptance adapters and operational recovery are later work.

## 4. Schema-2 registry, events and permits

Registry envelope is exactly `{schema:2,registry_id:ID,events:[Event,...],
registry_digest:H}`; self digest excludes registry_digest. Event is exactly:

```text
{sequence:positive-int, previous_hash:H, kind:ActionKind, action:Action,
 authorization:Authorization, policy:Policy, evidence:[Evidence,...],
 admitted_at:T, state:State, event_hash:H}
```

Event hash is `D({registry_id,sequence,previous_hash,kind,action,authorization,
policy,evidence,admitted_at,state})`. Evidence is stored sorted by kind. Sequence
starts 1 and is contiguous; first previous_hash=Z, others name predecessor
event_hash. `admitted_at` is canonical UTC serialization of supplied now, and
cannot decrease. Embedded policies/authorization/evidence make historical
admission auditable, not authenticated. Validate each historical admission at
its own admitted_at, not today's now; expiry does not corrupt old history.

State has the exact schema-1 state fields:

```text
{epoch,phase,active_host,active_generation,active_permit_digest,hosts,operation,
 automatic_failover_allowed:false,automatic_rollback_allowed:false}
```

Operation has all schema-1 operation fields, plus `source_identity_digest:H`.
All operation refs are complete at freeze except release_digest=null.
Source/target and parent/target generations differ. Release sets release_digest
to the release event's evidence-set digest; it then stays immutable. All other
operation fields are immutable. `active_permit_digest` is null or H. State
validation reuses schema-1 state/role checks with the explicitly different
schema-2 transitions below; schema-1 transition checks do not change.

Action is one of these exact objects (`schema` always 2):

```text
genesis: {schema,kind:"genesis",registry_id:ID,initial_state:State}
freeze:  {schema,kind:"freeze",operation:Operation}
release: {schema,kind:"release"}
issue:   {schema,kind:"issue",issued_at:T,expires_at:T}
observe-activation: {schema,kind:"observe-activation"}
hard-accept: {schema,kind:"hard-accept"}
renew:   {schema,kind:"renew",issued_at:T,expires_at:T}
revoke:  {schema,kind:"revoke",permit_digest:H,reason:ID}
fail:    {schema,kind:"fail",reason:ID}
```

No arbitrary state patch is accepted. Genesis takes registry=None and exactly
one initial ACTIVE writer, operation=null and permit=null, epoch=1. It records
a caller declaration, not a process observation. A store cannot import an
arbitrary history as genesis. Subsequent actions are reduced deterministically:

| Event | Prior phase | Result and epoch |
| --- | --- | --- |
| freeze | ACTIVE | FREEZING, epoch+1; new unique operation id across entire history; source/parent equal prior active host/generation; target inactive; clear prior permit |
| release | FREEZING | RELEASED, same epoch; source RELEASED and target RECOVERY_TARGET, active host/generation null, permit null |
| issue | RELEASED | PERMIT_ISSUED, same epoch; same zero-writer roles, new permit digest |
| observe-activation | PERMIT_ISSUED | VERIFYING, same epoch; target sole declared ACTIVE_WRITER, target generation; current unexpired permit required |
| hard-accept | VERIFYING | ACTIVE, same epoch; preserve target writer and permit; current unexpired permit required |
| renew | PERMIT_ISSUED, VERIFYING, final ACTIVE | same phase/epoch, preserve roles/operation, replace permit digest |
| revoke | PERMIT_ISSUED, VERIFYING, final ACTIVE, ROLLBACK_REQUIRED | ROLLBACK_REQUIRED, same epoch; clear current permit only; require complete operation and matching nonnull permit |
| fail | any phase except ROLLBACK_REQUIRED | ROLLBACK_REQUIRED, same epoch; all state fields except phase unchanged |

All non-source/target roles are identical to predecessor. Freeze changes only
operation, epoch, phase, active_permit_digest and target role to RECOVERY_TARGET;
source stays ACTIVE_WRITER and target's prior role must be PREPARED_OFFLINE,
HIBERNATED_STANDBY, RELEASED or RECOVERY_TARGET. Fresh environment/prestage
evidence is still mandatory; ACTIVE_WRITER, UNKNOWN and RETIRED refuse. When the preceding completed operation names the
new source as its target, source_identity_digest must equal that completed
operation's host_identity_digest. Final
ACTIVE retains completed operation provenance; a later freeze may start a new
operation. Initial ACTIVE cannot renew/revoke or authorize a launch.

Revoke preserves active_host/generation and every host role even when target
is still declared running. Revoke from ROLLBACK_REQUIRED is only permission
invalidation, not recovery; a second revoke with a new token fails once null.
Token replay is a separate store operation and can return the old receipt.
No action exits ROLLBACK_REQUIRED, clears writer facts, proves a process stopped,
restores source, cancels after release, performs failback or repairs a store.
Unknown/recovery actions fail closed; full operational recovery belongs to S07.

Schema-2 permit has the exact schema-1 permit fields plus:

```text
{source_identity_digest:H, predecessor_snapshot_digest:H,
 action_digest:H, authorization_digest:H, evidence_set_digest:H}
```

Its schema=2; permit_digest is its self digest. Target host/generation,
operation/id/epoch, plan/release/environment/prestage, both physical identities,
executable/hash/command_kind/argv bindings must match the complete operation.
For issue/renew `issued_at == admitted_at == now` as instants and
`0 < expires_at-issued_at <= policy.permit_policy.max_lifetime_seconds`.
Expiry is explicit, finite and bounded by 86400 seconds. Renewal must have
expires_at strictly greater than the previous permit's expires_at and a
different permit digest. Its previous permit may have expired; explicit fresh
evidence, new authorization and current predecessor are still mandatory. No
legacy document retrofit or TTL inference. Expiry/revocation deny new launch,
not kill running processes or clear their declarations.

No circular hash: a new permit refers to the PREDECESSOR registry digest and
the action, authorization and evidence digests; it does not contain the new
event hash or successor registry digest. Construct permit first, put its digest
in successor state, hash event, then hash registry. Keep prior permit bytes
unchanged forever. Issue/renew events reconstruct their permit deterministically
from their own raw inputs; verification checks state.active_permit_digest
against that reconstructed object. Later events reference it through state.

Checkpoint keeps the schema-1 exact five fields; snapshot_digest hashes the
schema-2 envelope without registry_digest. Prefix verification checks the full
prefix; an exact CURRENT checkpoint must match the complete current registry.
Schema-2 verify_permit/evaluate_launch require that exact current checkpoint,
current active permit and eligible phase, just as schema 1 does. Gate retains
schema-1 fields with schema=2; request fields stay unchanged (target physical
identity remains host_identity_digest). Renewal invalidates the old permit and
old gate even with unchanged epoch. A prefix/successor or local content hash
cannot be promoted to an authenticated current checkpoint.
The supplied raw permit must equal the complete permit reconstructed from its
current issue/renew event, including all five new reference fields, not merely
match operation fields or active_permit_digest. Launch permit policy is exactly
`{schema:2,max_lifetime_seconds:positive-int,allowed_command_kinds:[ID,...]}`,
with the limits above; a full event Policy is not a launch-policy substitute.

## 5. Pure proposal and caller authorization

Policy is exactly:

```text
{schema:2, trusted_checkpoint:Checkpoint-or-null,
 authorized_principals:[ID,...], max_authorization_seconds:positive-int,
 permit_policy:{schema:2,max_lifetime_seconds:positive-int,
                allowed_command_kinds:[ID,...]},
 hard_window_seconds:positive-int,
 evidence_requirements:{ActionKind:Requirements,...}, policy_digest:H}
```

Policy digest is self digest. Principals number 1..64, command kinds 1..256,
both duplicate-free. Maximum authorization and permit lifetimes are 1..86400;
hard_window_seconds is 1..86400. All nine action kinds are required keys in
evidence_requirements, with the rule sets in section 3.2. hard_window_seconds
is deployment policy; no hardcoded fleet/window is silently supplied. Exact
checkpoint is null only for genesis. Historical events bind the then-current
checkpoint, not an assertion that it is current today.

Authorization is exactly:

```text
{schema:2, authorization_id:ID, principal:ID, registry_id:ID,
 operation:ID-or-null, epoch:positive-int, predecessor_snapshot_digest:H,
 action_digest:H, evidence_set_digest:H, policy_digest:H,
 issued_at:T, expires_at:T, authorization_digest:H}
```

Self digest is authorization_digest. Principal must be allowlisted, all refs
match the current proposed action, evidence and policy. issued_at<=now<expires_at
and `0 < expires-issued <= max_authorization_seconds`. For genesis operation=null,
epoch=1 and predecessor_snapshot_digest=Z; for freeze use new operation id and
new epoch; otherwise current operation id/epoch (operation=null is allowed only
for fail from initial ACTIVE). Evidence binding has no role in empty sets.
Authorization_id is an opaque audit reference, not a store idempotency token.

The caller owns provenance of policy, descriptor and evidence. A descriptor is
an authenticated caller's scoped input, NOT proof of the named human's identity.
Matching a principal name, hash or authorization window does not authenticate
the data. A caller who supplies invented descriptors can build structurally
valid fixtures; the library makes no contrary claim. No booleans substitute
for the raw descriptor and exact predecessor/action bindings.

```python
def propose_event(registry, action, *, evidence, authorization, policy, now): ...
def verify_proposal(proposal): ...
```

For non-genesis, revalidate the full raw schema-2 predecessor plus the exact
checkpoint in policy. Do not accept schema 1 or verifier summaries here. Validate
action, policy and authorization, derive binding, verify raw evidence, reduce
state, construct optional permit, append exactly one event and verify the full
candidate. No mutation of inputs; outputs are fresh builtin JSON trees.

Proposal exact fields:

```text
{schema:2, predecessor:Registry-or-null, action:Action,
 evidence:[Evidence,...], authorization:Authorization, policy:Policy,
 admitted_at:T, event:Event, registry:Registry, permit:Permit-or-null,
 proposal_digest:H, <five false flags>}
```

Self digest is proposal_digest. Evidence is canonically sorted. Permit is
nonnull only for issue/renew. `verify_proposal` recomputes propose_event with
the embedded raw inputs and admitted_at, compares every field and digest, and
returns exactly `{schema:2,proposal_valid:true,proposal_digest:H,
predecessor_snapshot_digest:H,snapshot_digest:H,<five false flags>}`, never a
checkpoint or permission.
`propose_event` and schema-2 registry validation share an internal single-event
reducer; historical validation must not recursively call full propose_event
and revalidate every prefix. Use one bounded forward state replay; cumulative
canonical bytes hashed to check predecessor snapshot prefixes are additionally
limited to 128 MiB per call. Exceeding that budget refuses, rather than allowing
unbounded repeated prefix work. Action/authorization/policy/evidence hashes bind the exact
action, operation and predecessor, not just a loose plan id.

For observe-activation/hard-accept, reconstruct and validate the current permit
at supplied now using current policy's permit policy and exact predecessor;
it cannot admit an expired/revoked permit by referencing a historical event.
Renew inspects the old permit structurally and its time bounds without requiring
it to be unexpired. Event policy may tighten lifetimes/allowlists but cannot
relax the mandatory schema rules.

## 6. Explicit local store API and filesystem model

```python
class AuthorityStore:
    def __init__(self, root, *, allowed_parent, protected_roots): ...
    def initialize(self, genesis_proposal, *, operation_token): ...
    def read(self, *, trusted_checkpoint): ...
    def commit(self, proposal, *, expected_head, operation_token): ...

def commit_event(store, proposal, *, expected_head, operation_token): ...
```

`commit_event` delegates to AuthorityStore.commit, with no different semantics.
Constructor does path validation only; no creation. root, allowed_parent and
protected_roots are explicit absolute normalized filesystem paths, not config
keys. protected_roots is a list/tuple of 1..64 explicit paths; empty rejects.
No HOME, working-directory default, real registry path, environment lookup or
platform path discovery. root must be a strict child of an existing allowed_parent,
and neither root nor allowed_parent may overlap any protected root. Existing
ancestors of protected roots must be inspectable; a missing suffix is allowed.
Use existing inode-aware overlap helpers, including conservative casefold/NFC
alias refusal; compare actual physical directory identities and fail closed
when lookup is ambiguous. Existing root is always refused by initialize, even
if empty. Constructor/read/commit may open an already initialized root.

This backend supports POSIX local filesystems with O_NOFOLLOW, dir_fd-relative
operations, fcntl.flock and working file/directory fsync. It is one cooperating
local Owner store. No NFS/SMB/cloud-sync, quorum, hostile ancestor mutation or
power-loss guarantee beyond the tested OS/filesystem contract. Caller must
explicitly select a protected owner-controlled local parent; path spelling alone
cannot establish filesystem semantics. Unsupported primitives/errors reject.
Directories must be owned by current uid, mode 0700; final files mode 0600,
owned by current uid, regular, st_nlink=1. No devices, FIFOs, sockets, symlinks,
hardlinks or nested child mounts. Compare st_dev through store tree. Ancestors
above allowed_parent must be non-symlink directories; do not require those
system-owned ancestors to be 0700.

Open and retain validated parent/root directory fds with O_DIRECTORY|O_NOFOLLOW;
walk components no-follow, fstat identity before use, use dir_fd operations and
recheck root/parent identity before publication. A changed path identity blocks
publication. This is defense in depth, not a sandbox against root or a malicious
concurrent same-uid process. Cooperating writers obey the lock.

Every read uses no-follow fd + fstat (before/after), regular/single-link/owner/
mode/device checks, and a max+1 byte bounded read, then exact JSON parsing. Every
write uses exclusive creation mode 0600. Existing immutable objects are never
overwritten: verify exact canonical bytes and type if already present. A hash
collision or inconsistent existing name blocks. No unsafe general read_json or
exclusive_json helper may be used as a substitute for fd-safe store operations;
reuse their canonicalization/schema concepts, not weaker pathname I/O.

Layout (only these names are created or selected; unknown entries are never
adopted or deleted):

```text
root/
  local.lock
  authoritative-head
  snapshots/<registry_digest>.json
  permits/<permit_digest>.json
  commits/<commit_digest>.json
  .pending-<operation_token>-<slot>
```

Slot is exactly `permit`, `snapshot`, `commit` or `head`. Exclusive creation
refuses a preexisting pending name, even for the same token; no overwrite,
random-name retry loop or old-partial takeover. A final identical object can
be reused without creating a new pending file. A prior committed token replays
before any new files are created.

Subdirectories are created 0700. `local.lock` is a stable empty 0600 regular
single-link file created exclusively by initialize; never deleted/replaced or
used as an owner identity assertion. Acquire LOCK_EX|LOCK_NB for initialize's
publication, read and commit; any busy/error returns StoreBusy/StoreBlocked,
no sleep, force, lock deletion or timeout takeover. Initialization exclusively
creates root before its lock, so a second initializer refuses existing root.
Reopening an incomplete root without marker is blocked, not reinitialized.

Each JSON file is canonical bytes plus one newline. Per-file limit is 8 MiB;
marker limit 4096 bytes; commit record/receipt limit 16 KiB. Validate before
serialization. Read at most 1024 committed records and 1024 snapshots, using
head references only (not a directory scan). Total bytes read per operation at
most 128 MiB; excess blocks. Orphans do not count as history and are never read
to find a newer head. Store capacity is finite; no implicit compaction/GC.

## 7. Disk records, CAS and replay

Marker exact fields:

```text
{schema:2,registry_id:ID,commit_digest:H,marker_digest:H}
```

Marker self digest is marker_digest. No other HEAD, pointer or mutable receipt
index exists. Current marker selects exactly one commit record. Commit record:

```text
{schema:2,registry_id:ID,sequence:positive-int,epoch:positive-int,
 predecessor_commit_digest:H,predecessor_snapshot_digest:H,
 snapshot_digest:H,event_hash:H,permit_digest:H-or-null,
 operation_token:ID,proposal_digest:H,receipt:Receipt,commit_digest:H}
```

Commit self digest excludes commit_digest. sequence equals event sequence;
one store commit per appended event, genesis sequence=1 with both predecessor
digests=Z. permit_digest identifies only the optional permit newly created by
this event (not the state's older active permit); all earlier permits remain
reachable through the predecessor commit chain. Snapshot prefix must equal the
preceding commit's snapshot exactly and append exactly one valid event. No fork
or truncated chain. registry_id, epoch, snapshot/event hashes and all receipt
bindings match; duplicate tokens anywhere in committed chain block.
Reconstruct each proposal from that record's event, optional permit and exact
predecessor snapshot; its digest must equal proposal_digest in record/receipt.
The chain, not an unvalidated copied proposal digest, establishes replay content.

Receipt is exactly:

```text
{schema:2,status:"committed",registry_id:ID,operation_token:ID,
 proposal_digest:H,predecessor_commit_digest:H,snapshot_digest:H,
 sequence:positive-int,epoch:positive-int,event_hash:H,permit_digest:H-or-null,
 receipt_digest:H,<five false flags>}
```

Receipt self digest excludes receipt_digest. Receipt deliberately has no
commit_digest or marker_digest: receipt is hashed first, included in commit,
then commit is hashed, then marker. Thus receipt identity cannot be circular.
The receipt's snapshot/event uniquely identify its candidate; the commit binds
that immutable receipt identity. No post-commit receipt file is needed or
rewritten. A prepared record can contain status=committed bytes before selection;
those bytes are NOT a committed receipt unless reachable from authoritative-head.

expected_head is exactly `{commit_digest:H,snapshot_digest:H}` for commit.
Its snapshot must equal proposal.predecessor.registry_digest, its commit must
equal the current validated marker selection. Genesis initialize uses implicit
Z/Z only because there is no prior marker, not a caller-selected bypass.
read's `trusted_checkpoint` is mandatory and externally supplied; it must name
the exact current snapshot or read refuses. On success read returns exactly
`{schema:2,head:ExpectedHead,registry:Registry,active_permit:Permit-or-null,
receipt:Receipt,<five false flags>}`. Active permit is reconstructed/compared
with the immutable reachable permit object, null when state permit=null. Read
does not reject a structurally valid history because its active permit expired;
launch validation separately checks current time. It never creates a checkpoint.

Commit validates its raw proposal again under the local lock, including embedded
exact checkpoint and admitted_at. No implicit commit-time clock: a caller must
create a fresh proposal with its explicit now for a new admission. The store
cannot detect wall-clock delay or transport staleness and does not claim to.
The caller must supply authenticated current time/control provenance at the
actual admission boundary; local persistence is not that authentication.

After validating current marker/entire referenced chain, check operation_token:

1. If found in committed history with the same proposal_digest, require supplied
   proposal to pass full recomputation, and supplied expected_head to equal that
   record's predecessor pair (Z/Z for genesis replay). Return the EXACT stored
   Receipt, even if later commits have advanced the head. Do not CAS against
   today's head, reissue, rewrite receipt or change a timestamp. Genesis replay
   uses commit with that Z/Z expected_head, not initialize (which always refuses
   an existing root).
2. If found with different content/proposal digest or changed predecessor, refuse
   TokenConflict. Re-authorization or changing now changes content, not a replay.
3. If not found, enforce current expected-head CAS and proposal predecessor
   equality; stale/forked heads refuse HeadConflict, then persist one new event.

Content digest equality is insufficient alone: proposal must fully recompute.
For a token absent from history, commit rejects a genesis proposal even with
Z/Z expected_head; only initialize can create genesis in a fresh root.
An orphan with the token never counts as committed replay. Same-token retry may
reuse byte-identical prepared objects only after exact validation and a still
valid CAS; it does not promote them by discovery. Replay does not claim today's
permit validity or production permission.

## 8. Unique linearization and durability

Under the stable local lock, use this exact write order for initialize/commit:

1. Fully validate paths, inputs, current chain, replay/CAS and all output sizes.
   Initialize exclusively creates root, subdirectories and local.lock; fsync the
   lock, each new directory and allowed_parent before publication. Failure leaves
   a blocked incomplete root; never recursively delete/reinitialize it.
2. For each new permit (if any), snapshot and commit record in that order:
   create a unique `.pending-<token>-<slot>` inside root; write complete bytes
   with checked short-write loop; fsync file; read back exact bytes and schema;
   publish immutable destination using `os.link` with dir_fd and
   follow_symlinks=False (exclusive destination); unlink ONLY the owned pending
   name; require final st_nlink=1; fsync destination directory and root. If a
   destination exists, verify its exact bytes/type/single-link state rather than
   overwrite it, then fsync that existing file, its destination directory and
   root before selecting it. Reusing an orphan does not waive durability.
   The transient two-link state must be gone before proceeding;
   a crash leaving it blocks until an explicitly authorized future repair.
3. Create owned pending marker, write and fsync it; read back exact candidate
   marker. Revalidate lock/root identities and expected current marker bytes.
4. `os.replace(pending_marker, "authoritative-head", ...dir_fd...)` is the ONLY
   linearization point. For genesis it creates the marker; otherwise atomically
   replaces only that fixed filename. Immutable snapshots, permits and commits
   have no independent commit authority.
5. fsync root directory, then reopen marker and fully validate selected record,
   snapshot, referenced objects and predecessor chain. Confirm exact proposed
   head and receipt. Only then ACK by returning Receipt.

Directory/file fsync errors are not ignored as portability exceptions. Writes
and ACK are separate. Read/replay of a previously unacknowledged selected head
first validates all references, then fsyncs referenced files, their directories
and root, and rereads marker under the lock before returning a successful
receipt. This durability barrier does not replace/advance the marker or finish
an uncommitted proposal; it only establishes durability of the already selected
valid bytes. Failure to establish it is StoreDurabilityUnknown, never success.

Crash/error semantics at EVERY create/write/file-fsync/link/unlink/dir-fsync/
marker-replace/readback/ACK boundary:

| Boundary | Reopen result |
| --- | --- |
| before marker replacement | fully valid predecessor only, or blocked if required files have unsafe link/type state; genesis without marker blocked |
| incomplete owned partial / unreferenced prepared objects | never selected, never auto-completed; predecessor remains authoritative if valid |
| replacement happened, directory durability not confirmed | commit is unacknowledged; reopen may see complete old or complete new head; only validated selected head plus successful durability barrier can be returned |
| after root fsync, before readback/ACK | validated new head can be returned/replayed after barrier; original caller has no successful receipt until ACK |
| after ACK | exact new receipt replays; later heads do not change it |
| marker missing/corrupt, referenced object missing/altered, chain broken, unsafe file, unknown durability | blocked; no head guessing, permit result or source action |

Use `StoreNotCommitted` only when replacement has definitely not occurred;
`StoreCommitUnacknowledged` when replacement occurred but readback/ACK failed;
`StoreDurabilityUnknown` when persistence outcome cannot be established.
Each derives from StoreError(SafeError) and exposes only a stable code, plus
`commit_outcome` enum `not_committed`, `committed_unacknowledged`, or `unknown`.
Other exact subclasses: StoreBusy, StorePathError, StoreBlocked, HeadConflict,
TokenConflict; these prepublication failures have outcome not_committed (read
errors use unknown). No exception embeds raw data, path, token, authorization,
OS error string or successful receipt. Preserve original error as internal
cause only when its text will not be serialized by CLI/reporting.

Cleanup is bounded to this invocation's known pending filenames whose open fd
and lstat device/inode still match and nlink=1; never follow links, scan-delete,
unlink unknown locks, remove final objects, rewrite old receipts, restore an
old marker or force completion. If safe cleanup cannot be established, leave
partial and report blocked/unknown. Never claim a local lock/marker provides
remote freshness, distributed fencing or evidence that source/target stopped.

## 9. Verification and exit criteria

The paired implementation plan defines tests-first tasks and exact files. Exit
requires every refusal, route, digest relation, replay/CAS conflict and crash
boundary above to have a generated-fixture regression; concurrent local writers
must produce exactly one commit for distinct tokens sharing an expected head.
No test reads live authority, starts services or reads credentials. Pure modules
are tested with I/O/process/network/clock discovery replaced by failing sentinels.

Retain all 141 baseline tests (139 pass and two named external opt-in skips in
the default environment). Add no external dependency. Full default suite,
release allowlist check, exact-SHA spec review then quality/security review,
fresh wheel/sdist privacy/member checks and isolated installed-wheel regression
are distinct evidence. Real dependency regressions belong to the parent final
candidate check and must not be reported as passed from opt-in skips.

No claim of full recovery, authenticated control-channel delivery, real guard,
complete restore/environment support, live authority adoption, production
migration or publication follows from S02. S03 supplies control-channel freshness
and real guard adaptation; S04 onward covers restore/environment; S07 supplies
operational recovery. This is an engineering handoff inside the already-scoped
offline work, not a repeated user approval gate.
