# Manual operation guide

This is an offline planning guide, not permission to migrate a live deployment.
S07 functions produce fixture-scoped reports and inert steps. They do not execute
service commands, send messages, create remote authority or automatically recover
a host. A JSON plan is not an authenticated proof context.

## Library entry points

The new operator functions are `make_manual_operator_plan`,
`verify_manual_operator_plan`, `compare_tail_metadata`, `plan_failback` and `make_terminal_receipt`
in `trasporto.operator`. Continuous acceptance is `evaluate_acceptance` in
`trasporto.acceptance`. The old guard-shadow functions keep their separate API.
These entry points are development code, not verified usage examples.

The controller must construct a `FixtureAcceptanceContext` from selected raw S06
inputs. Post-activation fixture observations use a `PostActivationFixtureContext`
with an independently selected `FixtureObservationSource`; a historic FREEZING
observation must not be relabeled as a current active-target observation.
`derive_required_checks` derives the complete required set from explicit inventory.
The lower-level continuous-window algorithm is unauthenticated mathematics, not
a substitute for the proof-bearing evaluator. Do not feed its report back as proof.

There is deliberately no command that accepts arbitrary JSON and executes the
manual steps. Host-specific observation providers and active policy stay private.

## Before the source stops

1. Select exact package and tool bytes, official capability records, physical host
   identities, full resource and writer inventories, and the independent control
   checkpoint. Keep deployment choices outside the public repository.
2. Bind one operation, generation, Packet, capture-set and plan. Preserve original
   archives as audit evidence; native database generations remain authoritative.
3. Complete restore, relocation, environment reconciliation, dependency rebuilds,
   quarantine handling and full readback in the authorized target namespace while
   the source is online. A staging proof cannot certify relocated formal roots.
4. Reconcile every required resource, provider, agent, configured channel and cron
   instance. Credential presence alone does not establish working authentication.
5. Compare complete freeze-watermark metadata before stopping the source. Tail
   output contains paths, digests and modes only. Any unexplained change requires
   a new freeze and capture; never overlay runtime databases or credentials.

## Short manual handoff

1. Obtain current operation-specific authorization and independently fresh facts.
2. Have the operator stop the source using the exact selected official command.
3. Obtain fresh zero observations for every required source writer class; an
   unreachable source is unknown, not zero.
4. Record source release and obtain a new, unexpired target permit through the
   existing authority path. A local report grants no permit.
5. Have the operator perform the authorized target install/start. Official gateway
   installation may itself start a service; it is not passive preparation.
6. Obtain fresh target activation and physical-root observations. Compare exact
   wrapper, executable, environment and service argv with the selected plan.
7. Evaluate continuous common coverage of at least 900 seconds for every required
   check. Two endpoints do not prove continuity; gaps, failure or unknown facts
   stop acceptance. Multiple target processes are not multiple active hosts.
8. Release business work only through separately authorized operational control.
   Evaluate the independent 24-hour soft window after hard acceptance; a soft
   result cannot repair a missing hard window or modify Scheduler state.

These steps describe future operator responsibilities. This candidate has not
performed them against a live source, target, provider or channel.

## Failure, cancellation and return migration

Always record actual source and target writer facts, outstanding permits,
temporary plaintext and copied-key status, keep-awake ownership, the responsible
operator and exactly one next action. Unknown or residual state remains blocked.
Do not automatically start the old source after any failure or partial publication.

A return after target activation is a new migration: use a strictly higher epoch,
new operation and generation, fresh capture-set and permits, target quarantine,
new materialization/readback and new hard acceptance. Keep unique data. Never merge
Session, cron offsets or runtime databases from two active generations.

Cleanup concerns only positively identified task-owned unchanged resources.
Unknown paths, replaced inodes, original keys, ciphertext inputs and quarantine
data are not disposable. Process identifiers alone do not prove ownership. The
library makes no secure-erasure claim for SSD storage.

## Fixture hard-accept persistence

`trasporto.authority_events.propose_s07_fixture_hard_accept` creates the explicit
`trasporto-s07-fixture-hard-accept-proposal-v1` envelope. It requires the selected
raw `PostActivationFixtureContext`, a current independent checkpoint and the
existing action authorization; a continuous-window summary alone is insufficient.
`verify_s07_fixture_proposal` recomputes the envelope from that context.

The existing `AuthorityStore` accepts `s07_contexts` as pairs of proposal digest
and exact `PostActivationFixtureContext`. Supply the selected raw contexts again
when reopening the fixture store: commit and replay require them. The store keeps
the complete envelope once in `envelopes/<proposal_digest>.json`; its commit
record contains only the digest reference. Commit records remain limited to 16 KiB,
envelopes to 8 MiB, and all reads retain the operation-wide byte budget. Missing
or modified envelopes are refused, and the original raw context is still required.
The store retains its CAS, marker and
operation-token path. Legacy records remain legacy and do not certify S07.

`ManualFixtureContext` and `TerminalFixtureContext` independently select the
inputs for manual plans and terminal receipts. These objects and the store path
are fixture APIs, not a live migration controller or permission to stop/start a
host. Source-level fixture tests do not certify an installed distribution or live
migration. Private adapters must use a newly pinned installed distribution for
release validation; the previous wheel cannot contain these new modules.
