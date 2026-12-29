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

## Two-host handoff / 双机交接

在新机的私有目录里运行。只用自己核验过的本地清单，不要填入密码、令牌或会话内容。
本例选择固定镜像，不追平后续增量。如果不能接受这段数据差异，请停止并另做同步方案。
工具只检查本机路径、挂载点、两个摘要字符串及操作人填写的状态，不计算镜像哈希、
探测远端或授予启动权限。每一步都要重新取证；不要复用上一步的结果。

Run inside a private directory on the target. Use only trusted inputs, never credentials.
This recipe freezes one verified image; later changes are excluded. Stop if you need a delta.
Only local paths, mount points, digest equality and operator assertions are checked.
This does not hash images, probe hosts, authorize launch or replace the existing safety gates.
Refresh observations for each phase.

```sh
umask 077
python -I -m trasporto check-handoff --example > handoff.json
python -I -m trasporto check-handoff --phase prepare --evidence "$PWD/handoff.json" --json
```

模板默认不通过（退出码 2）。根据现场证据编辑文件，逐步替换阶段名。
The blank template deliberately fails (exit 2). Edit it from observations and replace the phase in order.
Indexes in blockers start at zero. Exit 0 only covers the selected phase.

1. **prepare** — 保持新机停写。分别核验源镜像和新机收到的镜像，将同一归档两端的
   SHA-256 小写值填入两个摘要字段。逐条检查定时任务的工作目录、可执行文件、授权和回退演练。
   在 required_paths 填入非空的绝对物理路径列表，在 mounts 填入所需挂载根（无需挂载才留空）。
   核实实际卷身份。对缺失项先排查空格、括号、旧路径和已退役文件；未查清前不要标记已解决。
   Keep the target off. Independently verify the original and received archive; enter both lowercase SHA-256 values.
   Check scheduled paths, executables, authorizations and rollback rehearsal. Supply nonempty absolute physical
   required_paths and all required mount roots (empty only if none). Verify volume identity separately.
   Reconcile quoting, renamed paths and documented deletions before declaring loss.
2. **switch** — 两端都应停写，核对旧机的自动重启和调度已禁用，确认没有旧写入者再按现场规程启动新机。
   Stop both writers. Fence old restart paths and schedules; independently verify quiescence before authorized startup.
3. **accept** — 旧机保持停写，新机运行。分别检查 GitHub 私有资源读取、浏览器登录、
   Telegram 实际双向消息和备份回读。失败时先停新机并隔离其写入，保留新数据，核对差异并获准后才恢复旧机。
   Keep the source fenced. Verify target GitHub access, browser login, a real Telegram round trip and backup readback.
   On failure fence the target first, preserve its changes and reconcile before authorized source recovery.
4. **retire** — 移除临时启动器，走正常入口重启并重做验收，按保留策略保存回退镜像。
   Remove temporary startup helpers, restart normally and repeat acceptance. Retain recovery media per policy.
