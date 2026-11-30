# S06 Relocation, Environment Lock and Fixture Materialization Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. This adopted plan runs in the sole authorized isolated producer worktree; no delegation.

**Goal:** 在已接受 S05 之后实现 R02/R11/R12 的字段级 relocation、最小环境 capture/compare 与 fixed-action rebuild plan，以及零激活的多 physical roots fixture 物化。

**Architecture:** 三个 focused 公共模块，复用已接受 S04/S05 schema、预算、currentness、filesystem、readback。计划纯计算，执行只有 operator-constructed fixture contexts；每 root durable journal/CAS，最终 actual roots 独立复验。无安装器、registry 或服务。

**Tech Stack:** 既有 Python stdlib / unittest / JSON / hashlib 和已接受 fixed providers；没有新依赖、下载或网络。

---

状态：**ADOPTED IMPLEMENTATION CONTRACT**；本合同不预填测试结果。规格见同目录 `relocation-environment-materialization-specification.md`。同范围授权已存在，依赖满足后的具体代码／schema对账不再请求重复批准；真实机器副作用仍不在 S06 范围。

## 0. 实现前依赖对账与文件归属

- 先获得实际 accepted S05 exact clean SHA、公开版本、分发 bytes、接口和严格 schemas，再在 parent-owned 候选目录锁定 adopted S06 spec/plan；仅在指定隔离候选写产品。
- 特别对账 S05 PUBLIC source capture/seal 返回的 trust vector、immutable transfer/restore raw inputs、full content/DB/Git/mode/link manifest、projected quarantine/proof、ownership cleanup、constructor-bound currentness/freeze、directory durability、no-clobber、native memory/scratch limits。不能 import 准备稿中的猜测方法。
- 若 inherited record/method 与本稿假设不同，按已授权范围改 adopted spec 并重新绑定；缺 capability 是工程 blocker，不是假造新 User gate。S05 未被接受时仅允许当前私有准备，不进入下列 task 代码。
- 公共仓库位置由 parent 指定隔离 worktree；不在移动 `.worktrees/public-release` 私自开始。以下路径均相对此后获准的公共 candidate root。

| 文件 | 责任 |
|---|---|
| `src/trasporto/relocation.py` | closed records、pure pointer plan、owned fresh output CAS/write/readback |
| `src/trasporto/environment.py` | selected fixed probe 数据收集、strict compare、有限无执行 rebuild plan |
| `src/trasporto/materialize.py` | pure multiroot plan、fixture transaction journal/CAS、actual roots verification/blocked closeout |
| `tests/s06_fixtures.py` | 只生成受测试 tmp root 内的多资源/多架构/多 root/raw accepted S05 输入与故障 hook |
| `tests/test_relocation.py` | 文档/字段/历史不变/CAS/安全路径与失败行为 |
| `tests/test_environment.py` | 四入口、版本/engines/SQLite、selected resources/reauth/finding、无执行 rebuild plan |
| `tests/test_materialize.py` | journal/currentness/zero-writer/quarantine/峰值/partial publication/proof rebind |
| `tests/test_s06_installed.py` | installed-wheel generated 全链及独立读回；不读取 live target |
| `docs/relocation-environment-materialization-specification.md` | adopted generic public contract，无私有机器路径／用户名／旧 IDs |
| `docs/relocation-implementation-plan.md` | adopted generic plan；公开前去除 private routing details |

schemas 按 actual accepted 仓库惯例写最少对应 closed schemas；不为每个内嵌对象单造文件。只在 release allowlist/README 必要处增加模块和文档。私有未来 `profiles/relocation-rules.json`、`profiles/machine-profile.json` 模板、`adapters/environment_probe.py` 由本次 producer 在明确的新文件 allowlist 内实施；模板保持 inert，不改变 consumer/dependency。

## 测试约定与生成 fixture 合同

每任务：新增具名失败用例 → 精确命令证明 intended RED → 实现所列最小算法 → 同命令 GREEN + 相关回归 → 检查 diff 后只提交该任务文件。RED 不能是无关 fixture/import typo。保留失败与修复的实际记录；本计划不预填结果。

`tests/s06_fixtures.py` 新增 test-only helper，非既有 provider API：

```text
s06_fixture(root, *, root_count=2, source_arch='x86_64', target_arch='arm64')
    -> Fixture
# root 为 unittest TemporaryDirectory。独占创建 source, restored, formal parents,
# old deployment, quarantine parents, external-root 与 outside-sentinel。
# Fixture.documents/rules/machine_profile/selection/source_lock/target_lock/
# environment_policy/restored/final_roots/inventory/materialization_policy
# 均为 adopted exact schema 的 raw docs，所有 trusted hashes 在 mutation 前算。
# Fixture.staging_context()/materialization_backend(fail_at=None, replace_at=None)
# 返回固定 fixture contexts，提供 constructor-bound currentness 与独立回读。
# backend.calls 记录固定动作；不提供通用 execute(argv)。
# Fixture.expected_inputs 是严格 {documents,rules,machine_profile,trusted_plan_digest}。
# Fixture.verify_unchanged() 对比 source/input/key/history/identity/outside sentinels。
```

故障 hook 只由测试 constructor 选择，名称为 `journal-intent-open/file-fsync/dir-fsync`、`quarantine-before/after`、`publish-before/after`、`readback-before/after`、`journal-completion-file-fsync/dir-fsync`、`receipt-before/after`；不得序列化到生产 plan。两 roots 与四 roots 各生成一次，全正例覆盖 protected history、empty dirs、完整 modes、Git/DB/link 内容；不要手工伪造所有 accepted S05 valid 输出，完整链必须调用实际 PUBLIC source/restore APIs。

具体验证例（未来测试代码，不在本 preparation 执行）：

```python
from trasporto.relocation import plan_relocation
from trasporto.integrity import SafeError
from s06_fixtures import s06_fixture

f = s06_fixture(self.root)
f.rules[0]['before_document_sha256'] = '0' * 64
with self.assertRaises(SafeError):
    plan_relocation(f.documents, f.rules, machine_profile=f.machine_profile)
f.verify_unchanged()
```

## Task 1 — actual S05 reconciliation 与 strict type/digest 边界

**Files:** 三模块的记录验证/纯入口；`tests/s06_fixtures.py`；三 test 文件的 schema 用例；adopted docs。

- [ ] 固定 accepted S05 及实际 provider/currentness/platform signatures。写下每项 inherited schema 的真实版本/来源 hash/required fields；`resolved inherited record` 全部解析成真实 refs，未解析任何一项即停止代码任务，不允许 permissive object fallback。
- [ ] 添加 `test_unknown_schema_and_extra_fields_refuse`、`test_duplicate_keys_nonfinite_bool_limits_refuse`、`test_exact_file_hash_not_canonical_digest`、`test_raw_plan_input_tamper_refuse`、`test_wrong_packet_parent_vs_capture_plan_refuse`、`test_future_parent_digest_cycle_refuse`、`test_fixture_scope_cannot_be_field`。参数化每个 closed record、数值字段与 scope。
- [ ] Run `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -p test_relocation.py -v`，再分别 `test_environment.py` 和 `test_materialize.py`；各保存 intended RED。
- [ ] 复用 actual strict parser/digest/Binding validators，定义规格 §3/5/6 最少 closed records；pure plans 留完整 raw inputs 和重算域，constructor 绑定可信选择。实现 schema dispatch 与统一 SafeError；解析阶段无 filesystem mutation/provider call。
- [ ] 同三命令 GREEN，跑 inherited schema/integrity/profile 回归。检查输入摘要/字段类型/未知字段与 signatures 一致，commit `feat: define strict S06 fixture contracts`。

## Task 2 — 精确 JSON pointer relocation 纯计划

**Files:** `relocation.py`、`s06_fixtures.py`、`test_relocation.py`。

- [ ] 添加 `test_root_and_suffix_component_mapping`、`test_multiple_same_document_rules_share_before_bytes`、`test_pointer_escaping_unicode_spaces`；refusal cases：`test_missing_array_append_root_pointer_refuse`、`test_duplicate_overlapping_pointer_refuse`、`test_unknown_critical_absolute_path_refuse`、`test_document_and_value_cas_refuse`、`test_staging_as_final_root_refuse`、`test_stable_identity_and_history_rule_refuse`、`test_source_prefix_lookalike_refuse`。正例还比较完整未改字段和历史 exact hashes。
- [ ] Run `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -p test_relocation.py -v`；保存 RED。
- [ ] 按规格 §4 实现 `plan_relocation`：严格匹配文件/旧值→解析 RFC6901 existing string leaf→组件级 source suffix→已锁 final physical root→完整 critical field reconciliation→保护集对照→一次派生所有 changes/输出 hash。非敏感 path 值才入 diff。unknown/machine-local secret/binary/config capability 形成 blocker，不能全局 replace 或 sourceHome symlink。
- [ ] 同命令 GREEN；在每个 negative 前保存 trusted 输入，在 plan 后独立逐字节比较原始 documents、Memory/Session/receipt/identity、quarantine raw rows 不变。不得只比较 change count。
- [ ] commit `feat: plan exact field relocation without history rewrites`。

## Task 3 — bounded CAS 应用与身份安全清理

**Files:** `relocation.py`、`test_relocation.py`；仅在 actual shared helper 缺失时极小修改已有 durable helper，不建新框架。

- [ ] 添加 `test_apply_outputs_expected_final_paths`、`test_no_follow_and_parent_identity_races`、`test_apply_plan_raw_input_drift`、`test_all_documents_verified_before_publish`、`test_fsync_noclobber_fail_closed`、`test_unknown_inserted_entry_not_removed`、`test_original_key_and_input_untouched`、`test_currentness_freeze_expiry_at_each_boundary`。fault 注入第一/最后文件 write、file/dir fsync、CAS/publish、cleanup；existing empty/nonempty/symlink/dangling/hardlink/portable alias/mount/cloud/forbidden root 均拒绝。
- [ ] Run exact `test_relocation.py` discover；保存 intended RED。
- [ ] 实现 `apply_relocation` 重算 plan/raw inputs/digests，验证 `staging` constructor bounds/currentness，ledger-owned 新目录写出 canonical bytes，逐项 file+dir fsync/独立读回，整棵派生输出 no-clobber。逐文档更改不会授权修改原 fresh restore。任何 partial/publication-unknown 保留证据、不出成功 receipt、不自动重试；cleanup 仅 unchanged owned identity。
- [ ] 同命令 GREEN，加 accepted S05 path/durability/ownership 回归；每个 injection 独立验证 outside/source/key/history sentinel。unsupported native fsync/noclobber 明确拒绝，不用 mocked success 代替平台能力。
- [ ] commit `feat: apply relocation in identity guarded fixture outputs`。

## Task 4 — selected environment capture/compare 与四入口

**Files:** `environment.py`、`s06_fixtures.py`、`test_environment.py`。

- [ ] 添加 `test_selected_inventory_exact_set`、`test_capture_uses_fixed_operator_probe_only`、`test_account_shell_and_terminal_override_separate`、`test_fish_zsh_agent_gateway_contexts_distinct`、`test_plugin_skill_source_revision_build_lock`、`test_credential_presence_without_contents`。生成 runtime/tool/plugin/skill/lock/user-script/shell/editor/app/model 各 selected 资源；拒绝 unknown/absent/not-on-path/failed/untrusted/unreachable required 项，保留 optional/not-selected 的真实状态。
- [ ] 添加 R02 cases `test_unknown_source_release_refuse`、`test_target_newer_blocks_no_downgrade`、`test_target_older_needs_exact_source`、`test_same_version_wrong_tool_hash_refuse`、`test_cross_arch_target_digest_independent`、`test_compatible_requires_independent_exact_evidence`、`test_node_engines_and_builtin_sqlite_not_version_only`；required reauth/external link/finding closure/expiry/head/Packet/physical-root mismatch 逐项拒绝。
- [ ] Run `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -p test_environment.py -v`；保存 RED。
- [ ] 实现 `capture_environment` strict selection 与 fixed probe result join，observations 区分 raw 事实/来源 scope；`compare_environment` 按规格 §5 检查 exact selected 集合、版本与独立工具/capability证据、实际四入口解析链、selected plugin/skill/revision/lock/config、credential presence 与另行授权 closure、每个 external link availability。拒绝历史锁升级 field ready、caller 自填 closed/PASS；输出只 comparison/readiness-false，不执行配置或业务自检。
- [ ] GREEN 同命令，断言 recording probe 从未读取 universal vars/history/full env/secret content，未 run shell configs、登录、发帖、连接服务。commit `feat: compare selected environment locks across execution contexts`。

## Task 5 — 无执行 native rebuild 与目标 wrapper 计划

**Files:** `environment.py`、`test_environment.py`。

- [ ] 添加 `test_intel_to_arm_plans_native_rebuild_no_binary_venv_copy`、`test_fish_plugins_functions_aliases_completions_editor_selected`、`test_default_shell_registration_terminal_alignment_order`、`test_target_wrapper_paths_and_escaping`、`test_no_source_home_literals_in_rendered_wrapper`、`test_reauth_is_not_presence_pass`、`test_no_generic_argv_install_or_service_action`、`test_unknown_plugin_revision_blocks`。wrapper 路径含空格、单引号、Unicode；newline/NUL/path injection 拒绝。使用不同 sourceHome 与 targetHome 作为实际 oracle。
- [ ] Run exact `test_environment.py` discover；保存 RED。
- [ ] 实现 `plan_environment_rebuild` fixed RebuildAction DAG，preserve/registration/shell/Terminal/native-build/wrappers/reviewed-config/reauth/context-verify 顺序与具体 selected version/arch/hash/locks。源码内固定 Fish/zsh renderer 只能处理经测试的目标路径 escaping，不 eval 用户内容；结果为 inert artifact/plan，不 source/执行。选定可兼容 patch 必须引用独立证据，不能 default warning。
- [ ] 同命令 GREEN；断言无 PATH fallback、Homebrew 全量安装、chsh/launchctl/osascript/网络、copy source binaries/venv/node_modules；四入口仍分列。commit `feat: plan bounded native environment rebuild without execution`。

## Task 6 — 多 root plan、zero-writer 与真实峰值

**Files:** `materialize.py`、`s06_fixtures.py`、`test_materialize.py`。

- [ ] 添加 `test_plan_fixed_final_roots_and_restore_raw_bindings`、`test_quarantine_exact_scope_retains_unique_data_no_merge`、`test_zero_writer_all_categories_required`、`test_authorization_root_scope_packet_epoch_refuse`、`test_fixture_backend_rejects_live_paths`、`test_floor_cannot_be_reduced`、`test_per_filesystem_peak_and_unknown_refuse`、`test_cross_root_alias_mount_symlink_refuse`、`test_changed_freeze_policy_not_relaxed`；所有 invalid plan 断言没有 materialization/source/target mkdir/backend action；仅规格 §10 的固定完整验证 child/exclusive verification scratch 是明确的内部例外。
- [ ] Run `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -p test_materialize.py -v`；保存 RED。
- [ ] 实现 `plan_materialization` raw restored/coverage/relocation/env/guard/独立 trust 对账、PhysicalRoot pin、精确 old/unique quarantine inventory、fixed root 顺序与严格 Authorization/evidence requirements。按实际 S05 conservatively retained peak 加所有 S06 共存树/journal/verify scratch；逐 filesystem 与不可降 accepted floor 取 max。明确 rename-only/copy 模式能力，不凭 compressed sizes。
- [ ] 数值 oracle：单盘已接受 S05 peak120；S06 共存增加 relocation30、retained unique20、new final copy50、verify scratch10、metadata5、reserve5，峰值240；floor260 则 free259拒绝/free260可过，floor200仍需240。第二盘需150/free149始终拒绝，无论第一盘多空。原部署占用不从既有 conservative threshold 中偷偷减除；分别测 rename-only 无 copy50的190和 cross-copy240。unknown/null/bool/overflow拒绝。
- [ ] GREEN 同命令，相关 relocation/environment/S05 budget 回归后 commit `feat: plan guarded multiroot fixture materialization`。

## Task 7 — per-step durable journal/CAS、partial拒绝与 actual-root proof

**Files:** `materialize.py`、`test_materialize.py`。

- [ ] 添加 `test_two_and_four_root_publish_full_readback`、`test_every_journal_publish_fsync_fault_blocked`、`test_partial_multiroot_never_success`、`test_journal_fork_corruption_unknown_refuse`、`test_restart_only_uses_exact_durable_journal_no_auto_promote`、`test_replaced_namespace_and_unknown_child_preserved`、`test_withdraw_plan_requires_scope_identity_and_zero_writer`、`test_post_rename_failure_publication_unknown`。对每个 root 和每个 hook 注入一次，不用只测第一个 root；恢复模式只生成计划，不自动启用。
- [ ] 添加 `test_actual_roots_content_db_git_modes_emptydirs_links_rechecked`、`test_relocation_environment_inventory_guard_actual_root_mismatch`、`test_staging_projection_proof_invalid_after_copy_or_rename`、`test_same_dev_ino_clean_close_cache_not_trusted`、`test_new_actual_root_proof_packet_head_schema_owner_fk`、`test_unresolved_decision_or_raw_audit_only_blocks`。exact link vector 与内容 digest，不能只比数量。历史 quarantine decisions 全字段保持不变。
- [ ] Run exact `test_materialize.py` discover，保存 RED。
- [ ] 实现 `materialize_runtime` 按规格 §6.2 固定顺序：constructor fixture sandbox/currentness/platform→fresh zero-writer/授权→durable intent→逐 root CAS quarantine/retain readback→fresh publish/fsync→durable completion→actual roots 独立全量读回→NEW target proof→journal head→receipt。actual provider/readback 操作仅通过已接受 S05/S04 narrow API，不能凭本计划发明 SQL/官方 flags。每个 boundary 重验现时 Packet/head/epoch/freeze/身份/剩余预算。整链不赋 permit、不执行服务。
- [ ] GREEN 与所有 injection 独立 sentinel assertions；identity drift 或 partial 不做不受信递归清理，保留 quarantine/原 key/未知 entry。所有 receipt `activation=false,activation_allowed=false,writers_started=[]`、operational_ready=false；fixture成功仅 formal-runtime-materialized synthetic。commit `feat: journal fixture publication and rebind actual root proofs`。

## Task 8 — generated 全链、installed wheel、exact candidate 回验

**Files:** `test_s06_installed.py`、公共 docs/release allowlist/README 必要位置；实际证据在本次显式选择的 producer-owned candidate evidence root，不污染历史准备原始文件。

- [ ] 通过实际 PUBLIC S04/S05 capture/传输/restore APIs 生成小/中/多 root synthetic 环境，调用 S06 relocation/environment/materialization，再外部独立读取最终 roots 全部文件/目录/modes、DB typed rows/schema/integrity/FK、Git refs/index/worktree、link向量与身份。必要外部工具只用 parent 已验证的显式路径，不下载、不靠 live HOME 配置；missing 标 NOT RUN/SKIP。profile1/lab exact5 与 profile2 accepted5/accepted9 分开，不混报。
- [ ] Run `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -v`；保留实际 test counts、unexpected skip/failure、source/fixture/generated-real-tool 区分。按 actual build pipeline 构建新 wheel/sdist，检查 exact allowlist、license/provenance/private path/credentials/history。只在 parent 的新隔离环境安装，不切消费者 pin。
- [ ] 从 checkout 外使用该隔离环境的绝对 Python 路径，unset PYTHONPATH 并 `-I -m unittest discover -s <copied-installed-test-root> -p test_s06_installed.py -v`；脚本在调用前核对实际 installed module origins/bytes/package metadata。复制的测试只可 import installed package，不插入 checkout `src`。对实际平台能力的拒绝与跨 filesystem 限制如实列，不把 mocked fsync/provider 结果当实测。
- [ ] producer selftest 后锁 exact candidate，由 parent 按既定流程做规格和质量/安全 review，修复重新绑定全部受影响证据。验收 R02/R11/R12 离线证据与 S08 existing requirement aggregation，保留 S07 readiness 和 S09/S10 未实施；无真实 shell修改/登录/rebuild/quarantine/formal-root publication、Gateway/Channel/Cron/production adoption。STOP BEFORE ANY UPLOAD；本合同不声称后续 GitHub publication 已获授权。
- [ ] commit `test: verify installed S06 fixture chain and immutable history`；parent 在依赖与证据满足后采纳，不追加同范围 User 确认。

## 自审、退出与具体尚缺项

覆盖映射：R02→Task1/4/5/8；R11→Task1/2/3/6/7/8；R12→Task1/4/5/6/7/8；inherited R28预算/freeze/cleanups→Task3/6/7；staging-proof-invalid→Task7。schema/currentness trust/平台诚实性贯穿 Task1、3、4、6、7。

已解析的技术依赖与运行限制：accepted S05 actual schemas/API/clean candidate/完整 raw readback+独立 trust vector；实际 S04/S05 constructor currentness/FS durability/no-clobber/native worker limits；适用 exact official Node engines+SQLite/provider兼容证据；真实 fresh source/target/shell/plugin revision/credentials/link 数据；实际 formal-root 新 proof provider。前两项在编码前对账，后三项分别以生成 fixture 验证算法、在真实 S10另取证；不能把历史 42-entry 当 fresh 现场值。不存在额外产品方向或重复批准问题。

本 adopted 实现必须完成所有八项任务的实际测试、候选构建与锁定。最终 receipt 分列真实测试计数与缺失项，保持 `activation=false,writers_started=[]`；不沿用历史 preparation_only/code_admitted=false 的准备状态。

Task5 adopted amendment: MachineProfile.wrapper_selection 为四字段 closed 显式选择；RebuildPlan 携带两份惰性 wrapper 内容与精确 hash。源 Home 只作已知排除比较；目标 node/entry/Home 必须 join 独立 target context/provenance/capability 与 root policy。缺失/额外字段、raw drift、alias、空格/单引号/Unicode 和 newline/NUL/CR 注入均有独立测试；无执行权限扩大。

Task6/7 actual amendment: full typed TreeEntry inventories, ProjectionDocument exact-file authentication and fresh actual-root observation schemas resolve actual S05 interfaces. Recovery remains a fixed readonly inspector/inert withdrawal proposal, no automatic restart, merge or rollback. The affected Git tool hash and publication helpers are included in fresh source/installed/full native regressions. Task8 additionally verifies the legitimate state-config → independently selected workspace-root reference without requiring the field target root to equal the document storage root.

Task7/8 actual amendment: independent constructor-selected physical target identity
reader and exact authenticated operation/tool/argv/service joins precede any
publication. Whole-operation time includes raw recomputation/strict validation;
real expiring64KiB hashing starts no next read. The inherited fixed transport
metadata and Git readback helpers are explicitly in new review scope. Git fixed
diff.autoRefreshIndex=false preserves both main and linked raw index bytes.
The exact installed engines grammar includes `<25` without permissive fallback.
The sole inherited CLI-test version literal is updated a7 to a8 with external
old/new hash accounting; all other inherited test bytes remain unchanged.

Task6/7 stage reconciliation: SOURCE stays online with separately authenticated
complete current raw writer facts. Only TARGET has the inherited target-writers
zero requirement; source release/dual-zero permission remains S07/S10 and
evidence.py is unchanged. New source-online positive and constructor-selected
unknown/nonzero/missing target/source negatives precede any journal publication.
The finite reached Git readback graph carries the same deadline into config
hashing and post-child stdout reads/owned diagnostic cleanup.

Checklist items above define review obligations, not a mutable control-plane
status. Actual producer counts, RED/GREEN records and exact candidate/artifact
bindings are recorded in its external receipt/report. Independent acceptance
and any adoption remain separate Controller actions.

Task7/8 selected-target amendment: exact a2a3 generated/installed behavioral RED
showed stale successful external availability and internal link vectors could
survive actual readback/receipt drift. Add the minimum closed independently
constructor-selected fixture target observations and fresh exact target/link
proofs before journal, actual readback and both receipt boundaries. Preserve the
inherited target-text digest domain and never follow arbitrary/live symlinks.
The actual two80B/128B recursive hash RED additionally requires remaining-byte
checks before the next file open in the new S06 snapshot helper. Verify missing,
extra, duplicate, unknown/bool limits, combined target budgets, exact/one-short
boundaries, same-bytes replacement inode, content/kind/chain changes, vanished
selected targets, internal-link drift and real post-first-chunk expiry. Bind new
source/installed full suites, exact native5/full versus separate native9 runs,
complete actual-root observations and final package/contract locks to the new
commit. Previous candidate successes remain intermediate evidence only; no
adoption, activation or upload is authorized by this amendment.
The same finite recursive reader audit additionally requires actual pre-content
path-byte refusal, aggregate symlink-text bytes and first-expiring-real-scandir-
entry stop. These are narrow S06 snapshot integrations with unchanged inherited
module defaults/schema bytes, and are part of the new candidate review scope.


## 同范围修复附录：S06-OPERATION-DEADLINE-01

先保存 exact e4a875 installed 六条实际路径 RED 与 control，再对有限可达调用图做完整审计，新增回归断言“第一真实操作到期后没有后续真实 work”，不能只断言最终 SafeError。已识别的完整 registry/guard/evidence/raw-restore 算法在固定 child 中原样执行，受相同 absolute deadline、stricter caps 与 single-owner WNOWAIT cleanup 监督；原 reader/auth 顺序通过闭合 next-stage gate 保留。详细协议与 plan_materialization 独立临时区例外以规格 §10 为准，其余三个 planner 无 child/no mkdir。所有原 schema、受保护 capture/inventory/coverage/evidence 与已接受 raw policy 保留；继承测试/helper 仅有规格 §11 的 construction-time 例外与 §12 的单个确定性 chunk 方法例外，逐行差异与旧字节单独归档。

补足 early scalar、late input/output codec/hash、delegated validation/readback/copy/loop、fractional remaining、stricter SOURCE/TARGET caps、malformed/drift/stale/reader order、protocol tamper、child 内真实 hash 延迟与 child/thread 回收。新增一个固定内部模块，实际 package resource 数为 53，不修改旧测试来维持历史 52。最终 code/docs/tests 一起 commit 冻结后，才从 exact archive 构建 wheel/sdist，fresh installed -I-B 验证所有 resource bytes，分别跑完整 source/native5、installed/native5、private80、native9 capture1/restore2/S06 genuine chain1；实际计数/失败/skip 和所有开发失败日志独立留存。producer lock 与 source/contracts/private/artifact/evidence/protection/history locks 完成后，交 Controller 新 SPEC→QUALITY→QA；本 producer 不采纳、不上传、不启动 S07。

Deadline repair acceptance additionally covers fixed two-round tick-local supervision, fresh environment context eligibility/fallback, cumulative IPC caps, idle-content tamper and pinned-directory race refusal, shared absolute worker entry deadlines and unconditional finite thread/child collection. Fixture defaults remain 60 seconds; only the existing four-root complete functional positive independently selects 120 seconds from fresh S04/S05/S06 construction under specification §11. Original 60-second failure evidence is retained and is not a PASS claim. Independent SPEC and QUALITY must re-review every changed helper; STOP BEFORE ANY UPLOAD.


The final repair additionally verifies complete newline-framed parent replies under real concurrent partial writes, mutation after local serialization, and equivalent same-pass predecessor checks without dropping post-reader integrity. Preserve every failed diagnostic and profile; the explicit four-root fixture allowance in specification §11 supersedes the later controller-added universal 60-second positive constraint, without changing library defaults, accepted raw policies, the finite two-round lifetime or watchdog cadence. Final code/docs/tests are frozen together before exact archive builds and fresh full source/installed/native checks. Counts and residual headroom are reported from actual frozen results; no intermediate targeted PASS grants adoption or publication.

### Final same-scope repair integration

Use the single fixed paired complete-frame pipe transport described in specification §10. Preserve standalone file-protocol defaults and every mapped protocol attack oracle; do not add another transport or cache. Recheck the shared retained-PGID sampler/reaper and both primary expiry and independent cleanup uncertainty. Then run the unchanged current/default-60 positives, all strict deadline/resource/fault controls, and the explicitly selected n4/120 complete functional assertions on stable source. Archive and line-map the three construction-time fixture/test exceptions and the fourth single-method deterministic chunk exception; the new controls must prove independently selected SOURCE/raw/TARGET minima and no later real work after deterministic expiry. Freeze one new exact candidate only after the stable targeted batch, then build from its exact archive and run full source/installed/private/native checks. Experimental schema/codec/bytecode-cache and two-tick lifetime proposals are not product implementation. No test timing allowance is authority, activation, adoption or permission to upload.


### Raw-verifier dual-fact closure (§12)

Before implementation, archive exact failed-candidate source/docs/tests and old
locks read-only. Change only the fixed raw verifier's finally composition to
preserve an actual primary budget refusal AND independent unknown retention,
without extending its deadline or changing algorithms/caps/defaults. New focused
real-worker tests must show behavioral RED on the exact old installed candidate,
then GREEN for known/unknown retention, normal complete verification and a cleanup
refusal with no primary budget failure.

The one inherited real-chunk method uses the explicit deterministic test-only
clock fault in §12; preserve every original safety assertion and regex, all old571
methods, and an exact fourth byte-exception line map. Separately map only the
newer615d target1 control to fresh TARGET60/command60 versus SOURCE/raw120, with
clock+61 after the first real shape and its accurate target60 method name. Do not claim the original
one-second path passed. For this TEST-ONLY newer control correction, run SOURCE
and fresh INSTALLED13 (fixture5/raw4/outer4); prior153 other PASS results are
historical component evidence, not new-candidate acceptance. Product53 resources
must equal61fb bytes, and the final full608 reruns all adjacent controls. Only then
freeze a new exact candidate and build NEW uniquely named artifacts/locks for
fresh full source/installed/private/native matrices. Old failed-candidate outputs
remain historical and are never overwritten. No adoption, production, S07 or
upload follows from a test result.
