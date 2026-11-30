# S06 字段重定位、Environment Lock 与多根离线物化规格

状态：ADOPTED IMPLEMENTATION CONTRACT。R02/R11/R12及相关R10/R28；仅离线fixture，完成与验收由exact producer/reviewer receipts确定。

## 1. 范围、输入与依赖

实际接受的 S05 raw records、validators及currentness/physical/deadline边界已在独立contract reconciliation lock解析；实现不得使用准备占位符。S06仅开发临时fixture引擎，不授予生产或真实迁移权限。

当前环境要求与 42 项源机入口 inventory 作为独立输入。该源证据时间为 2026-11-03T01:51:33.124464+00:00；37 项版本探针通过、5 项当时 PATH 不可见。Fish 后续修复回执另存。都不是 fresh target proof；不把 42 作为未来资源数量常量，不自动强装完整 Brew/global npm/pip 清单。

## 2. 最小公共模块与接口

沿用 existing integrity、受支持 subprocess、S04/S05 filesystem／currentness／budget primitives。业务模块为 `relocation.py`、`environment.py`、`materialize.py`；本次截止时间修复另增加一个仅内部使用的固定验证模块 `s06_validation.py`，其精确例外见 §10；每个模块独立职责，无新 registry、插件系统、通用安装器、daemon、服务或第二控制面。

以下四个签名来自锁定设计，保持不变：

```text
plan_relocation(documents, rules, *, machine_profile) -> RelocationPlan
apply_relocation(plan, *, expected_inputs, staging) -> RelocationReceipt
plan_materialization(restored, final_roots, *, inventory, policy) -> MaterializationPlan
materialize_runtime(plan, *, trusted_plan_digest, evidence, authorization, backend)
    -> MaterializationReceipt
```

新增、已按实际S05合同采纳的明确接口：

```text
capture_environment(selection, *, probe, binding, policy) -> EnvironmentLock
compare_environment(source, target, *, policy) -> EnvironmentComparison
plan_environment_rebuild(comparison, *, machine_profile, policy) -> RebuildPlan
```

`plan_relocation`、`compare_environment`、`plan_environment_rebuild` 仍为内存/只读有限规划，不 mkdir、不运行子进程、不改 shell 或账号。`plan_materialization` 不修改 source/staging/final/quarantine 命名空间；它仅为完整继承验证使用 §10 的固定验证子进程与 exclusive owned 临时区例外，不接受 caller 命令；`capture_environment` 只调用 operator 构造的固定 probe，unit/fixture probe 与实际探针标记分开，不能由 JSON 选命令。`plan_environment_rebuild` 只列动作，不执行安装、shell 注册、账户设置、登录或服务。S06 `materialize_runtime` 只接受 backend 构造时限定的临时 fixture sandbox；没有可切换的 JSON `real=true`。未来 live backend 准入须 S10 separately authorized contract，不能把 fixture receipt 升格。

`expected_inputs` 是严格对象 `{documents,rules,machine_profile,trusted_plan_digest}`；函数重新计算 raw inputs 及 plan，不能只比调用者自填的摘要。`staging` 是 operator 构造的非序列化 filesystem/currentness context，限制已接受 S05 fresh output 的实际身份及本次 fixture sandbox。`backend` 同样为 operator 传入的固定 filesystem/readback/currentness context；manifest 不允许 module、callable、SQL、脚本、env 或 argv。

## 3. 共同校验、摘要域与严格记录

以下为 adopted S06 closed records；未知字段／schema、重复 JSON key、NaN/Infinity、bool 冒整数、非法 UTF-8、超 bytes/depth/items 拒绝。`?` 表示必须存在但允许 null 的字段，不是任意缺省；字段表外无 extensible dictionary。所有数组唯一键、上限与确定顺序受 policy 约束。`Digest` 为 64 位小写 SHA-256；`Relative` 是经过实际 accepted safe-relative validator 的非空路径；`Timestamp` 必含 timezone。文件 SHA-256 与 canonical document digest 明确区分，不互换。无隐式时钟或无限预算。

复用实际接受的 Binding 与 Packet/freeze/current checkpoint schemas，绝不在此另造同义格式。`Binding` 含当次 operation/generation/source/target/epoch 及完整 Packet/capture-set 关系；approved parent plan 与 capture plan 是不同摘要域。此处 `resolved inherited record` 表示编码前必须解析为已接受版本的完整 raw schema，未对账时**不能验证成功或 admission**。

| 类型 | 精确字段与含义 |
|---|---|
| File | `logical_root,relative_path,bytes,sha256,mode`；bytes 非负非 bool；mode 仅已接受安全 POSIX 范围，不悄悄剥特殊位 |
| PhysicalRoot | `root_id,path,host_identity_digest,filesystem_id,parent_identity_digest,expected_identity_digest`；path 最终绝对物理路径，fresh 目标 expected_identity_digest 可 null |
| BindingRefs | `binding,packet_digest,capture_set_digest,checkpoint_digest,freeze_policy_digest,freeze_watermark_digest`；binding 为 Inherited<Binding> |
| Document | `document_id,root_id,relative_path,kind,bytes,sha256,content`；kind 只 `current-config-json`；content 为完整原始 JSON，严守大小／深度 |
| RelocationRule | `rule_id,document_id,pointer,source_root_id,target_root_id,before_document_sha256,before_value_sha256,after_kind`；after_kind 只 `physical-root-path`；pointer 必 RFC6901 |
| ProtectedEntry | `root_id,relative_path,sha256,kind`；kind 只 memory/session/receipt/historical-tool，保护整个文件 exact bytes |
| StableIdentityField | `document_id,pointer,before_value_sha256`；保护稳定身份字段，不把允许 relocation 的整个当前配置文件冻结 |
| PreservedPath | `document_id,pointer,root_id,resource_id,before_value_sha256`；明确允许保持不变的当前路径，必须对所选资源/物理 root 独立核对 |
| MachineProfile | `schema,binding_refs,source_roots,final_roots,protected_entries,stable_identity_fields,preserved_paths,critical_documents,budgets,expires_at`；schema `trasporto-machine-profile-v1`；critical_documents 是 document_id 精确集合 |
| RelocationChange | `rule_id,document_id,pointer,before_document_sha256,before_value_sha256,after_value_sha256,before_value,after_value`；值限定非敏感绝对路径 |
| Finding | `finding_id,resource_id,code,required,status,evidence_digests`；status 只 open/closed/not-selected；不接受 reason 自报替代 proof |
| RelocationPlan | `schema,inputs,input_digests,changes,findings,blockers`；schema `trasporto-relocation-plan-v1`；inputs 完整 documents/rules/machine_profile |
| RelocationReceipt | `schema,binding_refs,plan_digest,input_digests,document_outputs,protected_entries_digest,findings,actual_staging_identity_digest,activation,activation_allowed,writers_started`；两 activation 字段均 false，writers 空 |

`budgets` 精确为 `{max_document_bytes,max_depth,max_items,max_path_bytes,max_total_input_bytes,max_output_bytes,max_scratch_bytes,max_memory_bytes,max_log_bytes,total_seconds,command_seconds,max_clock_skew_seconds,freshness_seconds}`。整数严格正且有限；total/command seconds 用已接受严格有限数值模式，command 不大于 total；constructor 验证 policy 上限和已接受下界。不从 JSON 获得可执行身份／实际内存强制能力／可信 now。继承 S05 更强限制不能被这些数值削弱；无需命令的纯规划也预算 hash/parse/work。

摘要 DAG：原始锁定输入 + Controller 独立选择的 S05 bytes/receipt vector → relocation plan → relocation receipt + fresh environment locks → comparison/rebuild plan → materialization plan → 每步 journal → actual-root verification → materialization receipt。每个 child 只引用已存在的前驱，不包含自己的 digest 或未来 parent receipt。精确文件 hash 由外部 artifact receipt 固定；本地旁置 hash 不是认证。

## 4. R11：精确字段 relocation 与变更前 CAS

1. `documents` 精确命中 rules 声明的当前配置文档，no-follow 读取并对原始完整 bytes/hash 做 CAS；每 rule 的 pointer 是已存在 string leaf，拒绝 create-on-missing、array `-`、重复/重叠 pointer、未知转义、空根 pointer。不从 raw text 全局 replace。
2. source_root/target_root 必在已验证 MachineProfile；用路径组件比较，旧值须等于 source root 或其严格后代，不能把 `/fixture/root2` 当 `/fixture/root`。只把此**运行关键字段**映射到最终 physical formal root，再附原相对后缀；拒绝 `..`、NUL、symlink/mount/portable alias 或未知 root。相同 source suffix 无歧义；最终 target 已在第一次 restore 前固定，staging 绝不写成服务根。
3. `before_document_sha256` 对 exact 原始文件；`before_value_sha256` 对 canonical JSON string bytes。多条同文档规则共用同一原始 before hash；一次内存派生后 serialize deterministic canonical JSON，记录输出 exact bytes/hash。所有变化的 plan 完整由 raw inputs 重算，任意 plan/output field 被改拒绝。
4. critical_documents 全量遍历其结构中的绝对路径字符串。每个运行关键绝对路径要么由精确 rule 覆盖，要么在 preserved_paths 精确声明且匹配 source/final root 映射及独立资源语义；未知 root、不能证明非关键的绝对路径或遗漏 critical document 都阻断。历史／自由文本只保留 bytes，不扫描后擅自重写。敏感配置不进入通用 Document 输入，分入 presence/reauth；若必需处理凭据正文而缺专项授权／受支持 backend，则 blocker。
5. ProtectedEntry 整文件字节及 StableIdentityField 指定的 Agent/Telegram ID 字段不变；即使路径看似旧也拒绝改写 Memory/Session/receipt/旧工具。原始／恢复 quarantine 决策及 cache 不作 relocation；历史 decision path 的运行含义未闭合必须保留 blocker，不能偷偷重写 path/file-generation。
6. apply 前、每个 document exclusive write/fsync/no-clobber CAS 边界后及 receipt 前重验父目录／文件身份、current Packet/head/epoch/freeze、有效期和 source/input/final/forbidden-root 不重叠。原始恢复输入保持 immutable；输出只在 owned 新 fixture staging 派生。先生成并完整验证所有替换文件再发布整棵派生 staging；无法安全保证多文件可用性时返回 blocked/partial，不冒称全局原子。
7. 机器二进制、venv/node_modules、LaunchAgent、Keychain、Browser、SSH、Tailscale 和账号登录不走字符串修复；输出 rebuild/reauth finding。禁止伪造 sourceHome symlink 兼容层。

## 5. R02/R12：环境数据与最小 capture/compare/rebuild plan

### 5.1 Closed records

| 类型 | 精确字段 |
|---|---|
| Selection | `schema,resources,contexts,required_external_roots,credential_requirements`；每资源是 `{resource_id,kind,required,purpose,version_policy_id}`；kind 只 runtime/tool/plugin/skill/lock/user-script/shell-config/editor-config/app/model；contexts 固定 fish-login/zsh-login/agent-exec/gateway-config |
| EvidenceRef | `sha256,producer_id,subject_digest,observed_at,expires_at,scope`；scope 只 fixture/generated-real-tool/historical/field；必须外部可信向量认证 |
| ResolutionHop | `path,kind,sha256,architecture`；kind file/symlink/wrapper；不执行 wrapper 内容 |
| ResourceObservation | `resource_id,status,version,architecture,resolution_chain,install_source,source_revision,build_manifest_digest,toolchain_digest,lock_digests,capability_evidence,context_results`；version 等未知字段存在且 null；status passed/absent/not-on-path/probe-failed/untrusted-source/unreachable；context_results 每项 `{context,status,resolved_file_sha256,evidence_digest}` |
| ShellObservation | `account_default_shell,registered_shells_digest,terminal_profile_digest,terminal_override_kind,terminal_override_shell,fish,zsh`；override kind none/shell/custom-command/unknown；fish,zsh 各 `{version,executable_digest,plugin_sources,functions_digest,aliases_digest,completions_digest,reviewed_config_digest,wrapper_digest,login_evidence_digest}`；plugin_sources 各 `{id,source,revision,content_digest}`；override 未解析自定义命令须阻断，不能只看 SHELL |
| Presence | `resource_id,present,owner,mode,stat_identity_digest,observed_at`；present 可 null 表未知；只用于 credential/stat，不含 secret bytes/hash/value |
| ExternalRoot | `root_id,physical_root,available,link_vector_digest,evidence_digest`；available null 拒绝 required |
| EnvironmentLock | `schema,binding_refs,selection,host_identity_digest,platform,architecture,observed_at,expires_at,resources,shell,external_roots,credentials,evidence_scope`；schema `trasporto-environment-lock-v1` |
| VersionPolicy | `policy_id,resource_id,mode,source_release,target_release,accepted_target_tool_digests,compatibility_evidence_digest`；mode exact/verified-compatible；未知 release null 不通过；exact 模式兼容证据可 null |
| EnvironmentPolicy | `schema,binding_refs,source_lock_digest,target_lock_digest,version_policies,toolset_digest,capability_policy_digest,required_contexts,accepted_evidence_digests,forbidden_roots_digest,budgets,expires_at` |
| EnvironmentComparison | `schema,binding_refs,source_digest,target_digest,policy_digest,resources_digest,findings,blockers,compatible,operational_ready,activation,activation_allowed,writers_started`；schema `trasporto-environment-comparison-v1`；operational_ready 和 activation 均 false |
| RebuildAction | `action_id,kind,resource_id,target_root_id,desired_version,desired_architecture,source_digest,lock_digests,verification_requirement_digest,depends_on` |
| RebuildPlan | `schema,binding_refs,comparison_digest,machine_profile_digest,actions,blockers,executable,activation,writers_started`；schema `trasporto-environment-rebuild-plan-v1`；executable/activation false |

每个 schema 未显式列名时按类型名对应 `trasporto-<kebab-type>-v1`；复用内嵌 record 不再单设 schema。所有引用的 policy/evidence 完整 raw 文档由 accepted context 提供并重验 exact selected digests，不能单靠传入一条 digest 认定 PASS。EvidenceRef 不发明信任源。固定作用域为 fixture 的 Lock 即使 compatible=true 也不能变成 field ready。

### 5.2 比较规则与重建语义

- source release 未知／不能可靠解析即阻断；OpenClaw 目标高于源即阻断，低于源只计划干净目标 exact-source 安装，实际恢复准入要求相同。不得计划降较新目标／自动升级源来绕过。其他选定工具默认 exact；verified-compatible 必须有独立、exact source/target/arch/tool hashes 的适用兼容证据，不接受字符串 compatible/warning。相同 version 不同未选定 tool digest 仍阻断。跨架构二进制 hash 本应不同，只接受分别独立锁定和验证的目标原生 executable/package 摘要及 provenance/toolchain，不把 source hash 强加目标或放过未知 hash。
- 分别绑定 CLI 解析链与 Node/npm、Gateway 的配置 Node/OpenClaw、managed Codex、Python 项目解释器/venv/locks。Node 同时校验所选发布的 actual engines 与官方 SQLite 能力 receipt；仅 `node --version` 或系统 SQLite 不能证明 Node 内置 SQLite 可用。核心、CLI、plugin、managed runtime 分开版本轴。历史 engines 和版本只能作为案例；当前选择必须重新核对官方受支持合同。
- plugin/skill 记录实际 ID/来源/revision/完整构建清单/依赖锁，不用目录名或入口 hash 代替整包。required Fish plugin 来源未锁 revision/content 阻断；functions/aliases/completions 和选择的 Helix/其他 editor 设置单列，不能仅发现 Fisher 就通过。App 与 CLI、模型程序与模型 ID/digest 分开。
- source Intel → target ARM 的 fixed plan 是目标原生重建：selected runtime/tool/plugin 原生部分/venv/依赖安装来自 pinned source 与 lock，target-selected tool digest 和验证 requirement 固定。绝不 copy binary/venv/node_modules。Homebrew 只选所需项，不 whole-upgrade；Brewfile 是线索，不能代替 runtime lock。
- `account_default_shell` 与 Terminal profile override 独立；不能由 Agent shell 或 SHELL 推断。fixed actions 先 preserve-reviewed-config，再 verify-shell-registration，plan-align-account-shell，plan-align-terminal-override，native-rebuild，render-target-wrapper，restore-reviewed-function-config，verify-contexts。动作只是计划；不运行 chsh／osascript／安装器。存在未决 retain/discard 冲突则 finding open。
- Fish 与 zsh wrapper 模板为源码中固定生成器，用经过校验/escaping 的 target Home、Node、OpenClaw entry 路径生成：Fish 函数使用 `command <target-node> <target-entry> $argv`，zsh 函数使用 `command <target-node> <target-entry> "$@"`。具体完整模板在 implementation test 锁定，不能拼 shell 用户字符串；拒绝 NUL/newline/不支持字符并测试空格/单引号/Unicode。不把 literal sourceHome 写入输出，不以 `.zshrc source` 代替 Fish 或新 login。Agent/服务调用 explicit runtime/path，不依赖交互 alias。
- 四入口分别核对 fish-login/zsh-login/agent-exec/gateway-config；服务只静态查选定路径、exact argv、wrapper/root/hash，在合法运行权前不启动 Gateway。shell 配置先静态选择非敏感功能；不执行用户配置来发现它，也不导出 fish universal variables、history、完整 env 或 config。credentials 只 presence/stat/owner/mode；这不足以证明已授权，required reauth finding 必须独立业务授权证据闭合。
- 每个 required external root/link 使用 exact availability vector（含 target digest/kind），缺失、不可达或同 dangling count 的替换都阻断。selected 工具缺失、PATH 不可见、probe失败、不可信来源分别保留事实。required finding closure 要适用 scope、当前 head/Packet、subject/tool/root 匹配及独立证据；自填 status=closed 不被信任。
- RebuildAction.kind 只 preserve-reviewed-config/verify-shell-registration/plan-align-account-shell/plan-align-terminal-override/native-rebuild/render-target-wrapper/restore-reviewed-function-config/reauthorize/verify-contexts；无 generic run/install-shell/script。depends_on 是有限 DAG，无未知动作／循环；不得重建 installer framework。

## 6. R11/R12：多 physical roots fixture 物化

### 6.1 Closed records 与实际依赖

`restored` 的 S06 wrapper 精确 `{restore_documents,trusted_restore_file_hashes,content_manifest,relocation_receipt,environment_comparison,expected_guard,projection_proof_refs}`。restore_documents 必须是完整 Inherited<S05 actual accepted raw restore inputs/receipt/coverage>，trusted vector 来自 Controller，不能从自身 metadata 复制。content_manifest 复用实际 S05 closed entry manifest，禁止新造缩略 summary 绕过 DB/Git/modes/link/empty-dir 验证。expected_guard 复用实际 accepted S03 exact launch subject；projection_proof_refs 是实际 S04/S05 projection 记录，标识 staging proof 非 formal-root proof。

| 类型 | 精确字段 |
|---|---|
| RootPublication | `root_id,source_staging_root,final_root,quarantine_root,old_inventory_digest,retain_entries_digest,expected_old_identity_digest,expected_staging_identity_digest`；所有 root 为 PhysicalRoot；旧不存在时 old inventory/identity 与 quarantine_root 为 null |
| MaterializationPolicy | `schema,binding_refs,accepted_restore_digests,accepted_relocation_digest,accepted_environment_digest,final_roots_digest,inventory_digest,guard_subject_digest,quarantine_scope_digest,retained_unique_data_digest,deployment_floor_policy_digest,per_filesystem_peak,forbidden_roots,budgets,expires_at`；floor 与峰值复用 actual accepted S05 strict policy，不能降低 |
| MaterializationPlan | `schema,inputs,input_digests,root_publications,actions,space,blockers`；schema `trasporto-materialization-plan-v1`；inputs 完整 restored/final_roots/inventory/policy；actions 固定有限顺序 |
| MaterializationEvidence | `schema,binding_refs,current_checkpoint,zero_writer_evidence,physical_root_observations,free_space_observations,environment_evidence,target_proof_inputs,selected_digests`；每种证据完整复用 actual accepted schemas，不信 JSON 自报 writer_count=0 |
| Authorization | Inherited<actual accepted bounded authorization>，必须明确涵盖每项 fixture publication/quarantine/retain scope、当前 Packet/host/plan/epoch/expiry；不得从一般权限推定路径发布 |
| JournalEntry | `schema,transaction_id,sequence,previous_entry_digest,plan_digest,binding_refs,action,root_id,expected_before,observed_after,status`；action 固定 prepare/quarantine/publish/verify/withdraw/blocked；status intent/durable/failed/unknown；expected_before/observed_after 是严格 `{path,identity_digest,content_digest}` 或 null |
| RootVerification | `root_id,physical_identity_digest,content_digest,database_readback_digest,workspace_readback_digest,relocation_digest,environment_digest,inventory_digest,guard_subject_digest,new_target_proof_digest` |
| MaterializationReceipt | `schema,evidence_scope,binding_refs,plan_digest,authorization_digest,quarantine_inventory_digest,retained_unique_data_digest,root_verifications,journal_head_digest,status,formal_runtime_materialized,operational_ready,activation,activation_allowed,writers_started`；schema `trasporto-materialization-receipt-v1`；scope fixture；status formal-runtime-materialized/blocked/publication-unknown；only first may have formal_runtime_materialized=true，其余 false；operational_ready/activation/activation_allowed 始终 false，writers_started=[] |

journal 只是本事务恢复证据，不是 authority HEAD 或新全局 registry；使用 accepted filesystem 排他锁/CAS，事务内唯一 next sequence 与 previous digest；sequence 从 0 开始，首条 previous_entry_digest 为 null，后续必须精确前项摘要。未知重复／分叉／损坏 journal 全部 blocked。receipt 引用 final verified journal head；journal 不引用未来 receipt。fixture success 不可作为 S07 business acceptance 或 S10 permit。

### 6.2 固定顺序与失败处理

1. 无写 pure plan 验证 raw S05 output、独立 trusted digests、required coverage、native DB unique authority、Git/Delta/modes/links、relocation/environment/finding closure。final state/workspace 等 root 集合第一次 restore 前锁定，不因 staging 改名改变。跨 roots 的祖先／子树/portable alias/同 inode、source/input/live/forbidden/key/quarantine 重叠拒绝；fixture backend sandbox 必须实际 disjoint live roots。
2. currentness 从 constructor-bound reader 取得：认证 challenge/head/epoch/Packet/physical host/freeze，真实无 reader 不得假造；fixture reader 明确 synthetic。启动前、每条 expensive/action 边界、journal/rename/fsync 后、最终 receipt 前都重新采样。JSON `now`/PASS/writer_count/authority_peer 不能选择可信源。过期等于 now、freeze 漂移、任何 unknown writer 类别即停止。
3. fresh 目标零 writer 覆盖进程、端口/listener、Channel consumer、Cron/其他 required writer；授权必须适用 exact path/scope。实际 target 未检查时不能通过。fixture 自造旧部署 inventory，明确 unique data retain set 与 divergence；unknown retention decision 不自动删。隔离范围只 old deployment roots；整机 Home、Vault、NAS、系统 runtime、其他 app 都不准入。旧 DB/Session/Cron/config/workspace 不合并，保留可独立回读的 quarantine 与 unique entries。
4. 每步先写 exclusive intent journal 文件→file fsync→parent dir fsync，再 CAS expected old directory identity/hash。用受支持 no-clobber 隔离到独占 quarantine root，重新读身份/content→写 durable completion。已有 quarantine/目标、变化的 inode/mount/祖先、unknown child 均 blocked。跨 filesystem rename 不支持时不能伪称原子；如实际 backend 提供受预算的 copy+full readback+durable no-clobber publish，则只能在 fixture 独立策略已覆盖下使用，否则 blocked。
5. 固定 root 顺序，每 root 将 verified fresh restore 的独占派生树 no-clobber 发布至 final physical root；先记 intent，CAS、publish、file+directory durability、独立 readback，才记 durable completion。不声称多 root 原子；第 N root 失败意味着整个 transaction blocked，先前已发布 roots 不产生整体成功状态。post-rename fsync/receipt failure 为 publication-unknown，不能自动 retry、提升已有内容或假装没写。
6. actual formal-root readback 重新核对所有内容/DB/workspace/Git/mode/empty-dir/link，以及合法 relocation before/after；重验实际 final paths 的环境、inventory、guard executable/hash/exact argv。required findings 未闭合一律阻断。旧 staging proof 因 relocation、copy、rename、实际文件身份/context 改变而失效，即使 dev/ino 数字偶合也不能复用；对 quarantine projection 生成新的独立 current-head/Packet/epoch-bound schema/typed decisions/integrity/FK/owner/path-file-generation proof。cache empty/source clean_close=1 不等于健康；不清/改历史决策求通过。raw-audit-only 或未决 decision/path semantics 不产生 ready。
7. 全部 roots/readbacks 与 journal durable head 完整才输出 fixture `formal-runtime-materialized`。源在真实流程中仍在线；本引擎从不 stop/start/install 服务、不设置 permit、不改业务 gate。S07 prestage-ready/tail-diff 和 S10 source-release/permit/人工 start 继续是独立合同。
8. 失败只处理 ledger-owned 且 identity unchanged 的本任务 partial/key copies；原始 key/input、ciphertext、旧 quarantine/unique data及未知插入物保留。恢复/撤回仅依据完整 journal，在授权 exact scope、fresh target-zero-writer/currentness、目标保持同一 identity、无后继 writer/变化的条件下返回 fixture withdraw 计划。不得自动递归删 formal root 或覆盖回迁；不满足任一条件时保留 blocked evidence 和 resume condition，无自动 roll-forward/rollback。

## 7. 有界性、持久化与诚实的平台限制

所有 parse/hash/copy/readback/fsync/journal/cleanup 计入同一有限 deadline；命令 deadline 不超过剩余总时间，stdout/log/rows/pages/files/depth/memory/scratch 继承已接受 policy。没有 native subprocess hard limit 时不能把 sampled RSS 描述成 kernel ceiling；policy 真要求不可实现限制则 blocker。零 exit 的 stderr discard 不伪称 byte-limit violation。无无限重试，无自动网络探针；仅清自己已记录进程组，未知 writer 不停止。

按每 filesystem、每流水阶段的实际共存项计算峰值：S05 retained inputs/chunks/assembled/restored + relocation 派生树 + old quarantine/unique-retain copy + new final-copy（若存在）+ DB/Git verify scratch + journal/metadata + reserve。`required_free_fs=max(accepted S05 conservative peak with added S06 coexistence, independently selected private deployment floor)`；不跨盘相加掩盖不足，不双减已有占用，不降低冻结下界。rename-only 与跨盘 copy 模式分别明确容量向量；unknown expansion/free space/limits 拒绝；free==required 可通过，少一 byte 拒绝。freeze/tail policy 不减弱，变化超限整次重建计划。

no-follow/exclusive-open/noclobber、file fsync、dir fsync 以及 trusted parent identity pinning 复用实际 accepted platform contract；平台无法提供所需语义直接 refusal。检查后路径可被特权者改写不能由 Python 保证消失；可信物理祖先／无未知并发 namespace writer 是显式前提。无 cross-root atomicity、跨机 fencing/quorum、SSD 安全擦除或 live 功能可用性承诺。

## 8. 验收与后续归属

`relocation-implementation-plan.md` 把 R02/R11/R12 映射到 RED/GREEN 与 generated/fault fixture；functional/provider/generated-real-tool/install counts 必须分列。历史准备文件只承载结构性核对；本 adopted 合同要求实际实现与分列的 functional/provider 证据。

退出须实际 accepted S05 reconciliation、精确候选规格/质量复核、隔离生成完整链、wheel 安装后 checkout 外 `python -I` 导入及内容独立读回、隐私/包内容检查；相关实际工具缺失单列 NOT RUN/SKIP，不能下载替代或污染现有消费者 pin。S06 不新增框架/登记面，不偷接 S07/S09/S10。生产 adoption、目标登录／重建、真实 quarantine/formal publish、业务 ready／服务和 GitHub 操作均不在本离线实现内执行。本实现明确停止在任何公开上传之前；实际发布另由Controller控制。

## 9. Accepted actual-contract reconciliation

所有 inherited placeholder 在 external exact contract lock 中解析。Binding使用capture.validate；S05全量Plan/Result/RestoreInput/Receipt和coverage不缩略。launch subject使用operator._inputs而非permit。Authorization为新增closed fixture-publication-grant，constructor独立选择，runtime Permit不升权。Material evidence中的schema2 writer records/requirements分别以evidence验证并由constructor独立固定raw observation digest/current reader认证；physical/free/environment observations采用最小新增fixture记录，不能JSON自选认证源。capture与authority operation分别校验并做显式语义join，generation由constructor独立GenerationJoin绑定。

必要新增闭合记录：RestoreDocuments={plan,result,coverage,files}，每个file为实际Document={file,document}；FileTrust={path,sha256}独立选择；GenerationJoin={capture_generation_id,authority_target_generation,capture_set_sha256}；FixturePublicationGrant={schema,binding_refs,plan_digest,host_identity_digest,root_scopes,retained_unique_data_digest,issued_at,expires_at,evidence_scope}，root_scopes每项={root_id,final_path,quarantine_path,actions}且actions只publish/quarantine/retain。EnvironmentPolicy额外携带evidence_inputs完整受选择proof，禁止只有hash冒充语义验证；实际proof为closed EnvironmentProof={schema,kind,binding_refs,subject_digest,tool_digests,architecture,source_release,target_release,observed_at,expires_at,scope,payload}，payload按固定kind=node-capability/compatibility/reauth/context/provenance/external分别closed校验，不是callback/任意command。材料写入与环境捕获的可信选择只由constructor设置。

### 9.1 Explicit inert wrapper selection amendment

MachineProfile 新增必需 closed `wrapper_selection={source_home,target_home,target_node,target_entry}`。旧准备未区分 Home 与 state/workspace，无法安全推导目标 wrapper；本修订固定独立输入而不猜测路径。source_home 仅排除比较，绝不渲染或保留为 wrapper literal。目标 Home 与 final_roots 构成 root policy digest；target_node/target_entry 必须分别 join 独立选择的 target resource、四 context exact path/tool hash、provenance 和 Node builtin-SQLite/package capability。missing/extra/unknown、raw-policy drift、source-target alias、newline/NUL/CR 均拒绝。空格、单引号、Unicode 使用固定 Fish/zsh literal escaping，绝不 eval/source/install。RebuildPlan 新增 wrapper_selection_digest 与两个 closed RenderedWrapper={shell,content,sha256}，仅 inert 文本；原 runtime Permit、signed/currentness 和生产授权语义不变。

### 9.2 Actual full-tree, projection-file and fixed final-observation reconciliation

OldRoot.entries/retain_entries use closed TreeEntry={path,mode,kind,bytes,sha256,link_target}; the empty root path is explicit. Directories, empty directories, exact symlink target text, modes and all regular bytes remain distinct. Unknown kinds, duplicate/portable aliases, hardlinks or current changes refuse. All old entries are retained by whole-tree quarantine; no old tree is merged into restored content.

S05 receipt.projection_receipts actually contains File descriptors. Restored.projection_proof_refs therefore uses closed ProjectionDocument={file:actual File,document:actual Projection}; exact file bytes/hash are authenticated separately through constructor-selected original runtime FileTrust, canonical document bytes, upstream descriptor equality and full raw source/projection readback. Readback required/verified key vectors are duplicate-free exact sets, not execution-order lists. Raw native readbacks remain bound to raw retained databases; the accepted full NativeRestoreAudit separately binds projected materialized readbacks.

Constructor-selected WriterObservation contains the actual EvidenceBinding, exact required source/target class counts and freshness. A schema2 evidence selfdigest is never writer authentication. All operation/generation domains retain actual inherited schemas and are semantically joined against the current authenticated registry. The guard launch subject remains FREEZING/non-executable, separate from FixturePublicationGrant.

Final observations use closed ActualRootObservation, ActualEnvironmentObservation, ActualContextObservation, ActualDatabaseObservation, ActualGitObservation and FinalQuarantineObservation records. They contain real no-follow full-tree entries, independent all-row/schema/integrity/FK readbacks, newly read selected tool bytes/context bindings, exact Git refs/config/worktree topology, authenticated guard/current generation and fresh path/physical identities. A NEW actual-root Projection/ProjectionVerify/TargetProof is generated after copy or rename, including same-inode rename; unresolved decisions block and remain unchanged. Producer proof raw files are durably stored outside final content in the owned journal. These fixture proofs grant no field readiness or activation.

The existing fixed Git helpers accept optional constructor/policy-selected exact-cover physical-root maps; source_root_paths is independently pinned to the verified original S05 Git topology, never discovered from stale staging pointers. Only owned generated pointer/backpointer bytes may change, using explicit planned future paths and full final readback. The old logical-root layout remains the default. Git selected-tool hashing receives the existing enclosing deadline, with real per-chunk expiry checks; no raw policy or serialized executable selection changes. These affected inherited helper interfaces require fresh S06 review and regression, not an inherited S05 PASS.

Recovery is read-only. inspect_fixture_journal requires an independently selected exact durable head and validates all chained closed records/file names; unresolved intent/fork/unknown data never resumes. plan_fixture_withdrawal only emits an inert proposal after fresh constructor-authenticated target-zero-writer/currentness, exact scope and complete actual-root/quarantine readback. Cold inspection without a selected fresh current execution context returns a blocker, never a publication or rollback grant. No recovery function performs filesystem changes.

### 9.3 Authenticated guard, whole-operation clock and read-only Git amendment

FixtureBackend requires a constructor-selected `target_identity_reader`, separate
from the selected guard subject. Its freshly observed closed GuardIdentity must
match the exact current authority target identity, capture binding and grant.
The authenticated current source/target/generation/epoch, exact executable/hash,
command kind and full argv digest are joined semantically; matching logical host
IDs alone is insufficient. Selected Node/entry, wrapper bytes, service exact argv
and explicit target Home are rechecked without executing a shell or service.
Actual final-root proof includes the freshly read current subject, complete
content and physical root identities; no staging guard/proof is reused as ready.

The total monotonic clock starts at each public operation entry, including raw
recomputation and recursive strict validation. Internal optional deadline plumbing
retains the existing public call signatures and immutable raw budgets/schemas.
Every nested bulk file read, fixed worker, copy and durable boundary uses the
same remaining deadline and stricter raw/current resource limits. The inherited
transport._metadata helper checks before the next real64KiB read and after each
real hash update, so an expiring chunk permits no next read/hash/publication.
Node engines supports the selected exact release grammar, including a major-only
strict upper bound `<25`; prerelease/unknown/unsupported syntax never widens it.

Git readback uses the fixed `-c diff.autoRefreshIndex=false` argument in addition
to existing optional-lock/config isolation. Real main/linked index bytes remain
in full content checks; automatic stat-cache writes are prevented, not ignored
or accepted into a changed snapshot. Hostile local/global config cannot override
the fixed readback flag; unsupported repository configuration still refuses.
Affected inherited Git and transport helpers require fresh complete candidate
regression and independent review. The only inherited test-byte exception is
the CLI expected-version literal a7 to a8; all357 inherited methods and other
assertions are preserved. No runtime permission, production operation or upload
authority is added.

### 9.4 SOURCE-online prestage reconciliation

S06 requires authenticated complete current SOURCE writer facts, not SOURCE=zero.
The current authority phase is FREEZING, the original source remains the active
writer at its parent generation, and the authority freeze transition labels the
quiet selected target RECOVERY_TARGET. These exact operation/host/identity/epoch
facts are independently joined to the Packet/head and fixture grant. Known
nonzero source classes are legitimate; unknown/missing source classes refuse.

MaterializationEvidence.zero_writer_evidence retains its closed inherited
record shape but selects only the actual schema2 `target-writers` requirement
and record. All required TARGET classes must be known zero. SOURCE class facts
are separately authenticated by the fixed constructor-selected complete raw
WriterObservation/current reader/digest, not by a forged source-writers record.
No source release is inferred. evidence.py and all inherited dual-zero permit
authorization semantics remain unchanged; those belong to S07/S10. Withdrawal
proposals also require target quiescence and fresh authenticated source facts.

The finite new S06 Git publication/readback graph includes check_identity,
_admin, _refs, _state, _config and fixed _command calls. Config bulk hashing now
forwards the existing deadline, and a reaped fixed child cannot start reading
its bounded stdout file after expiry. Command diagnostic cleanup uses that same
remaining deadline and may conservatively retain owned output when exhausted.
These changes neither reset per-file allowances nor introduce command dispatch.

### 9.5 Fresh selected fixture external-target amendment

S05 Availability.target_digest remains the digest of link target text/path. It is
not authentication of the external target's content or physical identity. S06
therefore additionally requires the fixed FixtureBackend constructor to select
an exact-cover vector `external_target_observations` for all distinct inherited
absolute targets. Every SelectedExternalTarget is closed:
`{path,physical_identity_digest,parent_identity_digest,content_digest,identity_vector_digest}`.
Content authenticates the complete no-follow typed file/directory/mode/empty-dir/
link-text tree; the separate identity vector authenticates every actual inode.
These are independently selected generated-fixture observations, not a JSON
self-grant, caller-supplied PASS, stale environment vector or staging proof.

Before any target content access, exact inherited path coverage, normalized
paths, owned temporary sandbox containment, disjoint source/staging/final/
quarantine/journal scopes and non-symlink ancestors must hold. Unknown/extra/
duplicate targets, symlink target roots, unsupported kinds, aliases or escaped
chains refuse. There is no permission to inspect live Home/Vault/NAS content;
external fixture target bytes are hashed only, never copied into runtime roots.

Before the journal, at actual-root readback, and after all roots both before and
after the pending-receipt durable boundary, the fixed reader rereads selected
external targets and actual-root complete link vectors. Required availability,
kind, identity and content must still match exactly. Same link text, unchanged
counts, identical bytes on a replacement inode, or cached positive availability
cannot close the proof. ActualRootObservation additionally carries closed
external_targets and link_vector, joined to the raw S05 vectors and independently
selected targets; full current actual-root entries are rechecked before final
success receipt, with fresh Packet/head/guard/currentness afterward. Drift
retains partial/unknown data and journal, never writes final receipt.json.

All reads share the original operation deadline and stricter raw/current caps.
Selected target bytes/items are charged cumulatively across targets, descendants
and repeated checks; recursion retains the strict depth cap. Each file's known
size is checked against remaining aggregate bytes before content open and the
same remaining limit is passed to _metadata. Unknown/bool limits refuse; exact
boundary is allowed and one byte short refuses. No external target is opened as
a database, so no extra SQL/row allowance or reader is introduced. The real first
expiring64KiB hash permits no next read/hash, output or publication. All inherited
23 schemas, S04 capture/inventory/coverage and original history remain unchanged.

The finite recursive target-reader audit also binds path byte limits before
content open, charges symlink text against the same aggregate bytes before the
next readlink, and checks the same deadline/item bound during real scandir
iteration (not only after constructing a whole directory list). Existing inode,
mode, no-follow, portable-name, depth and hardlink checks remain intact. Empty
files/directories can consume zero remaining content bytes; they still consume
items and require complete identities. These narrow new S06 helper changes are
covered by exact previous-installed behavioral RED and fresh complete candidate
regressions, not by an inherited S05 acceptance claim.


## 10. S06-OPERATION-DEADLINE-01：完整验证的固定监督例外

本节是 e4a875 被规格复核拒绝后的窄实现修订，不降低 §6 的 whole-operation deadline。每个适用公共操作在函数入口读取一次 monotonic origin；在递归验证、规范编码或真实 hash 前，只从 exact builtin record 中安全取出有限整数 total cap，并与 selected/raw/constructor/current 更严格 cap 取 min。完整 schema/原算法仍必须随后执行；scalar 提取不构成输入或权限认证。所有后续递归、codec、hash、copy、逐项 loop、真实块读取、委托 readback、持久化及输出边界均使用同一个 absolute deadline，不重新分配整段时间、不向外取整。一个可信同步 reader/OS 调用可阻塞至返回；返回后立即检查，超时不启动后续实质工作。此处不声称任意 callback sandbox 或 kernel 零超调。

保留 capture.py、inventory.py、coverage.py、evidence.py 与既有全部 23 schema exact bytes。完整 raw restore 重算及 registry/guard/evidence 原算法不能接收 deadline 时，由固定 installed Python/module/argv 身份运行完整原验证，不写第二套简化验证器。新模块只实现固定 current-snapshot 协议；raw restore 的固定入口留在 restore.py。没有 JSON function/module/action/SQL/argv dispatch、tool grant、安装、daemon 或新 authority。内部 Python 和固定模块链实际物理身份/文件 hash 在调用前后绑定；source、wheel、sdist、installed 的实际资源数更新为 53（原 52 全部保留）。

`plan_materialization` 的历史绝对“不 mkdir/命令”在此只豁免上述完整 verifier：操作系统/constructor 选择的独立安全 parent 下，fresh exclusive 0700 verification workspace、0600 输入/输出，绝不使用或修改 raw source、S05 staging、final、quarantine 数据目录作为验证 workspace。workspace 身份及已知闭合文件集逐项 pin/no-follow，清理仅限 unchanged exact-owned 对象；未知条目、身份变化、期限耗尽、cleanup/process unknown 均阻断并保留，不递归删除、不出成功结果。其余三个 planner 仍不创建子进程/目录。该例外不授予物化、运行服务或真实迁移权限。

current-snapshot 必须保留原认证/reader 顺序：clock/freshness→constructor current_reader→完整 registry/head/checkpoint 验证→freeze_observer→完整 freeze 验证；物化路径随后为 guard_reader→完整 guard 验证→独立 physical target reader→完整 identity/guard 验证→parent 实际 tool/argv/current semantic joins→writer_observer→完整原 requirements/evidence 验证。每个 boundary 新取样，不复用旧快照；constructor checkpoint/head/selected readers 为独立锚点，child JSON 不成为新 authority。固定下一阶段 request/reply/ack 闭合绑定 phase、request digest 和准确阶段；拒绝 unknown/extra/replay/out-of-order、链接/替换/过量消息。parent 与 child 的所有编码、输出、真实文件读取以及 phase 等待计入同一 deadline 与更严格 memory/scratch/item/depth/artifact/stdout/source limits。有限 foreground watchdog 仅监督固定 worker，所有退出分支 abort/join/reap；未知清理保留，不遗留继续工作的子进程。

同类有限委托图包括 S06 journal/withdrawal、NativeRestoreAudit、ProjectionExecutionContext、quarantine.describe、projection/readiness data joins 及 official readback_database。它们只增加内部可选 absolute-deadline plumbing，默认调用仍保留原完整检查；S06 路径传入已有剩余 deadline/更严格 caps。layers 的已有验证入口内部选择既有 capture schema，只用于同一个有期限的完整递归 schema 检查，不新增 schema、宽松 fallback 或信任 summary。现有 Git/full DB/typed rows、完整 capture set、currentness、source-online/TARGET-zero、原 key/history/links/累计 external 预算和 unknown-retain 语义均不得削弱。

新 review 必须覆盖所有受影响 helper 与完整 inherited/new tests；旧 e4a875/S05 PASS 不延伸到这些改动。报告分别列出 exact old-installed 行为 RED、child 内真实 hash/回收证据、静态邻接结论与 fresh frozen source/installed/private/native5/native9 结果。全部输出仍 fixture/unready，activation=false、writers_started=[]、无 authority commit。STOP BEFORE ANY UPLOAD；无 adoption 或后续发布授权。

The materialization current-snapshot child may remain alive solely through the immediately following fixed environment-current/environment-freeze stages within the SAME `_current` call, only when the independently selected EnvironmentProbe capture context is the identical constructor object and selected capture policies match. Each stage samples a fresh clock/current registry and runs the original complete authentication before the fresh freeze observation. Distinct contexts/policies use their own fixed verifier and independent anchors/readers. No snapshot cache crosses a `_current` boundary; a finite child lifetime may cross that boundary ONLY in the explicit tick-local two-round exception below (never across ticks); all children/foreground watchdogs are joined/reaped under the same absolute deadline and stricter composed caps.

Within a tick only, the pre-fault and post-fault currentness checks may share exactly ONE finite fixed child in two strictly numbered fresh rounds. The first full round completes before the existing fault hook, and the second samples all independent readers again. Exact operation, tick phase, nonce, round order and request digests bind distinct sealed round directories. IPC bytes/items/depth, actual scratch/stdout and child resources are cumulative across both rounds; no allocation resets, cross-tick lifetime or proof cache. Distinct environment contexts retain independent verification. First refusal, fault exception, deadline or unknown protocol state aborts and joins/reaps the finite child before handoff; unknown owned content is retained.

Each protocol verification pass opens its independently constructor-pinned workspace directory with O_DIRECTORY/O_NOFOLLOW/O_NONBLOCK, verifies owner/mode/device/inode, reads only exact closed leaves via dir_fd with O_NOFOLLOW/O_NONBLOCK and regular single-link fstat-before/after consistency, and rechecks the actual directory path/identity before accepting any response or calling a trusted reader. All sealed bytes are freshly hashed; no inode/size content cache is used. Idle passes retain complete closed-vector descriptor/count/type/mode/link/size/deadline checks. The raw-plan and currentness workers receive the SAME parent absolute deadline in fixed argv and reject request-deadline mismatch before parsing/verification; JSON cannot grant or extend time.

The currentness foreground supervisor independently scans real scratch/type/entry/depth/resource usage under unchanged run_bounded limits and WNOWAIT ownership/reaping. Only the parent mutates its closed-vector ownership ledger after no-follow physical inspection; this avoids concurrent dictionary mutation without disabling the independent child/scratch watchdog. No live data, runtime command, writer or authority commit is authorized by these implementation details.


The fixed currentness protocol uses one canonical JSON object followed by exactly one final newline per need/reply/ok frame. The delimiter establishes completeness only, never authentication. Partial frames wait under the SAME absolute deadline; malformed, duplicate-key, nonfinite, multiple/trailing/oversized frames, identity replacement, FIFO/link or unknown entries refuse. Every new acceptance remains bound to the independently known request digest, phase, operation, tick nonce and strict round/stage order. Regular protocol reads use no-follow/nonblocking opens with before/after fstat and actual directory identity rechecks. A closed peer, crash or exhausted deadline cannot produce success; every owned watchdog/child is joined/reaped.

Within one pass only, a bounded fresh actual entry-name vector replaces redundant predecessor existence queries. Every actual leaf still receives complete no-follow descriptor, owner/mode/link/identity/size and fresh sealed-content checks, and final path/root verification precedes acceptance. The already accepted SAME need is not decoded again after a trusted reader, but the COMPLETE actual sealed-vector/hash/ledger/root integrity pass is repeated after that reader; direct stage calls retain full need acceptance. There is no cross-pass proof or content cache.

Immediate local canonical-byte reuse is limited to one private JSON snapshot, with no intervening observation, clock, phase or round boundary. Canonical object digests exclude the final newline; actual file-byte hashes and cumulative IPC accounting include it. Every fresh observation is freshly copied/encoded; post-child semantic/currentness joins still read the actual original observation and refuse mutation. This optimization does not alter raw inputs, original complete algorithms, deadlines, resource sampling or authority.

The paired path uses exactly two constructor-owned anonymous pipes through the fixed child's stdin and stderr endpoints, with stdout still an independently bounded retained file. There is no caller FD selection, pass-fds/JSON command extension or generic dispatcher. A fixed eight-integer allocation header tightens prebuffer byte/item/depth bounds only; the child recomputes the exact applicable raw/current limits from complete original records before any next-observation request. Exactly 26 child frames and 12 parent replies bind the two fresh rounds. The parent half-closes after its complete twelfth reply; the child requires true EOF before terminal completion, and the parent requires the exact complete frame count, collected owned exit and true EOF. EAGAIN, partial/truncated/extra/trailing frames, replay, malformed strict JSON, descriptor replacement or exhausted deadline never mean success. Every existing retained request/proof/abort/stdout namespace is freshly verified at its original acceptance/reader/post-reader/exit boundaries. Standalone paths retain their old file protocol.

Within one paired verification pass, one independently pinned pair-root directory fd and the two exact round-directory fds may replace equivalent repeated ancestor walks. Root/path identities are checked at the beginning and end; every actual closed leaf still receives owner/type/mode/link/size/identity and no-follow/nonblocking before/after descriptor checks, plus every required fresh content hash. A final closed-vector check refuses unknown additions made during a pass. No descriptor, content result or proof cache crosses verification passes.

The existing process sampler may query only the fixed numeric retained child's PGID, then strictly filter and aggregate that same PGID. The reaper retains the original PID-reuse/WNOWAIT ownership and group-membership checks; default callers without that retained capability keep their original behavior. Empty, nonzero, malformed, oversized or timed-out process observations are not healthy resource evidence. This covers the same owned process group as before, not descendants that moved to another PGID. Independent real scratch/RSS supervision and cadence remain unchanged. A primary budget expiry and independent unknown cleanup may both be reported; retained unknown objects are never relabeled successfully cleaned.

## 11. Explicit test-only functional fixture allowance

The finite whole-operation requirement is selected-policy-relative, not a universal 60-second multiroot latency SLA. A later controller-added requirement that every original positive fixture retain 60 seconds is superseded only for the existing four-root complete functional positive. It explicitly selects 120 seconds at fixture construction; fresh S04 capture, S05 restore and S06 selected policies/plans/contexts/digests bind that value before acceptance. Defaults remain 60, including the two-root case. There is no in-place mutation of an accepted raw policy, hidden environment switch, library budget/default/minimum change or relaxed functional assertion.

The construction-time inherited byte exceptions in this section are limited to optional construction-time parameter propagation in `tests/s06_unit_restore_fixtures.py` and `tests/s06_fixtures.py`, and that explicit n4 selection/helper forwarding in `tests/test_materialize_multiroot.py`. Exact previous bytes and every changed line are archived separately. All inherited methods and other assertions remain; blanket old-test/helper byte identity must not be claimed across these exceptions. New controls independently select stricter SOURCE, raw S05 or TARGET caps, exercise deterministic expiry after real validation, and require zero later validation/hash/worker/output work. The newer615d TARGET control freshly selects TARGET60/command60 against SOURCE/raw120 before accepting its plan, then advances the test clock61 only after the first real shape completes. Its method is explicitly mapped from `test_stricter_target1_stops_before_later_work_with_source_and_raw120` to `test_stricter_target60_stops_before_later_work_with_source_and_raw120`; all original safety assertions/regex/digest checks remain. This newer-file correction is separate from the four inherited exceptions; the original target1 fixture-construction ERROR is retained, not a claimed PASS. Resource composition still selects the strictest independent domain. The original actual n4/60 refusal and every earlier failure remain evidence forever, not a claimed PASS or an assertion that every future n4/60 must fail.

No experimental codec/schema/bytecode cache, custom loader, multi-tick worker lifetime or larger product allocation is implemented by this amendment. Final source/installed/native testing and fresh independent review cover the actual exact new candidate; a fixture allowance cannot grant activation, authority commit, adoption or publication. STOP BEFORE ANY UPLOAD.


## 12. Raw-verifier error facts and deterministic chunk fault

The fixed complete raw-restore verifier retains its original algorithm, order,
absolute deadline, strictest resource caps and owned-process supervision. If its
body actually refuses with `budget-exceeded` and cleanup independently refuses
with `cleanup-unknown`, report both as
`budget-exceeded;cleanup-unknown;owned-retained`, matching the existing tick-pair
semantics. Cleanup still uses the SAME original deadline. It never retries,
allocates additional time, deletes unknown/replaced entries or claims cleanup
success. A cleanup refusal without a primary budget failure retains its original
classification; an exception handled by an outer caller is not a primary failure
of this verifier. Public signatures, raw records and schemas do not change.

The negative selected-tool chunk test uses a newly generated default-60-second
fixture, not a requirement that the whole raw-verifier prefix finish in one
second. A transparent original planner wrapper records the actual operation's
SAME absolute deadline without changing arguments or results. Test-only parent
monotonic time is real monotonic plus an initially zero offset. Only after the
first actual 65536-byte read and REAL hash update complete may that offset cross
the pinned deadline. Exact `reads == updates == [65536]`, no subsequent read/hash,
no backend action, no journal and the original budget-error regex remain required.
No product/JSON clock hook or accepted-policy mutation is introduced.

This is the fourth explicit inherited test-byte exception, confined to that one
method in `tests/test_s06_outer_deadline.py`; the three construction-time
exceptions in §11 remain separately mapped. All old571 methods remain; the
newer615d target control has the explicit §11 rename/body mapping, so blanket
604-name/test-byte identity is not claimed. Other safety assertions remain. The exact old one-second failure and source/installed mixed
outcomes are immutable history, not a claimed PASS or installation incompatibility.
Real complete-worker regressions cover primary-plus-unknown retention (including
an unknown sentinel), normal full verification/cleanup and no-primary cleanup
refusal. Source and fresh installed tests must independently exercise these cases
and the actual chunk fault before a new frozen full pipeline. No performance
cache, new lifetime, allocation change, authority, activation or upload is added.
