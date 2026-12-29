# Trasporto

[中文](#项目简介) · [English](#overview)

## 项目简介

Trasporto 是面向 **OpenClaw 跨机器迁移**的 Python 工具库，提供迁移规划、数据捕获、加密封装、恢复与结果校验能力。

项目将通用迁移逻辑与具体部署分离：公共核心处理数据和校验流程，机器路径、账号凭据及部署策略由外部配置和适配层管理。运行时仅依赖 Python 标准库，无需 LLM，也不限定 Agent 数量。

实验性 Alpha **`v0.1.0a11`** 新增 [双机交接检查](docs/operator-guide.md#two-host-handoff--双机交接)（`check-handoff`），只读核对现场证据，不会自动切换主机。已验证范围为隔离生成数据的捕获、恢复、文件落地与验收流程；真实双机迁移仍需部署级适配和现场验收。

### 主要功能

- **迁移规划：** 定义资源范围，区分保留、重建、重新认证及排除项。
- **数据处理：** 通过 Python API 捕获和恢复受支持的数据库、文件及 Git 数据，并在显式配置的流程中使用 age 加密。
- **环境适配：** 生成路径调整与环境重建计划，在隔离目录中校验文件落地结果。
- **状态与验收：** 保存进度、校验信息和验收凭据，支持中断后的状态核对，拒绝缺失、篡改或无法确认的结果。

命令行提供演示、配置检查和计划生成入口；完整的捕获、恢复与验收流程通过 Python API 接入。当前版本不执行远程连接、主机停启或自动切换。

## 快速开始

环境要求：**Python 3.11+（Linux）或 Python 3.13+（macOS）**，使用本地文件系统。各接口的版本要求见[兼容范围](docs/compatibility.md)。

### 1. 安装

从 [Releases](https://github.com/GlauconAI/trasporto-core/releases/tag/v0.1.0a11) 下载 `.whl` 安装包和 `SHA256SUMS`。按校验文件核对下载包的 SHA-256，然后在安装包所在目录执行：

```sh
python3 -m venv trasporto-env
source trasporto-env/bin/activate
python -m pip install --no-index --no-deps ./trasporto_core-0.1.0a11-py3-none-any.whl
trasporto version --json
```

### 2. 运行演示

演示在临时目录中生成两个 Agent 的示例文件和 SQLite 数据库，执行打包、恢复与内容比对。不读取现有 OpenClaw 数据或凭据，不启动服务。

```sh
python -I - <<'PY'
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(tempfile.mkdtemp(prefix="trasporto-demo-")).resolve()
output = root / "demo"
subprocess.run([
    sys.executable, "-I", "-m", "trasporto", "demo",
    "--agents", "2", "--output", str(output), "--json",
], check=True)
print(f"演示文件 / Demo files: {output}")
PY
```

输出中的 `byte_identity: true` 表示示例文件恢复前后内容一致。演示目录保留供检查，不包含真实部署的备份。

### 3. 配置迁移计划

参照[配置示例](examples/deployment.json) 创建私有配置，并保存在仓库外。将以下占位路径替换为实际**绝对路径**；输出目录必须尚不存在，父目录必须已存在。

```sh
trasporto validate-profile --profile /absolute/private/deployment.json --json
trasporto plan --profile /absolute/private/deployment.json --operation migration-1 --output /absolute/private/new-operation --json
```

以上命令仅检查配置并生成计划，**不执行真实迁移**。旧版配置入口仅支持 OpenClaw `2026.10.5`，示例配置不可直接用于生产。捕获、恢复与人工切换的接入方式见[操作指南](docs/operator-guide.md)及[捕获接口说明](docs/capture-specification.md)。

## 注意事项

- **版本兼容：** 部分生成数据测试覆盖 OpenClaw `2026.10.5` 和 `2026.10.9`，不构成所有接口或更新版本的兼容承诺。不得为满足历史测试条件降级生产环境。
- **部署验收：** 真实迁移需单独检查目标机的服务、Agent、通道、定时任务和账号认证；浏览器登录与系统钥匙串另行处理。
- **数据保护：** Token、密钥、真实配置、迁移包及运行记录应保存在私有目录，不提交至公共仓库。
- **已知限制：** 历史上一次恢复后的最终回执失败尚未查明原因。遇到结果不确定的情况，应保留现场并核对已写入的数据和状态，不直接重试或切换主机。

许可证：[MIT](LICENSE)。更多文档：[需求覆盖说明](docs/requirements-coverage.md) · [发布指南](docs/release-guide.md)。

---

## Overview

Trasporto is a Python library for **cross-machine OpenClaw migration**, providing migration planning, data capture, encrypted packaging, restore, and result verification.

The project separates reusable migration logic from deployment-specific configuration. The public core handles data and verification; external configuration and adapters manage machine paths, credentials, and deployment policies. The runtime uses only the Python standard library, requires no LLM, and imposes no fixed agent count.

Experimental alpha **`v0.1.0a11`** adds [two-host review](docs/operator-guide.md#two-host-handoff--双机交接) via `check-handoff`. It checks operator evidence without switching hosts. Validation covers capture, restore, file materialization, and acceptance workflows using isolated generated data. Real two-host migration requires deployment-specific integration and field acceptance.

### Features

- **Migration planning:** Define resource scope and classify items for retention, rebuild, reauthentication, or exclusion.
- **Data processing:** Capture and restore supported databases, files, and Git data through Python APIs, with age encryption in explicitly configured workflows.
- **Environment adaptation:** Generate path-adjustment and environment-rebuild plans, and verify materialized files in isolated directories.
- **State and acceptance:** Persist progress, checksums, and acceptance evidence for reconciliation after interruptions; reject missing, modified, or uncertain results.

The CLI provides demonstrations, configuration checks, and plan generation. Full capture, restore, and acceptance workflows require Python API integration. The current release does not establish remote connections, stop or start hosts, or perform automatic cutover.

## Quick start

Requirements: **Python 3.11+ on Linux or Python 3.13+ on macOS**, with a local filesystem. See the [compatibility notes](docs/compatibility.md) for interface-specific version requirements.

### 1. Installation

Download the `.whl` package and `SHA256SUMS` from [Releases](https://github.com/GlauconAI/trasporto-core/releases/tag/v0.1.0a11). Check the package's SHA-256 against the checksum file, then run these commands from the download directory:

```sh
python3 -m venv trasporto-env
source trasporto-env/bin/activate
python -m pip install --no-index --no-deps ./trasporto_core-0.1.0a11-py3-none-any.whl
trasporto version --json
```

### 2. Run the demo

The demo generates sample files for two agents and a SQLite database in a temporary directory, then archives, restores, and compares their contents. It reads no existing OpenClaw data or credentials and starts no services.

```sh
python -I - <<'PY'
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(tempfile.mkdtemp(prefix="trasporto-demo-")).resolve()
output = root / "demo"
subprocess.run([
    sys.executable, "-I", "-m", "trasporto", "demo",
    "--agents", "2", "--output", str(output), "--json",
], check=True)
print(f"演示文件 / Demo files: {output}")
PY
```

The output field `byte_identity: true` indicates that restored sample files match their original contents. The demo directory remains available for inspection and contains no backup of a real deployment.

### 3. Configure a migration plan

Create a private configuration using the [example](examples/deployment.json) and store it outside the repository. Replace the placeholders below with actual **absolute paths**. The output directory must not exist; its parent directory must exist.

```sh
trasporto validate-profile --profile /absolute/private/deployment.json --json
trasporto plan --profile /absolute/private/deployment.json --operation migration-1 --output /absolute/private/new-operation --json
```

These commands validate configuration and generate a plan; **they do not execute a real migration**. The legacy profile entry point supports only OpenClaw `2026.10.5`, and the example is not production-ready. See the [operator guide](docs/operator-guide.md) and [capture API specification](docs/capture-specification.md) for capture, restore, and manual cutover integration.

## Notes

- **Version compatibility:** Some generated-data tests cover OpenClaw `2026.10.5` and `2026.10.9`. This does not establish compatibility for every interface or newer releases. Do not downgrade production to meet historical test conditions.
- **Deployment acceptance:** Real migrations require separate checks of target services, agents, channels, scheduled tasks, and account authentication. Browser sessions and the system keychain require separate handling.
- **Data protection:** Keep tokens, keys, real configurations, migration packages, and operational records in private directories, outside the public repository.
- **Known limitation:** An earlier post-restore final-receipt failure remains unattributed. Preserve uncertain results and reconcile written data and state before retrying or switching hosts.

License: [MIT](LICENSE). Further documentation: [requirements coverage](docs/requirements-coverage.md) · [release guide](docs/release-guide.md).
