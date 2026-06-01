# Strix 使用说明（克隆与日常使用）

本文档面向：**从你自己的 GitHub 仓库克隆本项目后**，在本地完成安装、配置并运行扫描的完整流程。

> **注意**：当前分支相对上游 Strix 做了瘦身——默认注册的 Agent 工具聚焦在：**源码读写与搜索**、**终端 / Python 沙盒**、**子代理编排**、**漏洞报告与结束扫描**、**加载技能**、**think**。不再向模型暴露内置浏览器、HTTP 代理工具面板、Wiki notes、Todo、Web 搜索等。若你希望恢复完整工具集，需自行修改 `strix/tools/__init__.py` 并理解相关 UI 渲染与依赖。

---

## 目录

1. [你能用它做什么](#1-你能用它做什么)
2. [前置条件](#2-前置条件)
3. [克隆与安装](#3-克隆与安装)
4. [配置 LLM（推荐：strix.local.json）](#4-配置-llm推荐strixlocaljson)
5. [第一次运行](#5-第一次运行)
6. [命令行参考](#6-命令行参考)
7. [运行模式与工作流程](#7-运行模式与工作流程)
8. [结果输出](#8-结果输出)
9. [退出码](#9-退出码)
10. [常见问题排查](#10-常见问题排查)
11. [合法合规](#11-合法合规)

---

## 1. 你能用它做什么

在**已授权**的目标上，Agent 典型会：

1. 阅读与分析 `/workspace` 下的源码（或结合你给的 URL/IP 做多目标）。
2. 用语义分析与命令行工具发现潜在风险。
3. 通过 **子 Agent**（`create_agent`）在 Docker 沙盒中独立复现 PoC。
4. 对确认的问题调用 **`create_vulnerability_report`** 输出结构化漏洞报告（含修复建议）。
5. 白盒场景下可选用子代理在代码层面修补并回归验证。

**你必须只扫描你有权测试的系统与仓库。**

---

## 2. 前置条件

| 组件 | 要求 |
|------|------|
| **Docker** | 已安装且 **daemon 正在运行**。Strix 会拉取默认沙盒镜像（见 `pyproject.toml` / 配置里的 `STRIX_IMAGE`）并在其中执行工具。 |
| **Python** | **≥ 3.12**（`pyproject.toml` 中 `requires-python`）。仅 Python 3.8 无法正常安装本项目。 |
| **网络** | 能访问 LLM API、拉取 Docker 镜像；若走内网网关需正确配置 Base URL。 |
| **磁盘** | 镜像与各次 `strix_runs/` 产出会占用一定空间。 |

**在容器/CI 内运行**：宿主机必须把 Docker socket 挂载给运行 `strix` 的环境，或使用 DinD；否则会出现 “Cannot connect to Docker daemon”。

---

## 3. 克隆与安装

### 3.1 克隆你自己的仓库

将下面 URL 替换为你的远端地址：

```bash
git clone https://github.com/<你的用户名>/<你的仓库名>.git
cd <你的仓库名>
```

或使用 SSH：

```bash
git clone git@github.com:<你的用户名>/<你的仓库名>.git
cd <你的仓库名>
```

### 3.2 创建 Python 环境与安装依赖

**推荐**：在仓库根目录（存在 `pyproject.toml` 的那一层）创建虚拟环境。

```bash
python3.12 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -U pip
pip install -e ".[sandbox]"
```

若没有 `python3.12`，请用操作系统、pyenv、conda 等在用户目录安装 3.12+。**没有 sudo、`python3-venv` 未安装时**可尝试：

- [uv](https://github.com/astral-sh/uv)：`curl -LsSf https://astral.sh/uv/install.sh | sh`，然后 `uv venv --python 3.12 .venv`
- `python3.12 -m venv --without-pip .venv` 后配合 [get-pip.py](https://bootstrap.pypa.io/get-pip.py)

安装成功后，应能通过以下命令查看入口：

```bash
strix --version
```

若未激活 venv，可使用：

```bash
python -m strix.interface.main --version
```

---

## 4. 配置 LLM（推荐：strix.local.json）

启动时配置的加载顺序（简化理解）：

1. 导入时读取 **`~/.strix/cli-config.json`**（若存在），写入环境变量（不覆盖你已 export 的值）。
2. 命令行 **`--config /path/to/team.json`**：使用指定 JSON 文件替代默认配置文件路径后再 `apply_saved`。
3. **`apply_strix_local_credentials()`**：读取当前工作目录下的 **`strix.local.json`**，或 **`STRIX_LOCAL_CONFIG`** 指向的路径，**合并覆盖**同名环境变量。
4. 运行结束后可能对默认配置文件做持久化合并（除非你用了 `--config` 覆盖）。

### 4.1 使用 strix.local.json（推荐）

1. 复制示例文件：

```bash
cp strix.local.example.json strix.local.json
```

2. 编辑 `strix.local.json`，填写真实值。格式与 `cli-config.json` 相同：**顶层 `env` 对象，键为大写环境变量名**：

```json
{
  "env": {
    "STRIX_LLM": "openai/your-model-id",
    "LLM_API_KEY": "your-key",
    "LLM_API_BASE": "https://your-compatible-openai-base/v1",
    "STRIX_REASONING_EFFORT": "high"
  }
}
```

- **`STRIX_LLM`**：必填。LiteLLM 风格模型字符串（如 `openai/gpt-5.4`、`anthropic/claude-…`）。
- **`LLM_API_KEY`**：多数云厂商模型需要；本地 Ollama 等可能不需要。
- **`LLM_API_BASE`** / **`OPENAI_API_BASE`** / **`OLLAMA_API_BASE`** / **`LITELLM_BASE_URL`**：按你的网关任选其一填入（与你的模型路由一致）。
- **`strix.local.json` 已在 `.gitignore` 中**，请勿将含真实密钥的版本提交。

### 4.2 指定配置文件路径

```bash
export STRIX_LOCAL_CONFIG="/path/to/private-config.json"
strix -t .
```

### 4.3 环境与团队 JSON（`--config`）

与官方文档一致，可使用包含 `{"env": {...}}` 的 JSON，并通过 **`--config path.json`** 指定；个人密钥仍可放在 **`strix.local.json`**，在 `--config` 之后应用以实现覆盖。

### 4.4 必填与预热

启动脚本会校验 **`STRIX_LLM`** 是否存在，并用 **`warm_up_llm()`** 发一次 LiteLLM 请求。若密钥或 Base URL 错误，会看到 **LLM CONNECTION FAILED** 并退出。

---

## 5. 第一次运行

始终在**含有 `strix.local.json`** 的目录执行（通常为仓库根），或设置好 **`STRIX_LOCAL_CONFIG`**。

**交互界面（默认 TUI）**——适合本地探索：

```bash
cd /path/to/your-repo
source .venv/bin/activate
strix -t .
```

`-t .` 表示对**当前目录**做本地源码（白盒）分析。

**非交互模式**——适合脚本与 CI：

```bash
strix -n -t . --scan-mode quick
```

首次运行会从 registry 拉取沙盒镜像，耗时可能较长。

---

## 6. 命令行参考

| 参数 | 说明 |
|------|------|
| `-t` / `--target` | 目标，**可重复**。支持：HTTPS URL、`https://github.com/...` 仓库、本地路径 `./proj`、域名、IP 等。 |
| `-n` / `--non-interactive` | 非交互 CLI，结束时退出。 |
| `-m` / `--scan-mode` | `quick` / `standard` / **deep（默认）**。 |
| `--instruction` | 单行自定义任务说明（英文或中文均可，视模型而定）。 |
| `--instruction-file` | 从文件读取说明；不可与 `--instruction` 同时使用。 |
| `--scope-mode` | 代码目标：**auto**（默认）/ **diff** / **full**，与 CI 变更范围有关。 |
| `--diff-base` | diff 比较的基线分支或提交（如 `origin/main`）。 |
| `--config` | 自定义 JSON 配置文件路径，替代默认 `~/.strix/cli-config.json`。必须为含 **`env`** 对象的 JSON。 |
| `-v` / `--version` | 打印版本。 |

`-h` 可查看 argparse 自带的帮助与示例：

```bash
strix --help
```

---

## 7. 运行模式与工作流程

### 7.1 主机侧

1. **`main()`** 检查 Docker、拉镜像、`validate_environment()`、`warm_up_llm()`。  
2. 解析多个 target、克隆 Git 仓库到工作区、`collect_local_sources`、可选 PR diff scope。  
3. **交互**：`run_tui`；**非交互**：`run_cli`。二者都会构造 **`StrixAgent`** 并执行 **`execute_scan(scan_config)`**。

### 7.2 Agent 与沙盒

- 根 Agent 编排；子任务通过 **`create_agent`** 在共享 Docker 环境中的独立上下文中运行。  
- 工具若在注册表中标记为需在沙盒执行，则由运行时通过 **`tool_server`** 转发到容器内（详见 `strix/tools/executor.py`、`strix/runtime/`）。  
- 当前默认工具集合已精简，系统设计提示（`system_prompt.jinja`）与技能 **`coordination/*.md`** 已调整为与 **源码 + 终端/Python + 子代理 + 报告** 一致；跨 Agent 可选用 `/workspace` 下如 **`SCAN_MAP.md`** 的简单文件协作（不再有内置 Wiki notes 工具）。

### 7.3 扫描模式简述

| 模式 | 用途概要 |
|------|----------|
| **quick** | 更快迭代，适合 CI 或冒烟。 |
| **standard** | 常规深度与成本平衡。 |
| **deep** | 默认，更 thorough（仍受迭代上限等约束）。 |

---

## 8. 结果输出

- 汇总目录通常为：**`./strix_runs/<run_name>/`**  
- 具体内容随运行配置与 Telemetry 而异；漏洞条目也会在非交互模式中通过控制台与 tracer 等形式呈现。  
- 正式漏洞条目以 **`create_vulnerability_report`** 的产出为准（不要仅依赖普通对话摘要）。

---

## 9. 退出码

| 退出码 | 含义（常见） |
|--------|----------------|
| **0** | 正常结束。 |
| **1** | 初始化失败、Docker/LLM/参数错误等非预期退出。 |
| **2** | **非交互模式**且存在已记录的 vulnerability reports（设计上用于 CI 告警）。 |

---

## 10. 常见问题排查

### Docker 不可用

**现象**：`DOCKER NOT AVAILABLE` / `Docker not available`  
**处理**：在本机启动 Docker Desktop 或 dockerd；在容器内跑时需挂载 `/var/run/docker.sock` 或 DinD。

### LLM 相关

**现象**：`MISSING REQUIRED ENVIRONMENT VARIABLES` 且提到 `STRIX_LLM`  
**处理**：设置 `STRIX_LLM`，或在 `strix.local.json` 的 `env` 中写入。

**现象**：`LLM CONNECTION FAILED`  
**处理**：核对 `LLM_API_KEY`、`LLM_API_BASE`、模型名是否与网关/OpenAI 兼容 API 一致；检查防火墙与代理。

### `strix.local.json` 不生效

**处理**：必须在**启动 `strix` 时的当前工作目录**中存在该文件，或使用 **`STRIX_LOCAL_CONFIG`**。

### Python 版本

**现象**：pip 报错 `requires-python` 不满足  
**处理**：升级到 **Python 3.12+**。

---

## 11. 合法合规

- 只对**你有书面或明确授权**的目标进行测试。  
- 未经授权的扫描可能违法并导致账号封禁与法律责任。  
- 不要将真实 API 密钥提交到 Git；若密钥曾泄露请及时轮换。

---

## CVE 专用流水线

输入 CVE 编号、输出完整分析报告（NVD + `web_search` + 补丁分支 + 可选沙盒验证）：

```bash
strix-cve CVE-2024-1234 --repo-path ./your-repo
```

详见 **[CVE_PIPELINE_zh.md](CVE_PIPELINE_zh.md)**。

## 延伸阅读

- 仓库根 **`README.md`**：概览与快速配置片段。  
- **`strix.local.example.json`**：`strix.local.json` 模板。  
- 官方 **`docs/`**（若未删除）：仍可参考通用概念；部分文档可能仍描述浏览器/代理等工具，与本 fork 默认注册行为不一致时请以 **`strix/tools/__init__.py`** 与 **`system_prompt.jinja`** 为准。

如在遵循上述步骤后仍有阻塞，请记录：**完整报错**、Docker 版本、Python 版本、以及使用的 `STRIX_LLM` 类型（不含密钥）以便排查。
