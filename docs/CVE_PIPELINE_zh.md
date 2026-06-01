# CVE 流水线使用说明

独立入口 **`strix-cve`**：输入 CVE 编号，输出 Markdown 漏洞报告（含 NVD、联网检索、补丁分支、可选沙盒验证）。

## 前置条件

与主程序 `strix` 相同：

- Docker 可用（仅 **`--skip-sandbox` 未指定** 时需要）
- Python ≥ 3.12，`pip install -e ".[sandbox]"`
- **`STRIX_LLM`** + **`LLM_API_KEY`**（及可选 `LLM_API_BASE`）
- **`PERPLEXITY_API_KEY`**（未加 `--skip-web-search` 时，用于 `web_search`）
- 可选 **`NVD_API_KEY`**（提高 NVD API 速率；无 key 时每次请求前会 sleep 6 秒）

配置方式：`strix.local.json` 或环境变量（与 [USAGE_GUIDE_zh.md](USAGE_GUIDE_zh.md) 一致）。

## 基本用法

```bash
cd /path/to/strix
source .venv/bin/activate

# 完整流程
strix-cve CVE-2024-1234

# 指定输出目录与本地源码仓库（便于沙盒验证打补丁）
strix-cve CVE-2024-1234 --repo-path /path/to/vulnerable-repo -o strix_runs/cve_pipeline

# 仅 NVD + LLM，不联网、不进沙盒
strix-cve CVE-2024-1234 --skip-web-search --skip-sandbox
```

## 流程概览

```mermaid
flowchart TD
  A[输入 CVE-ID] --> B[NVD API 拉取全量字段]
  B --> C[web_search 多轮 enrichment]
  C --> D[LLM 综合分析]
  D --> E{补丁状态}
  E -->|开源补丁可得| F[解析/下载 patch]
  F --> G[沙盒: 攻击确认 → 打补丁 → 再攻击]
  E -->|厂商闭源补丁| H[输出厂商补丁链接 + LLM 修复建议]
  E -->|无补丁 + 闭源| H
  E -->|无补丁 + 开源| I[LLM 生成 patch]
  I --> G
  G --> J[Markdown 报告]
  H --> J
```

## 输出文件

在 `-o` 指定目录下的 `<run-name>/`：

| 文件 | 内容 |
|------|------|
| `nvd.json` | NVD 原始 CVE 记录 |
| `enrichment.md` | 检索上下文 |
| `CVE_xxxx_xxxx_report.md` | 最终中文报告 |
| `report.json` | 结构化摘要 |

## 与 Strix 主扫描的关系

- **检索**：复用 `strix.tools.web_search.web_search`（Perplexity）。
- **沙盒验证**：复用 `CvePatchVerifier` Agent + Docker 运行时 + `terminal` / `python` / `file_edit` 等工具。
- **编排**：`strix/cve_pipeline/` 内独立 Python 流程，不经过 `strix -t` 主 Agent。

## 限制说明

- NVD 与 LLM 分类可能存在误差；GitHub patch 自动拉取仅覆盖常见 commit/PR URL。
- 闭源补丁不会自动应用，仅给出查阅指引。
- 沙盒验证依赖模型与目标代码是否已挂载到 `/workspace`；复杂漏洞可能需要更多迭代或人工介入。
