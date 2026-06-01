from __future__ import annotations

import re
from typing import Any

import requests

from .llm_client import complete_json
from .models import AnalysisResult, NvdRecord, PatchCandidate, PatchStatus


PATCH_FETCH_SYSTEM = """Extract open-source patch artifacts for a CVE. Return JSON:
- candidates (array of {source, url, patch_type, notes})
  patch_type: commit|pr|diff|release|advisory
- best_url (string or null)
- patch_unified_diff (string or null): raw unified diff if you can infer from URLs, else empty
- vendor_only_message (string): if patches are closed-source only, explain where users must look"""


def resolve_patches(record: NvdRecord, analysis: AnalysisResult) -> list[PatchCandidate]:
    ref_urls = [r["url"] for r in record.references[:25]]
    prompt = {
        "cve_id": record.cve_id,
        "patch_status": analysis.patch_status.value,
        "oss_repo_hints": analysis.oss_repo_hints,
        "vendor_patch_urls": analysis.vendor_patch_urls,
        "nvd_references": ref_urls,
    }
    data = complete_json(PATCH_FETCH_SYSTEM, str(prompt))

    candidates: list[PatchCandidate] = []
    for item in data.get("candidates") or []:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "")
        if not url:
            continue
        candidates.append(
            PatchCandidate(
                source=str(item.get("source") or "llm"),
                url=url,
                patch_type=str(item.get("patch_type") or "unknown"),
                notes=str(item.get("notes") or ""),
            )
        )

    best_url = data.get("best_url")
    diff_text = str(data.get("patch_unified_diff") or "")
    if best_url and not diff_text:
        diff_text = _try_fetch_patch_content(str(best_url))

    if diff_text and candidates:
        candidates[0].content = diff_text
    elif diff_text:
        candidates.append(
            PatchCandidate(
                source="inferred",
                url=str(best_url or ""),
                patch_type="diff",
                content=diff_text,
            )
        )

    return candidates


def _try_fetch_patch_content(url: str) -> str:
    if "github.com" not in url and "gitlab.com" not in url:
        return ""

    try:
        parts = url.split("github.com/")[-1].strip("/").split("/")
        if len(parts) >= 4 and parts[2] == "commit":
            owner, repo, _, sha = parts[0], parts[1], parts[2], parts[3]
            api_url = f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}"
            resp = requests.get(
                api_url, timeout=60, headers={"Accept": "application/vnd.github.diff"}
            )
            if resp.status_code == 200:
                return resp.text[:200000]
        if len(parts) >= 4 and parts[2] == "pull":
            owner, repo, _, pr_num = parts[0], parts[1], parts[2], parts[3]
            api_url = f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_num}"
            resp = requests.get(
                api_url, timeout=60, headers={"Accept": "application/vnd.github.diff"}
            )
            if resp.status_code == 200:
                return resp.text[:200000]
    except requests.RequestException:
        return ""
    return ""


def vendor_patch_guidance_text(analysis: AnalysisResult, candidates: list[PatchCandidate]) -> str:
    lines = [
        "该漏洞涉及闭源或仅厂商提供的补丁，请在以下位置自行获取并评估补丁：",
        "",
    ]
    urls = list(dict.fromkeys(analysis.vendor_patch_urls))
    for c in candidates:
        if c.url and c.url not in urls:
            urls.append(c.url)
    if not urls:
        lines.append("- 未在 NVD/检索结果中找到明确厂商补丁链接，请查阅产品安全公告与供应商支持门户。")
    else:
        for u in urls:
            lines.append(f"- {u}")
    lines.append("")
    lines.append("自动化沙盒验证未对闭源补丁二进制执行；请人工应用补丁后复测。")
    return "\n".join(lines)
