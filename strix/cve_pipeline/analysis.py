from __future__ import annotations

import json

from .llm_client import complete_json
from .models import AnalysisResult, NvdRecord, PatchStatus, ProductKind, WebSearchHit
from .nvd_client import nvd_to_markdown_summary


ANALYSIS_SYSTEM = """You are a CVE intelligence analyst. Synthesize NVD data and web search results.
Return strict JSON only with keys:
- overview (string): comprehensive vulnerability situation in Chinese, include community insights
- product_kind (open_source|closed_source|unknown)
- patch_status (oss_patch_available|vendor_patch_closed|no_patch_found|unknown)
- has_vendor_patch (boolean)
- vendor_patch_urls (array of strings, vendor advisories or KB pages)
- oss_repo_hints (array of strings, github/gitlab repo or file paths if open source)
- community_notes (string)
- reasoning (string, brief)
Rules:
- oss_patch_available: public patch/diff/commit exists for open source
- vendor_patch_closed: vendor patch exists but product or patch artifacts are closed/proprietary
- no_patch_found: no reliable patch yet
- If unsure, use unknown and explain in reasoning"""


def analyze_cve(record: NvdRecord, hits: list[WebSearchHit]) -> AnalysisResult:
    nvd_md = nvd_to_markdown_summary(record)
    web_blob = "\n\n".join(
        f"Q: {h.query}\nA: {h.content[:8000]}" if h.success else f"Q: {h.query}\nFAILED: {h.message}"
        for h in hits
    )
    user = f"CVE: {record.cve_id}\n\n{nvd_md}\n\n## Web searches\n{web_blob}"
    data = complete_json(ANALYSIS_SYSTEM, user)

    product_kind = ProductKind(data.get("product_kind", "unknown"))
    patch_status = PatchStatus(data.get("patch_status", "unknown"))

    return AnalysisResult(
        overview=str(data.get("overview", record.description)),
        product_kind=product_kind,
        patch_status=patch_status,
        has_vendor_patch=bool(data.get("has_vendor_patch")),
        vendor_patch_urls=[str(u) for u in data.get("vendor_patch_urls") or []],
        oss_repo_hints=[str(h) for h in data.get("oss_repo_hints") or []],
        community_notes=str(data.get("community_notes", "")),
        reasoning=str(data.get("reasoning", "")),
    )


REMEDIATION_SYSTEM = """You are a security remediation advisor. Given CVE context for closed-source
or no-patch scenarios, produce actionable remediation in Chinese as JSON:
- vendor_patch_guidance (string): where to obtain vendor patches, step-by-step for humans
- remediation_advice (string): compensating controls, detection, hardening, upgrade paths"""


def vendor_remediation(record: NvdRecord, analysis: AnalysisResult, hits: list[WebSearchHit]) -> dict[str, str]:
    context = json.dumps(
        {
            "cve": record.cve_id,
            "description": record.description,
            "analysis": {
                "overview": analysis.overview,
                "product_kind": analysis.product_kind.value,
                "patch_status": analysis.patch_status.value,
                "vendor_urls": analysis.vendor_patch_urls,
            },
            "web": [h.content[:4000] for h in hits if h.success][:5],
        },
        ensure_ascii=False,
        indent=2,
    )
    return complete_json(REMEDIATION_SYSTEM, context)
