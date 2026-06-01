from __future__ import annotations

from .models import (
    AnalysisResult,
    CvePipelineReport,
    NvdRecord,
    PatchStatus,
    VerificationOutcome,
    WebSearchHit,
)
from .nvd_client import nvd_to_markdown_summary


def build_markdown_report(report: CvePipelineReport) -> str:
    a = report.analysis
    v = report.verification
    sections = [
        f"# CVE 分析报告 — {report.cve_id}",
        "",
        "## 漏洞整体情况",
        report.overview,
        "",
        "## NVD 基线数据",
        report.nvd_summary,
        "",
        "## 检索与社区信息摘要",
        report.enrichment_summary,
        "",
        "## 分析结论",
        f"- **产品类型:** {a.product_kind.value}",
        f"- **补丁状态:** {a.patch_status.value}",
        f"- **厂商补丁:** {'是' if a.has_vendor_patch else '否'}",
        "",
        a.reasoning,
        "",
    ]

    if report.vendor_patch_guidance:
        sections.extend(["## 闭源/厂商补丁获取指引", report.vendor_patch_guidance, ""])

    if report.remediation_advice:
        sections.extend(["## 修复建议", report.remediation_advice, ""])

    if report.patch_content:
        sections.extend(
            [
                "## 补丁内容",
                "```diff",
                report.patch_content[:100000],
                "```",
                "",
            ]
        )

    if v:
        sections.extend(
            [
                "## 沙盒验证",
                f"- **已尝试:** {v.attempted}",
                f"- **验证通过:** {v.success}",
                f"- **迭代次数:** {v.iterations}",
                "",
                "### 过程记录",
                v.process_log or v.agent_summary or "无",
                "",
            ]
        )

    sections.extend(["## 流水线阶段", ", ".join(report.stages_completed)])
    return "\n".join(sections)


def assemble_report(
    cve_id: str,
    record: NvdRecord,
    hits: list[WebSearchHit],
    analysis: AnalysisResult,
    *,
    patch_status: PatchStatus,
    vendor_patch_guidance: str = "",
    remediation_advice: str = "",
    patch_content: str = "",
    verification: VerificationOutcome | None = None,
    stages: list[str],
) -> CvePipelineReport:
    enrichment_summary = "\n".join(
        f"- **{h.query}:** {'OK' if h.success else 'FAIL — ' + h.message}"
        for h in hits
    )
    report = CvePipelineReport(
        cve_id=cve_id,
        overview=analysis.overview,
        nvd_summary=nvd_to_markdown_summary(record),
        enrichment_summary=enrichment_summary,
        analysis=analysis,
        patch_status=patch_status,
        vendor_patch_guidance=vendor_patch_guidance,
        remediation_advice=remediation_advice,
        patch_content=patch_content,
        verification=verification,
        stages_completed=stages,
    )
    report.markdown_report = build_markdown_report(report)
    return report
