from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from .analysis import analyze_cve, vendor_remediation
from .enrichment import enrich_cve, enrichment_to_context
from .models import PatchStatus, PipelineStage, ProductKind
from .nvd_client import fetch_nvd_record, normalize_cve_id
from .patch_generator import generate_patch
from .patch_resolver import resolve_patches, vendor_patch_guidance_text
from .report import assemble_report
from .verifier import run_sandbox_verification_sync

logger = logging.getLogger(__name__)


class CvePipeline:
    def __init__(
        self,
        *,
        output_dir: Path,
        skip_web_search: bool = False,
        skip_sandbox: bool = False,
        repo_path: str | None = None,
        run_name: str | None = None,
    ) -> None:
        self.output_dir = output_dir
        self.skip_web_search = skip_web_search
        self.skip_sandbox = skip_sandbox
        self.repo_path = repo_path
        self.run_name = run_name or "cve-pipeline-run"

    def run(self, cve_id: str) -> Path:
        stages: list[str] = []
        cve_id = normalize_cve_id(cve_id)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        stages.append(PipelineStage.NVD_FETCH.value)
        record = fetch_nvd_record(cve_id)
        (self.output_dir / "nvd.json").write_text(
            json.dumps(record.raw, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        stages.append(PipelineStage.ENRICHMENT.value)
        hits = enrich_cve(record, skip_web=self.skip_web_search)
        (self.output_dir / "enrichment.md").write_text(
            enrichment_to_context(record, hits),
            encoding="utf-8",
        )

        stages.append(PipelineStage.ANALYSIS.value)
        analysis = analyze_cve(record, hits)

        patch_content = ""
        vendor_guidance = ""
        remediation = ""
        verification = None
        patch_status = analysis.patch_status

        local_sources = self._local_sources()

        if patch_status == PatchStatus.OSS_PATCH_AVAILABLE:
            stages.append(PipelineStage.PATCH_RESOLVE.value)
            candidates = resolve_patches(record, analysis)
            patch_content = next((c.content for c in candidates if c.content), "") or ""
            if patch_content and not self.skip_sandbox:
                stages.append(PipelineStage.SANDBOX_VERIFY.value)
                verification = run_sandbox_verification_sync(
                    record,
                    analysis,
                    patch_content,
                    run_name=self.run_name,
                    repo_path=self.repo_path,
                    local_sources=local_sources,
                )

        elif patch_status == PatchStatus.VENDOR_PATCH_CLOSED:
            stages.append(PipelineStage.PATCH_RESOLVE.value)
            candidates = resolve_patches(record, analysis)
            vendor_guidance = vendor_patch_guidance_text(analysis, candidates)
            stages.append(PipelineStage.VENDOR_ADVISORY.value)
            rem = vendor_remediation(record, analysis, hits)
            remediation = str(rem.get("remediation_advice", ""))
            if not vendor_guidance:
                vendor_guidance = str(rem.get("vendor_patch_guidance", ""))

        elif patch_status == PatchStatus.NO_PATCH_FOUND:
            if analysis.product_kind == ProductKind.CLOSED_SOURCE:
                stages.append(PipelineStage.VENDOR_ADVISORY.value)
                rem = vendor_remediation(record, analysis, hits)
                vendor_guidance = str(rem.get("vendor_patch_guidance", ""))
                remediation = str(rem.get("remediation_advice", ""))
            elif analysis.product_kind == ProductKind.OPEN_SOURCE:
                stages.append(PipelineStage.PATCH_GENERATE.value)
                layout = self._repo_layout_hint()
                patch_content = generate_patch(
                    record,
                    analysis,
                    repo_layout=layout,
                )
                if patch_content and not patch_content.startswith("# INSUFFICIENT") and not self.skip_sandbox:
                    stages.append(PipelineStage.SANDBOX_VERIFY.value)
                    verification = run_sandbox_verification_sync(
                        record,
                        analysis,
                        patch_content,
                        run_name=self.run_name,
                        repo_path=self.repo_path,
                        local_sources=local_sources,
                    )
            else:
                stages.append(PipelineStage.VENDOR_ADVISORY.value)
                rem = vendor_remediation(record, analysis, hits)
                remediation = str(rem.get("remediation_advice", ""))

        else:
            stages.append(PipelineStage.VENDOR_ADVISORY.value)
            rem = vendor_remediation(record, analysis, hits)
            remediation = str(rem.get("remediation_advice", ""))

        stages.append(PipelineStage.REPORT.value)
        report = assemble_report(
            cve_id,
            record,
            hits,
            analysis,
            patch_status=patch_status,
            vendor_patch_guidance=vendor_guidance,
            remediation_advice=remediation,
            patch_content=patch_content,
            verification=verification,
            stages=stages,
        )

        report_path = self.output_dir / f"{cve_id.replace('-', '_')}_report.md"
        report_path.write_text(report.markdown_report, encoding="utf-8")
        (self.output_dir / "report.json").write_text(
            _report_to_json(report),
            encoding="utf-8",
        )
        logger.info("CVE pipeline completed: %s", report_path)
        return report_path

    def _local_sources(self) -> list[dict[str, Any]]:
        if not self.repo_path:
            return []
        path = Path(self.repo_path).resolve()
        if not path.is_dir():
            return []
        return [
            {
                "type": "local_code",
                "details": {
                    "target_path": str(path),
                    "workspace_subdir": "cve_repo",
                },
                "original": str(path),
            }
        ]

    def _repo_layout_hint(self) -> str:
        if not self.repo_path:
            return ""
        root = Path(self.repo_path)
        if not root.is_dir():
            return ""
        lines: list[str] = []
        for p in sorted(root.rglob("*"))[:200]:
            if p.is_file():
                rel = p.relative_to(root)
                lines.append(str(rel))
        return "\n".join(lines)


def _report_to_json(report: Any) -> str:
    import json

    from dataclasses import asdict

    data = asdict(report)
    data["analysis"]["product_kind"] = report.analysis.product_kind.value
    data["analysis"]["patch_status"] = report.analysis.patch_status.value
    data["patch_status"] = report.patch_status.value
    if report.verification:
        data["verification"] = asdict(report.verification)
    return json.dumps(data, ensure_ascii=False, indent=2)
