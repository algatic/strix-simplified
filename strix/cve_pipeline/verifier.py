from __future__ import annotations

import asyncio
import uuid
from pathlib import Path
from typing import Any

from strix.agents.CvePatchVerifier import CvePatchVerifier
from strix.agents.state import AgentState
from strix.llm.config import LLMConfig
from strix.telemetry.tracer import Tracer, set_global_tracer

from .models import AnalysisResult, NvdRecord, VerificationOutcome


def _build_verification_task(
    record: NvdRecord,
    analysis: AnalysisResult,
    patch_content: str,
    *,
    repo_path: str | None,
) -> str:
    repo_note = (
        f"Source repository is available under {repo_path} (also under /workspace if mounted)."
        if repo_path
        else "No local repository mounted; simulate verification using files under /workspace/cve_verify/."
    )
    return f"""<cve_patch_verification>
<cve_id>{record.cve_id}</cve_id>
<overview>
{analysis.overview}
</overview>
<vulnerability_description>
{record.description}
</vulnerability_description>
{repo_note}

<workspace_layout>
Create /workspace/cve_verify/ with:
- vulnerable/ (copy or recreate vulnerable snippets)
- patches/ (store patch files)
- logs/ (command output)
</workspace_layout>

<patch_to_apply>
{patch_content[:80000]}
</patch_to_apply>

<procedure>
1. Confirm attack path without patch (record evidence in logs/).
2. Apply patch to vulnerable code copy.
3. Re-run attack; iterate patch if still exploitable.
4. finish_scan with structured summary: attack_before, attack_after, patch_final, success.
</procedure>
</cve_patch_verification>"""


async def run_sandbox_verification(
    record: NvdRecord,
    analysis: AnalysisResult,
    patch_content: str,
    *,
    run_name: str,
    repo_path: str | None = None,
    local_sources: list[dict[str, Any]] | None = None,
    max_iterations: int = 50,
) -> VerificationOutcome:
    if not patch_content.strip() or patch_content.strip().startswith("# INSUFFICIENT"):
        return VerificationOutcome(
            attempted=False,
            success=False,
            process_log="No applicable patch content for sandbox verification.",
        )

    tracer = Tracer(run_name)
    set_global_tracer(tracer)

    verifier_state = AgentState(
        agent_name="CVE Patch Verifier",
        parent_id=None,
        max_iterations=max_iterations,
        task=_build_verification_task(record, analysis, patch_content, repo_path=repo_path),
    )

    verifier = CvePatchVerifier(
        {
            "llm_config": LLMConfig(scan_mode="standard", is_whitebox=True, interactive=False),
            "state": verifier_state,
            "max_iterations": max_iterations,
            "local_sources": local_sources or [],
        }
    )

    try:
        await verifier.agent_loop(verifier_state.task)
    except Exception as e:  # noqa: BLE001
        return VerificationOutcome(
            attempted=True,
            success=False,
            process_log=str(e),
            agent_summary=f"Verifier failed: {e}",
        )
    finally:
        from strix.runtime import cleanup_runtime

        cleanup_runtime()

    final = verifier.state.final_result or {}
    summary = str(
        final.get("executive_summary")
        or final.get("technical_analysis")
        or final.get("summary")
        or ""
    )
    blocked = any(
        kw in summary.lower()
        for kw in ("blocked", "mitigated", "fixed", "no longer", "失败", "无法利用", "已修复")
    )
    success = bool(summary) and blocked
    return VerificationOutcome(
        attempted=True,
        success=success,
        iterations=verifier_state.iteration,
        final_patch=patch_content,
        process_log=summary,
        agent_summary=summary,
    )


def run_sandbox_verification_sync(*args: Any, **kwargs: Any) -> VerificationOutcome:
    return asyncio.run(run_sandbox_verification(*args, **kwargs))
