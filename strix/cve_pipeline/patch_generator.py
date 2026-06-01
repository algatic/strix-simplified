from __future__ import annotations

import json

from .llm_client import complete
from .models import AnalysisResult, NvdRecord


GENERATE_PATCH_SYSTEM = """You are an expert security engineer generating a minimal unified diff patch
for an open-source vulnerability. Output ONLY a valid unified diff (---/+++ lines) that could be applied
with `patch -p1`. No markdown fences. If insufficient context, output a short comment line starting with
# INSUFFICIENT_CONTEXT and explain what files/lines are needed."""


def generate_patch(
    record: NvdRecord,
    analysis: AnalysisResult,
    *,
    source_snippet: str = "",
    repo_layout: str = "",
) -> str:
    user = json.dumps(
        {
            "cve_id": record.cve_id,
            "description": record.description,
            "overview": analysis.overview,
            "weaknesses": record.weaknesses,
            "oss_repo_hints": analysis.oss_repo_hints,
            "source_snippet": source_snippet[:50000],
            "repo_layout": repo_layout[:20000],
        },
        ensure_ascii=False,
        indent=2,
    )
    return complete(GENERATE_PATCH_SYSTEM, user, temperature=0.1)
