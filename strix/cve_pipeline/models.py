from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ProductKind(str, Enum):
    OPEN_SOURCE = "open_source"
    CLOSED_SOURCE = "closed_source"
    UNKNOWN = "unknown"


class PatchStatus(str, Enum):
    OSS_PATCH_AVAILABLE = "oss_patch_available"
    VENDOR_PATCH_CLOSED = "vendor_patch_closed"
    NO_PATCH_FOUND = "no_patch_found"
    UNKNOWN = "unknown"


class PipelineStage(str, Enum):
    NVD_FETCH = "nvd_fetch"
    ENRICHMENT = "enrichment"
    ANALYSIS = "analysis"
    PATCH_RESOLVE = "patch_resolve"
    VENDOR_ADVISORY = "vendor_advisory"
    PATCH_GENERATE = "patch_generate"
    SANDBOX_VERIFY = "sandbox_verify"
    REPORT = "report"


@dataclass
class NvdRecord:
    cve_id: str
    raw: dict[str, Any]
    description: str
    cvss_score: float | None
    cvss_vector: str | None
    severity: str | None
    published: str | None
    last_modified: str | None
    references: list[dict[str, str]]
    cpe_matches: list[str]
    weaknesses: list[str]


@dataclass
class WebSearchHit:
    query: str
    success: bool
    content: str
    message: str = ""


@dataclass
class PatchCandidate:
    source: str
    url: str
    patch_type: str
    content: str | None = None
    notes: str = ""


@dataclass
class AnalysisResult:
    overview: str
    product_kind: ProductKind
    patch_status: PatchStatus
    has_vendor_patch: bool
    vendor_patch_urls: list[str] = field(default_factory=list)
    oss_repo_hints: list[str] = field(default_factory=list)
    community_notes: str = ""
    reasoning: str = ""


@dataclass
class VerificationOutcome:
    attempted: bool
    success: bool
    attack_confirmed_before_patch: bool | None = None
    attack_blocked_after_patch: bool | None = None
    iterations: int = 0
    final_patch: str = ""
    process_log: str = ""
    agent_summary: str = ""


@dataclass
class CvePipelineReport:
    cve_id: str
    overview: str
    nvd_summary: str
    enrichment_summary: str
    analysis: AnalysisResult
    patch_status: PatchStatus
    vendor_patch_guidance: str = ""
    remediation_advice: str = ""
    patch_content: str = ""
    verification: VerificationOutcome | None = None
    markdown_report: str = ""
    stages_completed: list[str] = field(default_factory=list)
