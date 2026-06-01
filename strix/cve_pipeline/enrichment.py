from __future__ import annotations

from .models import NvdRecord, WebSearchHit
from .nvd_client import normalize_cve_id


def _run_web_search(query: str) -> WebSearchHit:
    from strix.tools.web_search.web_search_actions import web_search

    result = web_search(query=query)
    if result.get("success"):
        return WebSearchHit(
            query=query,
            success=True,
            content=str(result.get("content") or ""),
            message=str(result.get("message") or ""),
        )
    return WebSearchHit(
        query=query,
        success=False,
        content="",
        message=str(result.get("message") or "web_search failed"),
    )


def enrich_cve(record: NvdRecord, *, skip_web: bool = False) -> list[WebSearchHit]:
    cve_id = normalize_cve_id(record.cve_id)
    if skip_web:
        return []

    queries = [
        f"{cve_id} vulnerability overview CVSS impact affected products",
        f"{cve_id} official patch fix advisory vendor",
        f"{cve_id} github commit patch diff open source fix",
        f"{cve_id} security community discussion exploit PoC mitigations",
        f"{cve_id} remediation workaround vendor bulletin",
    ]

    hits: list[WebSearchHit] = []
    for query in queries:
        hits.append(_run_web_search(query))
    return hits


def enrichment_to_context(record: NvdRecord, hits: list[WebSearchHit]) -> str:
    parts = [
        "## NVD baseline",
        record.description,
        "",
        "## Web enrichment",
    ]
    for hit in hits:
        parts.append(f"### Query: {hit.query}")
        if hit.success:
            parts.append(hit.content[:12000])
        else:
            parts.append(f"(failed: {hit.message})")
        parts.append("")
    return "\n".join(parts)
