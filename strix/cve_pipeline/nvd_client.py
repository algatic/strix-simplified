from __future__ import annotations

import os
import re
import time
from typing import Any

import requests

from .models import NvdRecord


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def normalize_cve_id(cve_id: str) -> str:
    match = re.search(r"CVE-\d{4}-\d{4,}", cve_id.strip(), re.IGNORECASE)
    if not match:
        raise ValueError(f"Invalid CVE id: {cve_id}")
    return match.group(0).upper()


def fetch_nvd_record(cve_id: str) -> NvdRecord:
    cve_id = normalize_cve_id(cve_id)
    headers: dict[str, str] = {"Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY") or os.getenv("nvd_api_key")
    if api_key:
        headers["apiKey"] = api_key
    else:
        time.sleep(6)

    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=headers,
        timeout=120,
    )
    response.raise_for_status()
    payload = response.json()
    vulnerabilities = payload.get("vulnerabilities") or []
    if not vulnerabilities:
        raise ValueError(f"CVE not found in NVD: {cve_id}")

    raw = vulnerabilities[0].get("cve") or {}
    return _parse_nvd_cve(cve_id, raw)


def _parse_nvd_cve(cve_id: str, raw: dict[str, Any]) -> NvdRecord:
    descriptions = raw.get("descriptions") or []
    desc_en = next(
        (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
        descriptions[0].get("value", "") if descriptions else "",
    )

    cvss_score = None
    cvss_vector = None
    severity = None
    metrics = raw.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metric_list = metrics.get(key) or []
        if metric_list:
            cvss_data = metric_list[0].get("cvssData") or {}
            cvss_score = cvss_data.get("baseScore")
            cvss_vector = cvss_data.get("vectorString")
            severity = metric_list[0].get("baseSeverity") or cvss_data.get("baseSeverity")
            break

    references: list[dict[str, str]] = []
    for ref in (raw.get("references") or []):
        url = ref.get("url", "")
        if not url:
            continue
        tags = ref.get("tags") or []
        references.append(
            {
                "url": url,
                "tags": ",".join(tags) if isinstance(tags, list) else str(tags),
            }
        )

    cpe_matches: list[str] = []
    for node in (raw.get("configurations") or []):
        for match in node.get("cpeMatch") or []:
            criteria = match.get("criteria") or match.get("cpe23Uri")
            if criteria:
                cpe_matches.append(str(criteria))

    weaknesses: list[str] = []
    for wk in raw.get("weaknesses") or []:
        for desc in wk.get("description") or []:
            val = desc.get("value")
            if val:
                weaknesses.append(str(val))

    return NvdRecord(
        cve_id=cve_id,
        raw=raw,
        description=desc_en,
        cvss_score=float(cvss_score) if cvss_score is not None else None,
        cvss_vector=cvss_vector,
        severity=severity,
        published=raw.get("published"),
        last_modified=raw.get("lastModified"),
        references=references,
        cpe_matches=cpe_matches,
        weaknesses=weaknesses,
    )


def nvd_to_markdown_summary(record: NvdRecord) -> str:
    lines = [
        f"# {record.cve_id}",
        "",
        f"**Published:** {record.published or 'n/a'}",
        f"**Last modified:** {record.last_modified or 'n/a'}",
        f"**Severity:** {record.severity or 'n/a'}",
        f"**CVSS:** {record.cvss_score or 'n/a'} {record.cvss_vector or ''}".strip(),
        "",
        "## Description",
        record.description,
        "",
        "## Weaknesses",
        "\n".join(f"- {w}" for w in record.weaknesses) or "- none",
        "",
        "## CPE",
        "\n".join(f"- {c}" for c in record.cpe_matches[:30]) or "- none",
        "",
        "## References",
    ]
    for ref in record.references[:40]:
        lines.append(f"- [{ref.get('tags', 'link')}]({ref['url']}) {ref['url']}")
    return "\n".join(lines)
