import pytest

from strix.cve_pipeline.nvd_client import normalize_cve_id


def test_normalize_cve_id() -> None:
    assert normalize_cve_id("cve-2024-12345") == "CVE-2024-12345"


def test_normalize_cve_id_invalid() -> None:
    with pytest.raises(ValueError):
        normalize_cve_id("not-a-cve")
