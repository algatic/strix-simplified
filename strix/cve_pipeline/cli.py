#!/usr/bin/env python3
"""CVE analysis pipeline: NVD + web_search + LLM branches + optional Strix sandbox verify."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from strix.config import apply_saved_config, apply_strix_local_credentials


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="CVE pipeline: NVD fetch, web enrichment, patch logic, sandbox verify, report.",
    )
    parser.add_argument("cve_id", help="CVE identifier, e.g. CVE-2024-1234")
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path("strix_runs/cve_pipeline"),
        help="Directory for reports and artifacts",
    )
    parser.add_argument(
        "--repo-path",
        type=str,
        default=None,
        help="Optional local open-source repo path mounted into sandbox for verification",
    )
    parser.add_argument(
        "--skip-web-search",
        action="store_true",
        help="Skip Perplexity web_search enrichment (NVD only)",
    )
    parser.add_argument(
        "--skip-sandbox",
        action="store_true",
        help="Skip Docker sandbox patch verification",
    )
    parser.add_argument(
        "--run-name",
        type=str,
        default=None,
        help="Tracer/run folder name under strix_runs",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    _configure_logging(args.verbose)

    apply_saved_config()
    apply_strix_local_credentials()

    from .pipeline import CvePipeline

    run_name = args.run_name or args.cve_id.replace("-", "_").lower()
    out = args.output_dir / run_name

    pipeline = CvePipeline(
        output_dir=out,
        skip_web_search=args.skip_web_search,
        skip_sandbox=args.skip_sandbox,
        repo_path=args.repo_path,
        run_name=run_name,
    )

    try:
        report_path = pipeline.run(args.cve_id)
    except Exception as e:  # noqa: BLE001
        logging.exception("CVE pipeline failed")
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"Report written to: {report_path}")
    sys.exit(0)


if __name__ == "__main__":
    main()
