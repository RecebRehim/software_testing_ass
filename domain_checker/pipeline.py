"""
Orchestrator for the CyberInt → checker → Teams pipeline.

Usage (local / dry-run):
  python pipeline.py --excel alert.xlsx --legit legit_domains.txt --dry-run

Usage (post to Teams):
  export TEAMS_WEBHOOK_URL='https://...'
  python pipeline.py --excel alert.xlsx --legit legit_domains.txt
"""

from __future__ import annotations

import argparse
import asyncio
import os
import tempfile
from pathlib import Path

from checker import run_pipeline
from excel_ingest import extract_domains_from_excel, write_domains_txt
from teams_notify import build_teams_batches, post_to_teams_webhook


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="CyberInt domain lookalike pipeline")
    p.add_argument("--excel", required=True, help="CyberInt Excel export path")
    p.add_argument("--legit", default="legit_domains.txt", help="Legit brand domains list")
    p.add_argument("--sheet", default=None, help="Excel sheet name (default: active)")
    p.add_argument("--column", default=None, help="Domain column header or 0-based index")
    p.add_argument("--report", default="report.csv", help="Output CSV path")
    p.add_argument("--batch-size", type=int, default=10, help="Teams alert batch size")
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Build Teams payloads but do not POST",
    )
    p.add_argument(
        "--webhook",
        default=os.environ.get("TEAMS_WEBHOOK_URL", ""),
        help="Teams Incoming Webhook URL (or TEAMS_WEBHOOK_URL env)",
    )
    return p.parse_args()


def main() -> None:
    args = parse_args()
    column: str | int | None = args.column
    if column is not None and str(column).isdigit():
        column = int(column)

    domains = extract_domains_from_excel(args.excel, sheet_name=args.sheet, column=column)
    print(f"Excel-dən {len(domains)} unikal domen çıxarıldı")

    with tempfile.TemporaryDirectory() as tmp:
        suspicious_path = Path(tmp) / "suspicious_domains.txt"
        write_domains_txt(domains, suspicious_path)
        results = run_pipeline(
            legit_file=args.legit,
            suspicious_file=str(suspicious_path),
            report_file=args.report,
        )

    payloads = build_teams_batches(results, batch_size=args.batch_size)
    print(f"Teams batch sayı: {len(payloads)} (batch_size={args.batch_size})")

    if args.dry_run or not results:
        print("Dry-run / empty — Teams-ə göndərilmədi")
        return

    if not args.webhook:
        raise SystemExit("TEAMS_WEBHOOK_URL / --webhook lazımdır (və ya --dry-run istifadə et)")

    asyncio.run(post_to_teams_webhook(args.webhook, payloads))
    print("Teams alertləri göndərildi")


if __name__ == "__main__":
    main()
