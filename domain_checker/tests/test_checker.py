"""Unit tests for domain checker pure logic (no live network)."""

from __future__ import annotations

import csv
from pathlib import Path

import pytest
from openpyxl import Workbook

# Allow `python -m pytest` from domain_checker/
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checker import (  # noqa: E402
    build_keyword_list,
    build_legit_index,
    check_homoglyph,
    check_keyword_match,
    compare_domain,
    is_excluded_tld,
    is_tld_swap,
    leet_variants,
    normalize_domain,
    passes_match_filter,
    sanitize_domain,
    save_report,
    similarity_threshold,
)
from excel_ingest import extract_domains_from_excel  # noqa: E402
from teams_notify import build_teams_batches, chunked  # noqa: E402


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Example.COM", "example.com"),
        ("https://evil.com/login", "evil.com"),
        ("http://www.paypal-secure.com/x?y=1", "paypal-secure.com"),
        ("www.brand.com.", "brand.com"),
        ("  \ufeffBank.az  ", "bank.az"),
        ("", ""),
    ],
)
def test_sanitize_domain(raw, expected):
    assert sanitize_domain(raw) == expected


def test_leet_variants_ambiguous_one():
    variants = leet_variants("paypa1")
    assert "paypal" in variants
    assert "paypai" in variants


def test_excluded_tld():
    assert is_excluded_tld("phish.xyz") is True
    assert is_excluded_tld("phish.com") is False


def test_tld_swap():
    assert is_tld_swap("paypal.net", "paypal.com") is True
    assert is_tld_swap("paypai.com", "paypal.com") is False


def test_keyword_and_leetspeak_match():
    keywords = build_keyword_list(["kapitalbank.az", "paypal.com"])
    hit = check_keyword_match("login-kap1talbank-secure.com", keywords)
    assert hit["Keyword Match"] == "kapitalbank.az"
    assert hit["Keyword Source"] == "leetspeak"


def test_compare_domain_similarity():
    legit_map, legit_list = build_legit_index(["paypal.com", "google.com"])
    keywords = build_keyword_list(["paypal.com", "google.com"])
    match = compare_domain("paypa1.com", legit_map, legit_list, keywords)
    assert match is not None
    assert match["Closest Legit Domain"] == "paypal.com"
    assert match["Leetspeak"] == "YES"
    assert match["Similarity %"] >= 70
    assert passes_match_filter(match)


def test_short_core_threshold_stricter():
    assert similarity_threshold(3) == 85.0
    assert similarity_threshold(8) == 70.0


def test_short_core_false_positive_filtered():
    """'ab.com' vs 'ac.com' should not pass the length-aware filter alone."""
    legit_map, legit_list = build_legit_index(["ac.com"])
    keywords = build_keyword_list(["ac.com"])
    match = compare_domain("ab.com", legit_map, legit_list, keywords)
    assert match is not None
    # ~50% similarity — old MIN_SIMILARITY=50 would keep this; new filter drops it.
    assert match["Similarity %"] < 85
    assert passes_match_filter(match) is False


def test_homoglyph_clean_ascii_not_flagged():
    # Old bug: is_confusable(greedy=True) flagged every Latin domain.
    assert check_homoglyph("paypal.com") is False


def test_homoglyph_mixed_script_flagged():
    # Cyrillic 'а' + Latin letters — mixed-script spoof.
    assert check_homoglyph("рaypal.com") is True


def test_normalize_punycode():
    # xn--pple-43d.com → äpple.com style IDN if valid; at least no crash
    out = normalize_domain("xn--nxasr7f.com")
    assert isinstance(out, str)
    assert len(out) > 0


def test_save_report_roundtrip(tmp_path: Path):
    rows = [
        {
            "Suspicious Domain": "paypa1.com",
            "Alive": "YES",
            "Status Code": 200,
            "Final URL": "https://paypa1.com/",
            "IP": "1.2.3.4",
            "Parked": "NO",
            "Closest Legit Domain": "paypal.com",
            "Levenshtein Distance": 1,
            "Similarity %": 83.3,
            "Leetspeak": "YES",
            "Homoglyph": "NO",
            "TLD Swap": "NO",
            "Keyword Match": "",
            "Keyword Source": "",
        }
    ]
    path = tmp_path / "report.csv"
    save_report(rows, str(path))
    with open(path, encoding="utf-8") as f:
        reader = list(csv.DictReader(f))
    assert reader[0]["Suspicious Domain"] == "paypa1.com"


def test_excel_extract(tmp_path: Path):
    wb = Workbook()
    ws = wb.active
    ws.append(["Domain", "Severity"])
    ws.append(["https://evil-paypal.com/login", "high"])
    ws.append(["www.Evil-Paypal.com", "high"])  # dup after sanitize
    ws.append(["legit-looking.xyz", "low"])
    path = tmp_path / "alert.xlsx"
    wb.save(path)

    domains = extract_domains_from_excel(path)
    assert domains == ["evil-paypal.com", "legit-looking.xyz"]


def test_teams_batches_of_ten():
    results = [
        {"Suspicious Domain": f"d{i}.com", "Closest Legit Domain": "x.com", "Similarity %": 90}
        for i in range(25)
    ]
    payloads = build_teams_batches(results, batch_size=10)
    assert len(payloads) == 3
    assert len(list(chunked(results, 10))[0]) == 10
    assert len(list(chunked(results, 10))[2]) == 5
