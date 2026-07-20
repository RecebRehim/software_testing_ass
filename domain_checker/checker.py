"""
Domain similarity / lookalike checker.

Pipeline:
  1. Read legit + suspicious domain lists
  2. Filter spam-prone TLDs
  3. DNS + HTTP liveness (alive only continue)
  4. Similarity / leetspeak / homoglyph / TLD-swap / keyword scoring
  5. Write report.csv
"""

from __future__ import annotations

import asyncio
import csv
import re
from typing import Any
from urllib.parse import urlparse

import aiohttp
import tldextract
from confusable_homoglyphs import confusables
from rapidfuzz.distance import Levenshtein

from config import (
    DNS_TIMEOUT,
    EXCLUDED_TLDS,
    HTTP_TIMEOUT,
    LEET_MAP_COMMON,
    LEGIT_FILE,
    LENGTH_BAND,
    MAX_CONCURRENT_DNS,
    MAX_CONCURRENT_HTTP,
    MIN_KEYWORD_LEN,
    MIN_SIMILARITY,
    PARKING_BODY_SNIPPETS,
    PARKING_INDICATORS,
    REPORT_FILE,
    SHORT_CORE_LEN,
    SHORT_CORE_MIN_SIMILARITY,
    SUSPICIOUS_FILE,
)

_tld_extractor = tldextract.TLDExtract(include_psl_private_domains=True)

# Strip scheme / path / port / trailing dots from raw Excel cells.
_URLISH = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)


def sanitize_domain(raw: str) -> str:
    """Normalize a free-form cell value into a bare hostname."""
    # BOM may sit after leading spaces in pasted Excel cells.
    value = raw.replace("\ufeff", "").strip().lower()
    if not value:
        return ""

    if _URLISH.match(value) or "/" in value or "?" in value:
        if "://" not in value:
            value = "http://" + value
        parsed = urlparse(value)
        host = parsed.hostname or ""
    else:
        host = value.split("/")[0].split("?")[0]

    host = host.strip(".")
    if host.startswith("www."):
        host = host[4:]
    # Drop bracketed IPv6 / accidental spaces
    host = host.strip("[]").strip()
    return host


def read_domains(filename: str) -> list[str]:
    domains: list[str] = []
    seen: set[str] = set()
    with open(filename, "r", encoding="utf-8-sig") as f:
        for line in f:
            domain = sanitize_domain(line)
            if domain and domain not in seen:
                seen.add(domain)
                domains.append(domain)
    return domains


def leet_variants(text: str) -> set[str]:
    """Unambiguous leet map + both readings of '1' (i and l)."""
    base = text.translate(LEET_MAP_COMMON)
    return {base, base.replace("1", "l"), base.replace("1", "i")}


def get_registered_domain(domain: str) -> str:
    ext = _tld_extractor(domain)
    if ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return domain


def is_excluded_tld(domain: str) -> bool:
    ext = _tld_extractor(domain)
    suffix_labels = ext.suffix.split(".") if ext.suffix else []
    return bool(EXCLUDED_TLDS.intersection(suffix_labels))


def normalize_domain(domain: str) -> str:
    """Decode punycode labels to Unicode when possible."""
    if "xn--" not in domain:
        return domain
    try:
        return domain.encode("ascii").decode("idna")
    except Exception:
        return domain


def check_homoglyph(domain: str) -> bool:
    """
    Detect IDN / mixed-script lookalike risk.

    NOTE: confusables.is_confusable(..., greedy=True) is the WRONG check —
    it flags every Latin letter that *has* a lookalike elsewhere (≈ all domains).
    Use is_dangerous() for mixed-script confusion, plus non-ASCII after IDNA decode.
    """
    try:
        domain_to_check = normalize_domain(domain)
        if confusables.is_dangerous(domain_to_check):
            return True
        # Pure single-script IDN spoofs (e.g. all-Cyrillic "аррӏе.com")
        return any(ord(c) > 127 for c in domain_to_check if c not in ".-")
    except Exception:
        return False


def is_tld_swap(suspicious_registered: str, legit_registered: str) -> bool:
    s_ext = _tld_extractor(suspicious_registered)
    l_ext = _tld_extractor(legit_registered)
    return (
        bool(s_ext.domain)
        and s_ext.domain == l_ext.domain
        and s_ext.suffix != l_ext.suffix
    )


def build_keyword_list(legit_domains: list[str]) -> list[tuple[str, str]]:
    keywords: list[tuple[str, str]] = []
    seen: set[str] = set()
    for legit in legit_domains:
        ext = _tld_extractor(legit)
        core = ext.domain.replace("-", "").lower()
        if len(core) >= MIN_KEYWORD_LEN and core not in seen:
            seen.add(core)
            keywords.append((core, legit))
    return keywords


def check_keyword_match(
    domain: str, keywords: list[tuple[str, str]]
) -> dict[str, str]:
    ext = _tld_extractor(domain)
    haystack_raw = f"{ext.subdomain}{ext.domain}".replace("-", "").replace(".", "").lower()
    haystack_variants = leet_variants(haystack_raw)

    for core, legit in keywords:
        if core in haystack_raw:
            return {"Keyword Match": legit, "Keyword Source": "raw"}
        if any(core in variant for variant in haystack_variants):
            return {"Keyword Match": legit, "Keyword Source": "leetspeak"}

    return {"Keyword Match": "", "Keyword Source": ""}


def build_legit_index(
    legit_domains: list[str],
) -> tuple[dict[str, str], list[str]]:
    legit_map: dict[str, str] = {}
    legit_list: list[str] = []
    for legit in legit_domains:
        ext = _tld_extractor(legit)
        core_domain = ext.domain
        if not core_domain:
            continue
        if core_domain not in legit_map:
            legit_map[core_domain] = legit
            legit_list.append(core_domain)
    return legit_map, legit_list


def similarity_threshold(core_len: int) -> float:
    if core_len < SHORT_CORE_LEN:
        return SHORT_CORE_MIN_SIMILARITY
    return MIN_SIMILARITY


def compare_domain(
    suspicious: str,
    legit_map: dict[str, str],
    legit_list: list[str],
    keywords: list[tuple[str, str]],
) -> dict[str, Any] | None:
    ext = _tld_extractor(suspicious)
    suspicious_core = ext.domain
    if not suspicious_core or not legit_list:
        return None

    suspicious_normalized = normalize_domain(suspicious_core)
    candidate_queries = {suspicious_normalized, *leet_variants(suspicious_normalized)}

    best_matched_core: str | None = None
    best_similarity = -1.0
    best_query = suspicious_normalized
    best_is_leet = False

    for query in candidate_queries:
        qlen = len(query)
        for legit_core in legit_list:
            # Skip obvious length mismatches — large win on big lists.
            if abs(len(legit_core) - qlen) > LENGTH_BAND:
                continue
            sim = Levenshtein.normalized_similarity(query, legit_core) * 100
            if sim > best_similarity:
                best_similarity = sim
                best_matched_core = legit_core
                best_query = query
                best_is_leet = query != suspicious_normalized

    if best_matched_core is None:
        # Length band may have skipped everything; fall back to full scan once.
        for query in candidate_queries:
            for legit_core in legit_list:
                sim = Levenshtein.normalized_similarity(query, legit_core) * 100
                if sim > best_similarity:
                    best_similarity = sim
                    best_matched_core = legit_core
                    best_query = query
                    best_is_leet = query != suspicious_normalized

    if best_matched_core is None:
        return None

    best_distance = Levenshtein.distance(best_query, best_matched_core)
    keyword_result = check_keyword_match(suspicious, keywords)
    closest_legit_full = legit_map[best_matched_core]

    return {
        "Suspicious Domain": suspicious,
        "Closest Legit Domain": closest_legit_full,
        "Levenshtein Distance": best_distance,
        "Similarity %": round(best_similarity, 1),
        "Leetspeak": "YES" if best_is_leet else "NO",
        "Homoglyph": "YES" if check_homoglyph(suspicious) else "NO",
        "TLD Swap": "YES" if is_tld_swap(suspicious, closest_legit_full) else "NO",
        "Keyword Match": keyword_result["Keyword Match"],
        "Keyword Source": keyword_result["Keyword Source"],
    }


def passes_match_filter(match: dict[str, Any]) -> bool:
    """Keep row if similar enough (length-aware) or keyword hit."""
    if match.get("Keyword Match"):
        return True
    core_len = len(_tld_extractor(match["Suspicious Domain"]).domain or "")
    return match["Similarity %"] >= similarity_threshold(core_len)


async def resolve_ip(domain: str, dns_sem: asyncio.Semaphore) -> str | None:
    async with dns_sem:
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(domain, None),
                timeout=DNS_TIMEOUT,
            )
            return infos[0][4][0]
        except Exception:
            return None


def _is_parked(final_url: str, body_sample: str = "") -> bool:
    url_l = final_url.lower()
    if any(ind in url_l for ind in PARKING_INDICATORS):
        return True
    body_l = body_sample.lower()
    return any(snip in body_l for snip in PARKING_BODY_SNIPPETS)


async def check_domain_alive(
    session: aiohttp.ClientSession,
    dns_sem: asyncio.Semaphore,
    http_sem: asyncio.Semaphore,
    domain: str,
) -> dict[str, Any]:
    ip = await resolve_ip(domain, dns_sem)

    if ip is None:
        return {
            "Alive": "NO",
            "Status Code": "",
            "Final URL": "",
            "IP": "",
            "Parked": "",
        }

    async with http_sem:
        for scheme in ("https://", "http://"):
            url = f"{scheme}{domain}"
            try:
                async with session.get(
                    url,
                    timeout=aiohttp.ClientTimeout(total=HTTP_TIMEOUT),
                    allow_redirects=True,
                    ssl=False,
                    headers={"User-Agent": "Mozilla/5.0 (compatible; DomainCheck/1.0)"},
                ) as resp:
                    final_url = str(resp.url)
                    # Only sniff a small prefix — enough for parking banners.
                    try:
                        body_sample = (await resp.content.read(4096)).decode(
                            "utf-8", errors="ignore"
                        )
                    except Exception:
                        body_sample = ""

                    return {
                        "Alive": "YES",
                        "Status Code": resp.status,
                        "Final URL": final_url,
                        "IP": ip,
                        "Parked": "YES" if _is_parked(final_url, body_sample) else "NO",
                    }
            except Exception:
                continue

        return {
            "Alive": "NO",
            "Status Code": "",
            "Final URL": "",
            "IP": ip,
            "Parked": "",
        }


async def check_domains_async(domains: list[str]) -> dict[str, dict[str, Any]]:
    dns_sem = asyncio.Semaphore(MAX_CONCURRENT_DNS)
    http_sem = asyncio.Semaphore(MAX_CONCURRENT_HTTP)
    connector = aiohttp.TCPConnector(limit=MAX_CONCURRENT_HTTP, ssl=False)

    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [
            check_domain_alive(session, dns_sem, http_sem, domain)
            for domain in domains
        ]
        results = await asyncio.gather(*tasks)

    return dict(zip(domains, results))


def save_report(results: list[dict[str, Any]], path: str = REPORT_FILE) -> None:
    fieldnames = [
        "Suspicious Domain",
        "Alive",
        "Status Code",
        "Final URL",
        "IP",
        "Parked",
        "Closest Legit Domain",
        "Levenshtein Distance",
        "Similarity %",
        "Leetspeak",
        "Homoglyph",
        "TLD Swap",
        "Keyword Match",
        "Keyword Source",
    ]
    with open(path, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in results:
            writer.writerow(row)


def run_pipeline(
    legit_file: str = LEGIT_FILE,
    suspicious_file: str = SUSPICIOUS_FILE,
    report_file: str = REPORT_FILE,
) -> list[dict[str, Any]]:
    legit_domains = read_domains(legit_file)
    suspicious_domains = read_domains(suspicious_file)

    core_domains = [d for d in suspicious_domains if not is_excluded_tld(d)]
    tld_excluded_count = len(suspicious_domains) - len(core_domains)

    print(
        f"TLD filtri: {tld_excluded_count} domen (xyz/shop/... ) çıxarıldı, "
        f"{len(core_domains)} qaldı"
    )

    print(f"Aliveness yoxlanılır: {len(core_domains)} domen...")
    alive_map = asyncio.run(check_domains_async(core_domains))

    alive_domains = [d for d in core_domains if alive_map[d]["Alive"] == "YES"]

    print(f"Alive: {len(alive_domains)} / {len(core_domains)}")
    print("Similarity/homoglyph/TLD-swap hesablanır...")

    legit_map, legit_list = build_legit_index(legit_domains)
    keywords = build_keyword_list(legit_domains)

    results: list[dict[str, Any]] = []
    for domain in alive_domains:
        match = compare_domain(domain, legit_map, legit_list, keywords)
        if not match:
            continue
        if passes_match_filter(match):
            match.update(alive_map[domain])
            results.append(match)

    # Highest risk first for analysts / Teams batching.
    results.sort(
        key=lambda r: (
            0 if r.get("Keyword Match") else 1,
            -float(r.get("Similarity %") or 0),
            r.get("Suspicious Domain") or "",
        )
    )

    save_report(results, report_file)

    parked_count = sum(1 for r in results if r.get("Parked") == "YES")
    keyword_count = sum(1 for r in results if r.get("Keyword Match"))
    leet_count = sum(1 for r in results if r.get("Leetspeak") == "YES")

    print("=" * 60)
    print("Done!")
    print(f"Legit Domains        : {len(legit_domains)}")
    print(f"Suspicious Domains   : {len(suspicious_domains)}")
    print(f"TLD Excluded         : {tld_excluded_count}")
    print(f"Checked (core TLDs)  : {len(core_domains)}")
    print(f"Alive                : {len(alive_domains)}")
    print(f"Matched (in report)  : {len(results)}")
    print(f"  - Keyword match    : {keyword_count}")
    print(f"  - Leetspeak hit    : {leet_count}")
    print(f"Parked pages         : {parked_count}")
    print(f"Report               : {report_file}")
    print("=" * 60)
    return results


def main() -> None:
    run_pipeline()


if __name__ == "__main__":
    main()
