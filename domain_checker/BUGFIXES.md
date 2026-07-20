# Bug fixes (original script → this package)

| # | Problem | Fix |
|---|---|---|
| 1 | Comment said 70% but `MIN_SIMILARITY = 50` — short cores (`ab`≈`ac`) false positive | Default **70%**; cores `< 5` chars require **85%** |
| 2 | `is_confusable(greedy=True)` flags **every** Latin domain (letters that *have* lookalikes); `len(False)` also TypeError | Use `is_dangerous()` + non-ASCII-after-IDNA |
| 3 | Excel/URL cells (`https://x.com/a`, `www.x.com`) not normalized | `sanitize_domain()` |
| 4 | DNS + HTTP shared one semaphore (head-of-line risk under load) | Separate `dns_sem` / `http_sem` |
| 5 | `TCPConnector(limit=0)` unlimited sockets | Cap to `MAX_CONCURRENT_HTTP` |
| 6 | O(n×m) full scan always | Length-band prefilter (`LENGTH_BAND`) + fallback |
| 7 | Parking only via redirect host | Also sniff first 4KB body for parking phrases |
| 8 | `getaddrinfo` via deprecated `get_event_loop()` | `get_running_loop()` |
| 9 | Duplicate domains in input | Dedup in `read_domains` / Excel ingest |
| 10 | Unsorted report | Sort by keyword hit, then similarity desc |
| 11 | Dead `get_registered_domain` unused in main path | Kept as helper; pipeline uses sanitize + tldextract |
| 12 | No Excel / Teams path | `excel_ingest.py`, `teams_notify.py`, `pipeline.py` |

## Still intentional / known limits

- Only **alive** domains are scored (dead lookalikes skipped by design).
- Leet `1` expands to all-`i` or all-`l`, not mixed permutations.
- Homoglyph flag ≠ automatic brand match; pairs with similarity/keyword.
- `ssl=False` on HTTP checks — needed for broken phishing certs; use only in this scanner.
