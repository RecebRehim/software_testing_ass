# Domain Lookalike Checker

Suspicious domenləri legit brand list-i ilə müqayisə edir (Levenshtein, leetspeak, homoglyph, TLD-swap, keyword), alive/parked yoxlayır, CSV + Teams batch hazırlayır.

## Quick start

```bash
cd domain_checker
pip install -r requirements.txt

# Sadəcə checker (txt input)
# legit_domains.txt + suspicious_domains.txt eyni qovluqda
python checker.py

# CyberInt Excel → report → Teams (dry-run)
python pipeline.py --excel alert.xlsx --legit fixtures/legit_domains.txt --dry-run
```

## Tests

```bash
cd domain_checker
python -m pytest tests/ -q
```

## Docs

- Bug fixes + code notes: see PR description / `BUGFIXES.md`
- CyberInt → Teams stages: [`INTEGRATION.md`](INTEGRATION.md)
