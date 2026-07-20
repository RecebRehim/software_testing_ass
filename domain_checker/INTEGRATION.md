# Domain Lookalike Checker — CyberInt → Teams Integration

Bu sənəd kod düzəlişlərindən **sonrakı** mərhələlərin ardıcıllığını izah edir.

## Məqsəd

```
CyberInt alert (Excel)
        ↓
  domain extract + sanitize
        ↓
  TLD filter → DNS/HTTP alive
        ↓
  similarity / keyword / homoglyph
        ↓
  report.csv
        ↓
  Teams-ə 10-luq batch alert
```

## Mərhələ 0 — Hazırkı status (bu PR)

Kod bug-fix + lokal/pipeline skeleton:

| Modul | Rol |
|---|---|
| `checker.py` | Oxşarlıq, alive, CSV |
| `excel_ingest.py` | CyberInt Excel-dən domen çıxarma |
| `teams_notify.py` | 10-luq Adaptive Card batch |
| `pipeline.py` | Uçdan-uca orchestrator |

Lokal dry-run:

```bash
cd domain_checker
pip install -r requirements.txt
python pipeline.py --excel alert.xlsx --legit legit_domains.txt --dry-run
```

## Mərhələ 1 — CyberInt Excel müqaviləsi (kontrakt)

Birinci addım inteqrasiya kodu yazmaq deyil — **Excel formatını sabitləməkdir**.

Razılaşdırılmalı:

1. Hansı sheet (ad / həmişə active)?
2. Domain hansı column-dadır? (`Domain`, `URL`, `IOC`, …)
3. Hüceyrədə nə olur: `evil.com` / `https://evil.com/path` / `www.evil.com`?
4. Bir sətirdə birdən çox indikator ola bilərmi?
5. Fayl haradan gəlir: manual download, email attachment, S3, CyberInt API?

`excel_ingest.extract_domains_from_excel()` artıq header auto-detect + URL sanitize edir.
CyberInt-dən **1 real sample Excel** götürüb fixture kimi `fixtures/` altına qoymaq növbəti konkret işdir.

## Mərhələ 2 — Legit brand list-i

`legit_domains.txt` sizin qorunan brendlər / rəsmi domenlərdir.

- SOC / brand protection komandasından master list
- Versiyalanmış fayl (git) və ya daxili share
- Minimum: `domain` core ≥ 5 simvol keyword üçün faydalıdır

Bu list olmadan similarity işləmir.

## Mərhələ 3 — Scheduler / trigger

Alert axını necə işə düşəcək (birini seçin):

| Variant | Nə vaxt |
|---|---|
| **A. Manual** | Analyst Excel endirir → `pipeline.py` işə salır |
| **B. Cron / systemd** | Məs: hər saat folder-ə düşən yeni `.xlsx` |
| **C. CyberInt API poll** | API-dən yeni alert/export çək, Excel və ya JSON parse et |
| **D. Webhook receiver** | CyberInt → sizin kiçik HTTP service → pipeline |

Tövsiyə: əvvəl **A**, sonra **B**. API (C/D) CyberInt-in sizin tenant-dakı imkanlarından asılıdır.

## Mərhələ 4 — Teams 10-luq göstərici

`teams_notify.build_teams_batches(results, batch_size=10)` Adaptive Card hazırlayır.

Quraşdırma:

1. Teams kanalında **Incoming Webhook** connector açın
2. URL-i `TEAMS_WEBHOOK_URL` kimi saxlayın (secret — git-ə yazmayın)
3. Pipeline:

```bash
export TEAMS_WEBHOOK_URL='https://outlook.office.com/webhook/...'
python pipeline.py --excel alert.xlsx --legit legit_domains.txt
```

25 match → 3 mesaj (10 + 10 + 5). Nəticələr similarity/keyword-ə görə sort olunur — ən risklilər birinci batch-də.

Sonra (opsional): Incoming Webhook əvəzinə Bot Framework / Graph API — auth + edit/update üçün.

## Mərhələ 5 — Operativ sərtləşdirmə

Production-a keçəndə:

- [ ] Secret-lər env / vault-da
- [ ] Rate limit (CyberInt + Teams)
- [ ] Dedup: eyni domen 24s saat ərzində yenidən Teams-ə getməsin
- [ ] Severity qaydası (məs: Similarity≥90 və ya Keyword → high)
- [ ] Parked=YES olanları ayrıca kanal / aşağı prioritet
- [ ] Structured logging + metric (alive %, match %, error)
- [ ] Allowlist (öz staging domenləriniz)

## Ardıcıllıq (nəyi indi, nəyi sonra)

```
✅ İndi   : checker bug-fix + unit test + pipeline skeleton
➡️ Sonra 1: 1 real CyberInt Excel fixture + column mapping doğrula
➡️ Sonra 2: legit_domains.txt-i doldur, dry-run ilə report.csv bax
➡️ Sonra 3: Teams webhook ilə 10-luq mesajı test kanalında yoxla
➡️ Sonra 4: cron/manual runbook
➡️ Sonra 5: (lazım olsa) CyberInt API avtomatlaşdırma
```

## Niyə bu sıra?

Kod hazır olmadan API/Teams yazmaq debug-u çətinləşdirir.
Əvvəl **deterministik lokal pipeline** (Excel → CSV), sonra **notif**, ən sonda **pull avtomatlaşdırması**.
