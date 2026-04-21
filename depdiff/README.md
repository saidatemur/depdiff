# DepDiff 🔍

**Yazılım Tedarik Zinciri Güvenliği – Bağımlılık Değişiklik Dedektörü**

DepDiff, iki bağımlılık dosyası (snapshot) arasındaki değişiklikleri analiz ederek tedarik zinciri saldırılarına karşı güvenlik riski skoru üretir. Python ve Node.js ekosistemlerini destekler; GitHub Actions ve pre-commit hook ile CI/CD pipeline'a entegre edilebilir.

---

## Motivasyon

2024 yılında gerçekleşen **LiteLLM tedarik zinciri saldırısı**, açık kaynak paket güncellemelerinin ne kadar tehlikeli olabileceğini gözler önüne serdi. DepDiff, bu tür saldırıları `pip install` veya `npm install` öncesinde tespit etmeyi hedefler.

**Tespit ettiği saldırı vektörleri:**

| Senaryo | Örnek Saldırı |
|---|---|
| Hash değişikliği (aynı versiyon) | Paket deposuna injection |
| Download URL değişikliği | Mirror poisoning |
| Versiyon düşürme | Bilinen CVE'ye geri dönüş |
| Şüpheli yeni paket | Typosquatting (pilow vs pillow) |
| Bilinen CVE içeren versiyon | OSV.dev entegrasyonu |

---

## Desteklenen Dosya Formatları

- `requirements.txt` (pip, `--hash` destekli)
- `poetry.lock`
- `package-lock.json` (npm v2/v3)

---

## Kurulum

### Gereksinimler
- Python 3.10+
- İnternet bağlantısı (OSV.dev API için; `--no-vuln` ile devre dışı bırakılabilir)

```bash
git clone https://github.com/saidatemur/depdiff
cd depdiff
pip install -r requirements.txt
```

> **Not:** DepDiff runtime'da hiçbir üçüncü taraf kütüphane kullanmaz. Yalnızca Python standart kütüphanesi — bu bilinçli bir güvenlik kararıdır.

---

## Kullanım

### Temel kullanım

```bash
python cli.py <eski_dosya> <yeni_dosya>
```

### Örnekler

```bash
# Python bağımlılıkları karşılaştırma
python cli.py fixtures/python/requirements_old.txt fixtures/python/requirements_new.txt

# Node.js bağımlılıkları
python cli.py fixtures/node/package-lock-old.json fixtures/node/package-lock-new.json

# JSON rapor üret
python cli.py old.txt new.txt --json report.json

# OSV.dev sorgusu olmadan (offline/hızlı mod)
python cli.py old.txt new.txt --no-vuln

# Performans istatistikleri
python cli.py old.txt new.txt --perf

# CI: sadece CRITICAL bulunca başarısız say
python cli.py old.txt new.txt --fail-on critical
```

### Seçenekler

| Seçenek | Açıklama |
|---|---|
| `--no-vuln` | OSV.dev sorgusunu atla |
| `--json FILE` | JSON raporu kaydet |
| `--fail-on LEVEL` | `critical`, `high`, `medium`, `any` — CI çıkış kodu için eşik |
| `--perf` | Zaman ve bellek kullanımını göster |

---

## Çıktı Örneği

```
═════════════════════════════════════════════════════════════════
  DepDiff – Supply Chain Security Report
═════════════════════════════════════════════════════════════════
  Old snapshot : requirements_old.txt
  New snapshot : requirements_new.txt
  Generated at : 2025-01-15 14:32 UTC
─────────────────────────────────────────────────────────────────
  Packages changed : 7
  Risk breakdown   : 1 CRITICAL  2 HIGH  2 MEDIUM  2 LOW

[CRITICAL] flask  (python)
           🔴 flask @ 2.2.2 — HASH CHANGED (CRITICAL)
           Score: 90/100
           • Integrity hash mismatch for same version 2.2.2 — possible tampering!

[HIGH    ] numpy  (python)
           ↓ numpy: 1.23.4 → 1.21.0 ⚠
           Score: 50/100
           • Version downgraded 1.23.4 → 1.21.0 — may re-introduce known vulnerabilities
```

---

## Risk Seviyeleri

| Skor | Seviye | Anlamı |
|---|---|---|
| 0–20 | 🟢 LOW | Rutin değişiklik |
| 21–49 | 🟡 MEDIUM | İnceleme önerilir |
| 50–79 | 🟠 HIGH | CI pipeline'ı durdurabilir |
| 80–100 | 🔴 CRITICAL | Muhtemel saldırı — acil inceleme |

---

## CI/CD Entegrasyonu

### GitHub Actions

`.github/workflows/ci.yml` dosyası hazır gelir. Pull request her açıldığında:
1. Önceki commit'teki bağımlılık dosyasını baseline olarak alır
2. DepDiff ile karşılaştırır
3. HIGH+ bulgu varsa pipeline'ı durdurur
4. JSON raporu artifact olarak yükler

### Pre-commit Hook

```bash
pip install pre-commit
pre-commit install
```

Her `git commit` öncesinde bağımlılık dosyası değiştiyse DepDiff otomatik çalışır.

---

## Testleri Çalıştırma

```bash
# Tüm testler
pytest tests/ -v

# Coverage raporu ile
pytest tests/ -v --cov=depdiff --cov-report=term-missing

# Sadece bir test sınıfı
pytest tests/ -v -k TestDiffer
```

---

## Proje Yapısı

```
depdiff/
├── cli.py                        # Giriş noktası
├── depdiff/
│   ├── __init__.py
│   ├── parsers.py                # requirements.txt / poetry.lock / package-lock.json
│   ├── differ.py                 # Diff motoru + risk skoru
│   ├── vuln_checker.py           # OSV.dev API istemcisi
│   ├── scorer.py                 # Nihai skorlama + risk seviyesi
│   └── reporter.py               # Terminal + JSON çıktı
├── tests/
│   └── test_depdiff.py           # 20+ test senaryosu
├── fixtures/
│   ├── python/
│   │   ├── requirements_old.txt  # Baseline fixture
│   │   └── requirements_new.txt  # 9 farklı risk senaryosu
│   └── node/
│       ├── package-lock-old.json
│       └── package-lock-new.json
├── .github/
│   └── workflows/ci.yml          # GitHub Actions
├── .pre-commit-config.yaml
└── requirements.txt
```

---

## Sınırlılıklar ve Gelecek İyileştirmeler

- `yarn.lock` ve `pnpm-lock.yaml` henüz desteklenmiyor
- OSV.dev API gecikmeli olabilir; offline CVE veritabanı eklenebilir
- Maintainer değişikliği kontrolü (PyPI/npm API) gelecekte eklenecek
- SBOM (CycloneDX/SPDX) çıktı formatı planlanıyor

---


