# 🛡️ SOC Dashboard

Python ile geliştirilmiş Güvenlik Operasyon Merkezi (SOC) simülasyonu. 8 özel tespit kuralı, MITRE ATT&CK eşlemesi ve CRITICAL/HIGH alertlerde otomatik GitHub Issues ticket açan entegrasyon scripti içerir.

## Özellikler

- **Log Üreteci** — Gerçekçi syslog formatında 6 farklı saldırı senaryosu simüle eder
- **Tespit Motoru** — 8 özel kural ile brute-force, port tarama, privilege escalation, C2 beacon ve daha fazlasını tespit eder
- **Otomatik Ticket** — CRITICAL/HIGH alert tetiklendiğinde GitHub Issues'a otomatik incident ticket açar (gerçek SOC'larda SOAR platformlarının yaptığı işlem)
- **Web Dashboard** — Gerçek zamanlı alert izleme, filtreleme ve istatistik görselleştirme
- **MITRE ATT&CK** — Her alert MITRE teknik ID'siyle eşlenir

## Tespit Edilen Saldırı Türleri

| Kural | MITRE ID | Teknik | Önem |
|-------|----------|--------|------|
| SSH Brute Force | T1110 | Brute Force | HIGH |
| Port Scan | T1046 | Network Service Discovery | MEDIUM |
| Privilege Escalation | T1078 | Valid Accounts | CRITICAL |
| Data Exfiltration | T1041 | Exfiltration Over C2 Channel | CRITICAL |
| C2 Beacon | T1071 | Application Layer Protocol | HIGH |
| Suspicious Process | T1059 | Command and Scripting Interpreter | HIGH |
| Root Login | T1078 | Valid Accounts | HIGH |
| Failed Sudo | T1548 | Abuse Elevation Control Mechanism | LOW |

## Wazuh vs Splunk Karşılaştırması

| Özellik | Wazuh | Splunk |
|---------|-------|--------|
| Lisans | Açık kaynak (GPL) | Ticari (free tier: 500MB/gün) |
| Kurulum | Orta-Zor | Kolay |
| Log Kaynakları | Agent tabanlı | Evrensel forwarder |
| Kural Dili | XML (decoder/rules) | SPL (arama dili) |
| Dashboard | Kibana entegrasyonu | Yerleşik, güçlü |
| MITRE Mapping | Yerleşik | Eklenti ile |
| İdeal Senaryo | Endpoint güvenliği | Log analizi ve görselleştirme |

Bu proje her iki sistemin mantığını Python'da uygulayarak ikisini karşılaştırmalı olarak göstermektedir.

## Kurulum

```bash
git clone https://github.com/dilrubatamcahan/soc-dashboard.git
cd soc-dashboard
pip install flask
python -X utf8 app.py
```

Tarayıcıda aç: `http://127.0.0.1:5080`

## GitHub Issues Entegrasyonu

CRITICAL/HIGH alertlerde otomatik ticket açmak için:

```bash
export GITHUB_TOKEN=ghp_your_token_here
export GITHUB_REPO=kullanici/soc-dashboard
python -X utf8 app.py
```

Token olmadan sistem yerel simülasyon modunda çalışır.

## Proje Yapısı

```
soc-dashboard/
├── log_generator.py      # Saldırı senaryosu simülatörü
├── detection_engine.py   # 8 kurallı tespit motoru
├── ticket_creator.py     # Otomatik incident ticket
├── app.py                # Flask web arayüzü
├── templates/            # Türkçe HTML şablonları
├── static/               # CSS (koyu tema)
├── tests/                # 31 birim testi
└── data/                 # Log ve alert dosyaları
```

## Test

```bash
python -m pytest tests/ -v
# 31 passed
```

## Teknoloji

Python · Flask · GitHub Issues API · MITRE ATT&CK · Syslog · Regex
