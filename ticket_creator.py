"""
SOC Dashboard - Otomatik Incident Ticket Oluşturucu
CRITICAL/HIGH alert geldiğinde GitHub Issues'a otomatik ticket açar
Gerçek SOC'larda bu işlem SOAR platformları tarafından yapılır
"""

import json
import os
import urllib.request
import urllib.error

# GitHub ayarları — .env dosyasından veya environment variable'dan okunur
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GITHUB_REPO = os.environ.get("GITHUB_REPO", "")   # örnek: "kullanici/soc-dashboard"

TICKET_LOG = "data/tickets.json"

SEVERITY_LABELS = {
    "CRITICAL": ["incident", "critical", "security"],
    "HIGH":     ["incident", "high", "security"],
    "MEDIUM":   ["security", "medium"],
    "LOW":      ["security", "low"],
}

MITRE_URL = "https://attack.mitre.org/techniques/"


def load_tickets():
    if os.path.exists(TICKET_LOG):
        with open(TICKET_LOG, "r", encoding="utf-8") as f:
            return json.load(f)
    return []


def save_tickets(tickets):
    os.makedirs("data", exist_ok=True)
    with open(TICKET_LOG, "w", encoding="utf-8") as f:
        json.dump(tickets, f, ensure_ascii=False, indent=2)


def build_issue_body(alert):
    mitre_link = f"{MITRE_URL}{alert['mitre_id'].replace('.', '/')}/"
    return f"""## 🚨 Güvenlik Olayı — {alert['type']}

| Alan | Değer |
|------|-------|
| **Olay ID** | `{alert['id']}` |
| **Zaman** | {alert['timestamp']} |
| **Önem Derecesi** | **{alert['severity']}** |
| **Kaynak IP** | `{alert['source_ip']}` |
| **Durum** | {alert['status']} |

## Detaylar
{alert['details']}

## MITRE ATT&CK
- **Teknik ID:** [{alert['mitre_id']}]({mitre_link})
- **Teknik Adı:** {alert['mitre_technique']}

## Örnek Log Kayıtları
```
{chr(10).join(alert.get('matched_logs', ['Log kaydı mevcut değil'])[:3])}
```

## Önerilen Aksiyonlar
{get_recommended_actions(alert['type'])}

---
*Bu ticket SOC Dashboard tarafından otomatik oluşturulmuştur.*
"""


def get_recommended_actions(alert_type):
    actions = {
        "Brute Force": """
- [ ] Kaynak IP'yi firewall'da geçici olarak engelle
- [ ] Hedef hesabın şifresini sıfırla
- [ ] SSH fail2ban kurallarını kontrol et
- [ ] Başarılı giriş olup olmadığını doğrula
""",
        "Port Scan": """
- [ ] Kaynak IP'nin iç ağda olup olmadığını kontrol et
- [ ] IDS/IPS kurallarını güncelle
- [ ] Ağ segmentasyonunu gözden geçir
""",
        "Privilege Escalation": """
- [ ] Etkilenen kullanıcı hesabını askıya al
- [ ] Root ile yapılan tüm işlemleri incele (auditd)
- [ ] Sistem bütünlüğü kontrolü yap (AIDE/Tripwire)
- [ ] Incident response ekibini bilgilendir
""",
        "Data Exfiltration": """
- [ ] Hedef IP'yi hemen engelle
- [ ] Hangi verilerin aktarıldığını tespit et
- [ ] DLP (Data Loss Prevention) kurallarını güncelle
- [ ] Yasal ve uyum ekibini bilgilendir
""",
        "C2 Beacon": """
- [ ] Etkilenen sistemi ağdan izole et
- [ ] Sistem üzerinde malware taraması başlat
- [ ] C2 IP'sini tüm firewall'larda engelle
- [ ] IOC'leri threat intelligence platformuna ekle
""",
        "Suspicious Process": """
- [ ] İlgili process'i sonlandır
- [ ] İndirilen dosyaları sandbox'ta analiz et
- [ ] Sistemi quarantine moduna al
""",
        "Root Login Accepted": """
- [ ] SSH root girişini devre dışı bırak (PermitRootLogin no)
- [ ] Root ile yapılan tüm işlemleri incele
- [ ] Giriş kaynağı IP'sini doğrula
""",
    }
    return actions.get(alert_type, "- [ ] Olayı manuel olarak incele\n- [ ] Gerekirse escalate et")


def create_github_issue(alert):
    """GitHub Issues'a ticket açar"""
    if not GITHUB_TOKEN or not GITHUB_REPO:
        return None, "GitHub token veya repo ayarlı değil"

    title = f"[{alert['severity']}] {alert['type']} — {alert['source_ip']}"
    body = build_issue_body(alert)
    labels = SEVERITY_LABELS.get(alert["severity"], ["security"])

    payload = json.dumps({
        "title": title,
        "body": body,
        "labels": labels
    }).encode("utf-8")

    url = f"https://api.github.com/repos/{GITHUB_REPO}/issues"
    req = urllib.request.Request(url, data=payload, method="POST")
    req.add_header("Authorization", f"token {GITHUB_TOKEN}")
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/vnd.github.v3+json")

    try:
        with urllib.request.urlopen(req) as resp:
            result = json.loads(resp.read())
            return result.get("html_url"), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}: {e.read().decode()}"
    except Exception as e:
        return None, str(e)


def simulate_ticket(alert):
    """GitHub bağlantısı olmadan yerel ticket simülasyonu"""
    tickets = load_tickets()
    ticket = {
        "ticket_id": f"INC-{len(tickets)+1:04d}",
        "alert_id": alert["id"],
        "alert_type": alert["type"],
        "severity": alert["severity"],
        "source_ip": alert["source_ip"],
        "created_at": alert["timestamp"],
        "status": "open",
        "github_url": None,
        "body": build_issue_body(alert)
    }
    tickets.append(ticket)
    save_tickets(tickets)
    return ticket


def process_alert(alert, use_github=False):
    """
    Alert'i işle — CRITICAL veya HIGH ise ticket aç
    use_github=True → gerçek GitHub Issues
    use_github=False → yerel simülasyon
    """
    if alert["severity"] not in ("CRITICAL", "HIGH"):
        return None

    tickets = load_tickets()
    already_ticketed = any(t["alert_id"] == alert["id"] for t in tickets)
    if already_ticketed:
        return None

    if use_github and GITHUB_TOKEN and GITHUB_REPO:
        url, error = create_github_issue(alert)
        if error:
            print(f"GitHub hatası: {error} — yerel kayda geçiliyor")
            return simulate_ticket(alert)
        ticket = simulate_ticket(alert)
        ticket["github_url"] = url
        tickets = load_tickets()
        tickets[-1]["github_url"] = url
        save_tickets(tickets)
        print(f"GitHub issue açıldı: {url}")
        return ticket
    else:
        ticket = simulate_ticket(alert)
        print(f"Ticket oluşturuldu: {ticket['ticket_id']} — {alert['type']}")
        return ticket


def get_tickets():
    return load_tickets()


def load_alerts():
    alert_file = "data/alerts.json"
    if os.path.exists(alert_file):
        with open(alert_file, "r", encoding="utf-8") as f:
            return json.load(f)
    return []


if __name__ == "__main__":
    alerts = load_alerts()
    high_alerts = [a for a in alerts if a["severity"] in ("CRITICAL", "HIGH")]
    print(f"{len(high_alerts)} yüksek öncelikli alert bulundu")
    for alert in high_alerts[-5:]:
        ticket = process_alert(alert)
        if ticket:
            print(f"  {ticket['ticket_id']}: {ticket['alert_type']}")
