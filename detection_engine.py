"""
SOC Dashboard - Tespit Motoru
Logları okur, kurallara göre alert üretir
Wazuh'un yaptığını Python'da simüle eder
"""

import json
import re
import os
from collections import defaultdict
from datetime import datetime

ALERT_FILE = "data/alerts.json"
LOG_FILE = "data/logs/security.log"

# --- Kural Tanımları (Wazuh kurallarının Python karşılığı) ---

RULES = [
    {
        "id": "R001",
        "name": "SSH Brute Force",
        "severity": "HIGH",
        "mitre_id": "T1110",
        "mitre_technique": "Brute Force",
        "pattern": r"Failed password for .+ from (\d+\.\d+\.\d+\.\d+)",
        "threshold": 5,        # 5+ eşleşme → alert
        "window_lines": 50,    # Son 50 log içinde
        "description": "Kısa sürede çok sayıda başarısız SSH giriş denemesi"
    },
    {
        "id": "R002",
        "name": "Port Scan",
        "severity": "MEDIUM",
        "mitre_id": "T1046",
        "mitre_technique": "Network Service Discovery",
        "pattern": r"UFW BLOCK.+SRC=(\d+\.\d+\.\d+\.\d+).+DPT=(\d+)",
        "threshold": 4,
        "window_lines": 30,
        "description": "Birden fazla porta engellenen bağlantı denemesi"
    },
    {
        "id": "R003",
        "name": "Privilege Escalation",
        "severity": "CRITICAL",
        "mitre_id": "T1078",
        "mitre_technique": "Valid Accounts",
        "pattern": r"sudo.+USER=root.+COMMAND=(/bin/bash|/bin/sh|/usr/bin/python)",
        "threshold": 1,
        "window_lines": 10,
        "description": "Root shell açma girişimi tespit edildi"
    },
    {
        "id": "R004",
        "name": "Data Exfiltration",
        "severity": "CRITICAL",
        "mitre_id": "T1041",
        "mitre_technique": "Exfiltration Over C2 Channel",
        "pattern": r"bytes=(\d{8,})",   # 100MB+ transfer
        "threshold": 1,
        "window_lines": 20,
        "description": "Anormalde büyük veri transferi tespit edildi"
    },
    {
        "id": "R005",
        "name": "C2 Beacon",
        "severity": "HIGH",
        "mitre_id": "T1071",
        "mitre_technique": "Application Layer Protocol",
        "pattern": r"UFW ALLOW.+DPT=(4444|1337|31337|8888|9999)",
        "threshold": 3,
        "window_lines": 100,
        "description": "Bilinen C2 portuna düzenli bağlantı tespit edildi"
    },
    {
        "id": "R006",
        "name": "Suspicious Process",
        "severity": "HIGH",
        "mitre_id": "T1059",
        "mitre_technique": "Command and Scripting Interpreter",
        "pattern": r"(wget|curl).+http.+(payload|backdoor|shell|exploit|malware)",
        "threshold": 1,
        "window_lines": 10,
        "description": "Şüpheli dosya indirme komutu tespit edildi"
    },
    {
        "id": "R007",
        "name": "Root Login Accepted",
        "severity": "HIGH",
        "mitre_id": "T1078",
        "mitre_technique": "Valid Accounts",
        "pattern": r"Accepted.+for root from (\d+\.\d+\.\d+\.\d+)",
        "threshold": 1,
        "window_lines": 10,
        "description": "Root kullanıcısına uzaktan giriş kabul edildi"
    },
    {
        "id": "R008",
        "name": "Failed Sudo Attempt",
        "severity": "LOW",
        "mitre_id": "T1548",
        "mitre_technique": "Abuse Elevation Control Mechanism",
        "pattern": r"sudo.+NOT in sudoers",
        "threshold": 1,
        "window_lines": 10,
        "description": "Yetkisiz sudo komutu denemesi"
    },
]

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def load_alerts():
    if os.path.exists(ALERT_FILE):
        with open(ALERT_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return []


def save_alerts(alerts):
    os.makedirs("data", exist_ok=True)
    with open(ALERT_FILE, "w", encoding="utf-8") as f:
        json.dump(alerts, f, ensure_ascii=False, indent=2)


def read_recent_logs(n=200):
    if not os.path.exists(LOG_FILE):
        return []
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()
    return [l.strip() for l in lines[-n:] if l.strip()]


def extract_ip(log_line, pattern):
    m = re.search(pattern, log_line)
    if m:
        for g in m.groups():
            if g and re.match(r"\d+\.\d+\.\d+\.\d+", g):
                return g
    return "bilinmiyor"


def analyze_logs():
    """Logları tara, kuralları uygula, yeni alertler üret"""
    logs = read_recent_logs(200)
    if not logs:
        return []

    existing_alerts = load_alerts()
    new_alerts = []

    for rule in RULES:
        window = logs[-rule["window_lines"]:]
        matches = [l for l in window if re.search(rule["pattern"], l, re.IGNORECASE)]

        if len(matches) >= rule["threshold"]:
            source_ip = extract_ip(matches[0], rule["pattern"])

            # Aynı kural için son 60 saniyede alert açıldı mı kontrol et
            recent = [
                a for a in existing_alerts
                if a.get("rule_id") == rule["id"]
                and (datetime.now() - datetime.fromisoformat(a["timestamp"])).seconds < 60
            ]
            if recent:
                continue

            alert = {
                "id": f"ALT-{rule['id']}-{int(datetime.now().timestamp())}",
                "timestamp": datetime.now().isoformat(),
                "rule_id": rule["id"],
                "type": rule["name"],
                "severity": rule["severity"],
                "source_ip": source_ip,
                "details": f"{rule['description']} ({len(matches)} eşleşme)",
                "mitre_id": rule["mitre_id"],
                "mitre_technique": rule["mitre_technique"],
                "status": "open",
                "matched_logs": matches[:3]
            }
            new_alerts.append(alert)

    if new_alerts:
        all_alerts = existing_alerts + new_alerts
        save_alerts(all_alerts[-200:])

    return new_alerts


def get_stats():
    """Dashboard için istatistik özeti"""
    alerts = load_alerts()

    total = len(alerts)
    open_alerts = [a for a in alerts if a.get("status") == "open"]
    by_severity = defaultdict(int)
    by_type = defaultdict(int)
    by_ip = defaultdict(int)

    for a in alerts:
        by_severity[a["severity"]] += 1
        by_type[a["type"]] += 1
        by_ip[a["source_ip"]] += 1

    top_ips = sorted(by_ip.items(), key=lambda x: x[1], reverse=True)[:5]

    return {
        "total": total,
        "open": len(open_alerts),
        "critical": by_severity.get("CRITICAL", 0),
        "high": by_severity.get("HIGH", 0),
        "medium": by_severity.get("MEDIUM", 0),
        "low": by_severity.get("LOW", 0),
        "by_type": dict(by_type),
        "top_ips": top_ips,
        "recent_alerts": sorted(alerts, key=lambda x: x["timestamp"], reverse=True)[:10]
    }


def close_alert(alert_id):
    alerts = load_alerts()
    for a in alerts:
        if a["id"] == alert_id:
            a["status"] = "closed"
            break
    save_alerts(alerts)


if __name__ == "__main__":
    print("Loglar analiz ediliyor...")
    new = analyze_logs()
    if new:
        for a in new:
            print(f"[{a['severity']}] {a['type']} — {a['source_ip']}")
    else:
        print("Yeni alert yok.")

    stats = get_stats()
    print(f"\nToplam: {stats['total']} | Açık: {stats['open']} | "
          f"Critical: {stats['critical']} | High: {stats['high']}")
