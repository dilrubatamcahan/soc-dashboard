"""
SOC Dashboard - Tespit Motoru Birim Testleri
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from detection_engine import RULES, extract_ip, analyze_logs, get_stats
from log_generator import (
    brute_force_logs, port_scan_logs, privilege_escalation_logs,
    data_exfiltration_logs, c2_beacon_logs, suspicious_process_logs,
    normal_logs, timestamp
)
from ticket_creator import build_issue_body, get_recommended_actions, simulate_ticket


class TestLogGenerator(unittest.TestCase):

    def test_brute_force_logs_count(self):
        logs, src, user = brute_force_logs(10)
        self.assertGreaterEqual(len(logs), 10)

    def test_brute_force_contains_failed_password(self):
        logs, src, user = brute_force_logs(5)
        failed = [l for l in logs if "Failed password" in l]
        self.assertEqual(len(failed), 5)

    def test_port_scan_logs(self):
        logs, src = port_scan_logs()
        self.assertGreaterEqual(len(logs), 6)
        self.assertTrue(all("UFW BLOCK" in l for l in logs))

    def test_privilege_escalation_logs(self):
        logs, user, src = privilege_escalation_logs()
        self.assertEqual(len(logs), 2)
        sudo_logs = [l for l in logs if "sudo" in l]
        self.assertEqual(len(sudo_logs), 1)

    def test_data_exfiltration_logs(self):
        logs, src, dst, size = data_exfiltration_logs()
        self.assertEqual(len(logs), 2)
        self.assertGreaterEqual(size, 500)

    def test_c2_beacon_logs(self):
        logs, src, dst = c2_beacon_logs()
        self.assertEqual(len(logs), 5)
        self.assertTrue(all("DPT=4444" in l for l in logs))

    def test_suspicious_process_logs(self):
        logs, user, cmd = suspicious_process_logs()
        self.assertEqual(len(logs), 1)
        self.assertIn("EXECVE", logs[0])

    def test_normal_logs_count(self):
        logs = normal_logs(7)
        self.assertEqual(len(logs), 7)

    def test_timestamp_format(self):
        ts = timestamp()
        parts = ts.split()
        self.assertEqual(len(parts), 3)  # "Jun 28 12:00:00"

    def test_brute_force_src_is_valid_ip(self):
        _, src, _ = brute_force_logs(3)
        parts = src.split(".")
        self.assertEqual(len(parts), 4)
        self.assertTrue(all(p.isdigit() for p in parts))


class TestDetectionRules(unittest.TestCase):

    def test_rules_have_required_fields(self):
        required = {"id", "name", "severity", "mitre_id", "mitre_technique",
                    "pattern", "threshold", "window_lines", "description"}
        for rule in RULES:
            missing = required - set(rule.keys())
            self.assertEqual(missing, set(), f"Kural {rule.get('id')} eksik alan: {missing}")

    def test_rule_count(self):
        self.assertEqual(len(RULES), 8)

    def test_severity_values(self):
        valid = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        for rule in RULES:
            self.assertIn(rule["severity"], valid)

    def test_mitre_id_format(self):
        import re
        for rule in RULES:
            self.assertRegex(rule["mitre_id"], r"T\d{4}(\.\d{3})?")

    def test_extract_ip_from_ssh_log(self):
        log = "Jun 28 12:00:00 server01 sshd: Failed password for root from 45.33.32.156 port 54321 ssh2"
        pattern = r"Failed password for .+ from (\d+\.\d+\.\d+\.\d+)"
        ip = extract_ip(log, pattern)
        self.assertEqual(ip, "45.33.32.156")

    def test_extract_ip_from_ufw_log(self):
        log = "Jun 28 12:00:00 firewall01 kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.23 DST=192.168.1.1"
        pattern = r"UFW BLOCK.+SRC=(\d+\.\d+\.\d+\.\d+)"
        ip = extract_ip(log, pattern)
        self.assertEqual(ip, "198.51.100.23")

    def test_extract_ip_returns_unknown_on_no_match(self):
        ip = extract_ip("normal log line", r"(\d+\.\d+\.\d+\.\d+)")
        self.assertEqual(ip, "bilinmiyor")

    def test_r003_pattern_matches_bash(self):
        import re
        rule = next(r for r in RULES if r["id"] == "R003")
        log = "sudo: guest : TTY=pts/0 ; USER=root ; COMMAND=/bin/bash"
        self.assertIsNotNone(re.search(rule["pattern"], log))

    def test_r004_pattern_matches_large_transfer(self):
        import re
        rule = next(r for r in RULES if r["id"] == "R004")
        log = "auditd: type=SYSCALL bytes=524288000 key=data_transfer"
        self.assertIsNotNone(re.search(rule["pattern"], log))

    def test_r005_pattern_matches_c2_ports(self):
        import re
        rule = next(r for r in RULES if r["id"] == "R005")
        for port in ["4444", "1337", "31337"]:
            log = f"[UFW ALLOW] OUT=eth0 DPT={port}"
            self.assertIsNotNone(re.search(rule["pattern"], log))


class TestTicketCreator(unittest.TestCase):

    def _sample_alert(self):
        return {
            "id": "ALT-R001-9999999",
            "timestamp": "2026-06-28T12:00:00",
            "rule_id": "R001",
            "type": "Brute Force",
            "severity": "HIGH",
            "source_ip": "45.33.32.156",
            "details": "15 başarısız SSH giriş denemesi",
            "mitre_id": "T1110",
            "mitre_technique": "Brute Force",
            "status": "open",
            "matched_logs": ["Failed password for root from 45.33.32.156"]
        }

    def test_build_issue_body_contains_alert_info(self):
        alert = self._sample_alert()
        body = build_issue_body(alert)
        self.assertIn("ALT-R001-9999999", body)
        self.assertIn("45.33.32.156", body)
        self.assertIn("T1110", body)
        self.assertIn("HIGH", body)

    def test_build_issue_body_contains_mitre_link(self):
        alert = self._sample_alert()
        body = build_issue_body(alert)
        self.assertIn("attack.mitre.org", body)

    def test_build_issue_body_contains_matched_log(self):
        alert = self._sample_alert()
        body = build_issue_body(alert)
        self.assertIn("Failed password", body)

    def test_recommended_actions_brute_force(self):
        actions = get_recommended_actions("Brute Force")
        self.assertIn("fail2ban", actions)
        self.assertIn("IP", actions)

    def test_recommended_actions_unknown_type(self):
        actions = get_recommended_actions("Bilinmeyen Saldırı")
        self.assertIn("incele", actions)

    def test_simulate_ticket_creates_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            import ticket_creator
            original = ticket_creator.TICKET_LOG
            ticket_creator.TICKET_LOG = os.path.join(tmpdir, "tickets.json")
            try:
                alert = self._sample_alert()
                ticket = simulate_ticket(alert)
                self.assertIn("ticket_id", ticket)
                self.assertTrue(ticket["ticket_id"].startswith("INC-"))
                self.assertEqual(ticket["alert_type"], "Brute Force")
            finally:
                ticket_creator.TICKET_LOG = original

    def test_simulate_ticket_increments_id(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            import ticket_creator
            original = ticket_creator.TICKET_LOG
            ticket_creator.TICKET_LOG = os.path.join(tmpdir, "tickets.json")
            try:
                alert = self._sample_alert()
                t1 = simulate_ticket(alert)
                alert["id"] = "ALT-R001-0000002"
                t2 = simulate_ticket(alert)
                self.assertNotEqual(t1["ticket_id"], t2["ticket_id"])
            finally:
                ticket_creator.TICKET_LOG = original


class TestGetStats(unittest.TestCase):

    def test_stats_keys(self):
        stats = get_stats()
        for key in ["total", "open", "critical", "high", "medium", "low",
                    "by_type", "top_ips", "recent_alerts"]:
            self.assertIn(key, stats)

    def test_stats_values_are_non_negative(self):
        stats = get_stats()
        for key in ["total", "open", "critical", "high", "medium", "low"]:
            self.assertGreaterEqual(stats[key], 0)

    def test_top_ips_max_5(self):
        stats = get_stats()
        self.assertLessEqual(len(stats["top_ips"]), 5)

    def test_recent_alerts_max_10(self):
        stats = get_stats()
        self.assertLessEqual(len(stats["recent_alerts"]), 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
