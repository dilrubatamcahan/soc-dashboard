"""
SOC Dashboard - Flask Web Arayüzü
"""

import json
import os
import threading
import time
from flask import Flask, render_template, jsonify, request, redirect, url_for

from detection_engine import analyze_logs, get_stats, close_alert, load_alerts
from log_generator import generate_scenario
from ticket_creator import process_alert, get_tickets

app = Flask(__name__)

# Arka planda sürekli log üretimi
_generator_running = False

def background_generator():
    while _generator_running:
        alert = generate_scenario()
        if alert:
            process_alert(alert)
        analyze_logs()
        time.sleep(5)


@app.route("/")
def index():
    stats = get_stats()
    return render_template("index.html", stats=stats)


@app.route("/alerts")
def alerts_page():
    alerts = sorted(load_alerts(), key=lambda x: x["timestamp"], reverse=True)
    severity_filter = request.args.get("severity", "all")
    status_filter = request.args.get("status", "all")

    if severity_filter != "all":
        alerts = [a for a in alerts if a["severity"] == severity_filter]
    if status_filter != "all":
        alerts = [a for a in alerts if a.get("status") == status_filter]

    return render_template("alerts.html", alerts=alerts,
                           severity_filter=severity_filter,
                           status_filter=status_filter)


@app.route("/tickets")
def tickets_page():
    tickets = sorted(get_tickets(), key=lambda x: x["created_at"], reverse=True)
    return render_template("tickets.html", tickets=tickets)


@app.route("/about")
def about():
    return render_template("about.html")


# --- API Endpoint'leri ---

@app.route("/api/stats")
def api_stats():
    return jsonify(get_stats())


@app.route("/api/alerts")
def api_alerts():
    alerts = sorted(load_alerts(), key=lambda x: x["timestamp"], reverse=True)
    return jsonify(alerts[:50])


@app.route("/api/alerts/<alert_id>/close", methods=["POST"])
def api_close_alert(alert_id):
    close_alert(alert_id)
    # Ticket kapat
    tickets = get_tickets()
    for t in tickets:
        if t["alert_id"] == alert_id:
            t["status"] = "closed"
    from ticket_creator import save_tickets
    save_tickets(tickets)
    return jsonify({"success": True})


@app.route("/api/generate", methods=["POST"])
def api_generate():
    """Manuel log/alert üret (demo için)"""
    alert = generate_scenario()
    if alert:
        ticket = process_alert(alert)
        analyze_logs()
        return jsonify({
            "alert": alert,
            "ticket": ticket
        })
    return jsonify({"alert": None, "message": "Normal log üretildi"})


@app.route("/api/tickets")
def api_tickets():
    return jsonify(get_tickets())


@app.route("/api/generator/start", methods=["POST"])
def start_generator():
    global _generator_running
    if not _generator_running:
        _generator_running = True
        t = threading.Thread(target=background_generator, daemon=True)
        t.start()
    return jsonify({"status": "running"})


@app.route("/api/generator/stop", methods=["POST"])
def stop_generator():
    global _generator_running
    _generator_running = False
    return jsonify({"status": "stopped"})


if __name__ == "__main__":
    os.makedirs("data/logs", exist_ok=True)
    # Başlangıç verisi yoksa üret
    if not os.path.exists("data/alerts.json"):
        print("Başlangıç verileri üretiliyor...")
        from log_generator import generate_initial_dataset
        generate_initial_dataset(40)
        analyze_logs()
        alerts = load_alerts()
        for a in alerts:
            process_alert(a)

    print("SOC Dashboard başlatılıyor → http://127.0.0.1:5080")
    app.run(debug=True, host="127.0.0.1", port=5080)
