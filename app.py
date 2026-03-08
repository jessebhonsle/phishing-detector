from flask import Flask, request, render_template_string
import requests
import re
import ssl
import socket
import sqlite3
from urllib.parse import urlparse
from datetime import datetime
import os

app = Flask(__name__)

# -----------------------------
# DATABASE SETUP
# -----------------------------
def init_db():
    conn = sqlite3.connect("security.db")
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT,
        verdict TEXT,
        score INTEGER,
        timestamp TEXT
    )
    """)
    conn.commit()
    conn.close()

init_db()

# -----------------------------
# BLACKLIST
# -----------------------------
BLACKLIST = ["fakebank-login.com", "verify-account-secure.net"]

# -----------------------------
# SSL CHECK
# -----------------------------
def check_ssl(domain):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain):
                return True
    except:
        return False

# -----------------------------
# MAIN ANALYSIS
# -----------------------------
def analyze(url):
    risk = 0
    reasons = []

    if not url.startswith("http"):
        url = "https://" + url

    try:
        response = requests.get(url, timeout=5)
        final_url = response.url
    except:
        return "HIGH RISK - Likely Phishing", 10, ["Website unreachable"]

    parsed = urlparse(final_url)
    domain = parsed.netloc.replace("www.", "")

    # HTTPS check
    if parsed.scheme != "https":
        risk += 2
        reasons.append("Not using HTTPS")

    # SSL certificate check
    if not check_ssl(domain):
        risk += 2
        reasons.append("Invalid SSL certificate")

    # IP address check
    if re.search(r"\d+\.\d+\.\d+\.\d+", domain):
        risk += 3
        reasons.append("Using IP address")

    # Suspicious keywords
    keywords = ["login", "verify", "secure", "bank", "account"]
    if any(k in final_url.lower() for k in keywords):
        risk += 2
        reasons.append("Suspicious keywords detected")

    # Long URL
    if len(final_url) > 75:
        risk += 1
        reasons.append("URL too long")

    # @ redirection trick
    if "@" in final_url:
        risk += 3
        reasons.append("@ redirection detected")

    # Blacklist check
    if domain in BLACKLIST:
        risk += 5
        reasons.append("Domain blacklisted")

    # Final verdict
    if risk >= 8:
        verdict = "HIGH RISK - Likely Phishing"
    elif risk >= 4:
        verdict = "SUSPICIOUS WEBSITE"
    else:
        verdict = "LIKELY LEGITIMATE"

    # Save log
    conn = sqlite3.connect("security.db")
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO logs (url, verdict, score, timestamp) VALUES (?, ?, ?, ?)",
        (url, verdict, risk, str(datetime.now()))
    )
    conn.commit()
    conn.close()

    return verdict, risk, reasons


# -----------------------------
# HOME PAGE
# -----------------------------
@app.route("/", methods=["GET", "POST"])
def home():
    verdict = ""
    score = ""
    details = ""

    if request.method == "POST":
        url = request.form["url"]
        verdict, score, reasons = analyze(url)
        details = "<br>".join(reasons)

    return render_template_string("""
    <html>
    <body style="background:#0f172a;color:white;text-align:center;font-family:Arial">
        <h2>Advanced Phishing Detection System</h2>

        <form method="POST">
            <input name="url" placeholder="Enter website URL"
            required style="padding:10px;width:300px">

            <br><br>

            <button type="submit"
            style="padding:10px 20px">Analyze</button>
        </form>

        <h3>{{ verdict }}</h3>

        <p>Risk Score: {{ score }}</p>

        <p>{{ details|safe }}</p>

        <br>

        <a href="/admin" style="color:cyan">
        Go to Admin Dashboard
        </a>

    </body>
    </html>
    """, verdict=verdict, score=score, details=details)


# -----------------------------
# ADMIN DASHBOARD
# -----------------------------
@app.route("/admin")
def admin():

    conn = sqlite3.connect("security.db")
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM logs")

    data = cursor.fetchall()

    conn.close()

    return render_template_string("""
    <html>

    <body style="background:#111827;color:white;font-family:Arial">

        <h2>Admin Dashboard</h2>

        <h3>Detection Logs</h3>

        <table border="1" cellpadding="5">

            <tr>
                <th>ID</th>
                <th>URL</th>
                <th>Verdict</th>
                <th>Score</th>
                <th>Time</th>
            </tr>

            {% for row in data %}

            <tr>

                <td>{{ row[0] }}</td>
                <td>{{ row[1] }}</td>
                <td>{{ row[2] }}</td>
                <td>{{ row[3] }}</td>
                <td>{{ row[4] }}</td>

            </tr>

            {% endfor %}

        </table>

        <br>

        <a href="/" style="color:cyan">Back</a>

    </body>

    </html>
    """, data=data)


# -----------------------------
# RUN APP (Render compatible)
# -----------------------------
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)