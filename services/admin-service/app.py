"""
Admin Service - VULNERABLE: Injection (OWASP API8)
Vulnerabilities:
  - SQL Injection in search/filter endpoints
  - Command Injection in system diagnostic endpoint
  - No input validation or parameterized queries
  - SSRF in URL fetch utility
"""

from flask import Flask, request, jsonify
import sqlite3
import subprocess
import os
import requests as http_requests

app = Flask(__name__)

USER_SERVICE_URL = os.getenv("USER_SERVICE_URL", "http://user-service:5001")

def get_db():
    conn = sqlite3.connect("/tmp/admin.db")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            user_id INTEGER,
            action TEXT,
            details TEXT,
            ip_address TEXT
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS config (
            key TEXT PRIMARY KEY,
            value TEXT,
            secret INTEGER DEFAULT 0
        )
    """)
    # Seed data
    logs = [
        (1, "login", "Successful login from admin", "10.0.0.1"),
        (2, "order_create", "Created order #1", "10.0.0.2"),
        (3, "login_failed", "Failed login attempt", "192.168.1.100"),
        (1, "config_change", "Updated JWT secret", "10.0.0.1"),
    ]
    for l in logs:
        db.execute("INSERT OR IGNORE INTO audit_log (user_id, action, details, ip_address) VALUES (?, ?, ?, ?)", l)

    configs = [
        ("jwt_secret", "secret123", 1),
        ("db_password", "postgres_p@ss!", 1),
        ("api_rate_limit", "1000", 0),
        ("debug_mode", "true", 0),
    ]
    for c in configs:
        db.execute("INSERT OR REPLACE INTO config (key, value, secret) VALUES (?, ?, ?)", c)
    db.commit()

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "admin-service"})

@app.route("/api/admin/logs", methods=["GET"])
def search_logs():
    """Search audit logs - VULN: SQL Injection"""
    action_filter = request.args.get("action", "")
    user_filter = request.args.get("user_id", "")

    db = get_db()

    # VULN: String concatenation in SQL query - SQL Injection
    query = f"SELECT * FROM audit_log WHERE 1=1"
    if action_filter:
        query += f" AND action = '{action_filter}'"  # VULN: Direct string interpolation
    if user_filter:
        query += f" AND user_id = {user_filter}"  # VULN: No parameterization

    try:
        results = db.execute(query).fetchall()
        return jsonify([dict(r) for r in results])
    except Exception as e:
        # VULN: Leaks internal error details
        return jsonify({"error": str(e)}), 500

@app.route("/api/admin/config", methods=["GET"])
def get_config():
    """Get configuration - VULN: SQL Injection in key filter"""
    key_filter = request.args.get("key", "")
    db = get_db()

    if key_filter:
        # VULN: SQL Injection - can dump secrets
        query = f"SELECT * FROM config WHERE key LIKE '%{key_filter}%'"
    else:
        query = "SELECT key, value FROM config WHERE secret = 0"

    try:
        results = db.execute(query).fetchall()
        return jsonify([dict(r) for r in results])
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/admin/diagnostic", methods=["POST"])
def run_diagnostic():
    """System diagnostic - VULN: Command Injection"""
    data = request.get_json()
    target = data.get("target", "localhost")

    # VULN: Command injection - user input passed directly to shell
    cmd = f"ping -c 2 {target}"
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
        return jsonify({
            "command": cmd,  # VULN: Reveals executed command
            "stdout": result.stdout,
            "stderr": result.stderr,
            "returncode": result.returncode
        })
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Command timed out"}), 408

@app.route("/api/admin/fetch", methods=["POST"])
def fetch_url():
    """URL fetcher utility - VULN: Server-Side Request Forgery (SSRF)"""
    data = request.get_json()
    url = data.get("url", "")

    # VULN: No URL validation - can access internal services, cloud metadata, etc.
    try:
        resp = http_requests.get(url, timeout=5)
        return jsonify({
            "url": url,
            "status_code": resp.status_code,
            "body": resp.text[:5000]
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/admin/users", methods=["GET"])
def list_users():
    """Proxy to user service - no additional auth check"""
    try:
        resp = http_requests.get(f"{USER_SERVICE_URL}/api/users/1")
        return jsonify(resp.json())
    except:
        return jsonify({"error": "User service unavailable"}), 503

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5003, debug=True)
