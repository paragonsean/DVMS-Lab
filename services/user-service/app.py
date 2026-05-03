"""
User Service - VULNERABLE: Broken Authentication (OWASP API2)
Vulnerabilities:
  - JWT with weak secret and no expiration
  - No account lockout after failed attempts
  - Password stored in plaintext
  - Token doesn't validate audience/issuer
"""

from flask import Flask, request, jsonify
import jwt
import sqlite3
import os

app = Flask(__name__)

# VULN: Hardcoded weak secret
JWT_SECRET = "secret123"

def get_db():
    conn = sqlite3.connect("/tmp/users.db")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,  -- VULN: Plaintext passwords
            email TEXT,
            role TEXT DEFAULT 'user'
        )
    """)
    # Seed data
    db.execute("INSERT OR IGNORE INTO users (username, password, email, role) VALUES (?, ?, ?, ?)",
               ("admin", "admin123", "admin@dvms.local", "admin"))
    db.execute("INSERT OR IGNORE INTO users (username, password, email, role) VALUES (?, ?, ?, ?)",
               ("alice", "password1", "alice@dvms.local", "user"))
    db.execute("INSERT OR IGNORE INTO users (username, password, email, role) VALUES (?, ?, ?, ?)",
               ("bob", "password2", "bob@dvms.local", "user"))
    db.commit()

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "user-service"})

@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")  # VULN: No password complexity check
    email = data.get("email", "")

    db = get_db()
    try:
        # VULN: Password stored in plaintext
        db.execute("INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
                   (username, password, email))
        db.commit()
        return jsonify({"message": "User registered", "username": username}), 201
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists"}), 409

@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    db = get_db()
    # VULN: No rate limiting, no account lockout
    user = db.execute("SELECT * FROM users WHERE username = ? AND password = ?",
                      (username, password)).fetchone()

    if user:
        # VULN: No expiration, weak secret, no audience/issuer
        token = jwt.encode(
            {"user_id": user["id"], "username": user["username"], "role": user["role"]},
            JWT_SECRET,
            algorithm="HS256"
        )
        return jsonify({"token": token, "user_id": user["id"]})
    else:
        # VULN: Reveals whether username exists
        existing = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if existing:
            return jsonify({"error": "Invalid password"}), 401
        return jsonify({"error": "User not found"}), 404

@app.route("/api/users/<int:user_id>", methods=["GET"])
def get_user(user_id):
    # VULN: No token validation required to access user info
    db = get_db()
    user = db.execute("SELECT id, username, email, role FROM users WHERE id = ?", (user_id,)).fetchone()
    if user:
        return jsonify(dict(user))
    return jsonify({"error": "User not found"}), 404

@app.route("/api/verify", methods=["GET"])
def verify_token():
    """Verify JWT - used by other services"""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify({"error": "No token"}), 401
    token = auth.split(" ")[1]
    try:
        # VULN: No audience/issuer validation
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return jsonify(payload)
    except jwt.InvalidTokenError:
        return jsonify({"error": "Invalid token"}), 401

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5001, debug=True)  # VULN: Debug mode in production
