"""
Order Service - VULNERABLE: Broken Object Level Authorization (OWASP API1)
Vulnerabilities:
  - No ownership check on order access (any user can view/modify any order)
  - Sequential/predictable order IDs
  - No authorization middleware
  - Excessive data exposure in responses
"""

from flask import Flask, request, jsonify
import sqlite3
import requests
import os

app = Flask(__name__)

USER_SERVICE_URL = os.getenv("USER_SERVICE_URL", "http://user-service:5001")

def get_db():
    conn = sqlite3.connect("/tmp/orders.db")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            product TEXT NOT NULL,
            quantity INTEGER DEFAULT 1,
            price REAL NOT NULL,
            status TEXT DEFAULT 'pending',
            shipping_address TEXT,
            credit_card_last4 TEXT,
            internal_notes TEXT
        )
    """)
    # Seed data
    orders = [
        (1, "Enterprise Security Suite", 1, 4999.99, "shipped", "123 Admin St", "4242", "VIP customer"),
        (2, "Basic Firewall", 2, 199.99, "pending", "456 User Ave", "1234", "Standard delivery"),
        (2, "Network Scanner Pro", 1, 899.99, "delivered", "456 User Ave", "1234", "Discount applied"),
        (3, "Password Manager License", 5, 49.99, "pending", "789 Bob Ln", "5678", "Bulk order"),
    ]
    for o in orders:
        db.execute("""INSERT OR IGNORE INTO orders 
                      (user_id, product, quantity, price, status, shipping_address, credit_card_last4, internal_notes)
                      VALUES (?, ?, ?, ?, ?, ?, ?, ?)""", o)
    db.commit()

def get_current_user():
    """Extract user from token - but doesn't enforce it"""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    try:
        resp = requests.get(f"{USER_SERVICE_URL}/api/verify", headers={"Authorization": auth})
        if resp.status_code == 200:
            return resp.json()
    except:
        pass
    return None

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "order-service"})

@app.route("/api/orders", methods=["GET"])
def list_orders():
    """List orders - VULN: returns ALL orders regardless of who's asking"""
    db = get_db()
    # VULN: No filtering by authenticated user
    orders = db.execute("SELECT * FROM orders").fetchall()
    # VULN: Excessive data exposure - includes internal_notes and credit_card_last4
    return jsonify([dict(o) for o in orders])

@app.route("/api/orders/<int:order_id>", methods=["GET"])
def get_order(order_id):
    """Get single order - VULN: No ownership verification (BOLA)"""
    db = get_db()
    # VULN: Any authenticated (or unauthenticated) user can access any order
    order = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if order:
        # VULN: Returns sensitive fields like credit_card_last4, internal_notes
        return jsonify(dict(order))
    return jsonify({"error": "Order not found"}), 404

@app.route("/api/orders", methods=["POST"])
def create_order():
    """Create order - VULN: Can create orders as any user"""
    data = request.get_json()
    # VULN: user_id comes from request body, not from token
    user_id = data.get("user_id")
    product = data.get("product")
    quantity = data.get("quantity", 1)
    price = data.get("price")
    address = data.get("shipping_address", "")
    card = data.get("credit_card_last4", "")

    db = get_db()
    cursor = db.execute(
        """INSERT INTO orders (user_id, product, quantity, price, shipping_address, credit_card_last4)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (user_id, product, quantity, price, address, card)
    )
    db.commit()
    return jsonify({"order_id": cursor.lastrowid, "status": "created"}), 201

@app.route("/api/orders/<int:order_id>", methods=["PUT"])
def update_order(order_id):
    """Update order - VULN: No ownership check, can modify anyone's order"""
    data = request.get_json()
    db = get_db()
    # VULN: No check that the requesting user owns this order
    order = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if not order:
        return jsonify({"error": "Order not found"}), 404

    status = data.get("status", order["status"])
    address = data.get("shipping_address", order["shipping_address"])

    db.execute("UPDATE orders SET status = ?, shipping_address = ? WHERE id = ?",
               (status, address, order_id))
    db.commit()
    return jsonify({"message": "Order updated", "order_id": order_id})

@app.route("/api/orders/<int:order_id>", methods=["DELETE"])
def delete_order(order_id):
    """Delete order - VULN: No ownership check"""
    db = get_db()
    db.execute("DELETE FROM orders WHERE id = ?", (order_id,))
    db.commit()
    return jsonify({"message": "Order deleted"})

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5002, debug=True)
