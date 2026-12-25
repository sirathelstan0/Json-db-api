# app.py - Simple E-Commerce API (GET for all reads)
from flask import Flask, request, jsonify, render_template_string
from flask_cors import CORS
import requests
import hashlib
import secrets
from datetime import datetime, timedelta
import logging
import os
from functools import wraps

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)

FIREBASE_URL = os.environ.get('FIREBASE_URL', "https://tg-db-5fa29-default-rtdb.firebaseio.com").rstrip('/')
ADMIN_SECRET = "jack"

# ==================== HELPERS ====================
def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return f"{salt}${hashlib.sha256((pw + salt).encode()).hexdigest()}"

def check_pw(pw, stored):
    try:
        salt, h = stored.split("$")
        return hashlib.sha256((pw + salt).encode()).hexdigest() == h
    except Exception:
        return False

def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

# ==================== FIREBASE ====================
class DB:
    def __init__(self):
        self.url = FIREBASE_URL

    def req(self, method, path, data=None):
        try:
            url = f"{self.url}/{path}.json"
            if method == "GET":
                r = requests.get(url, timeout=15)
            elif method == "PUT":
                r = requests.put(url, json=data, timeout=15)
            elif method == "PATCH":
                r = requests.patch(url, json=data, timeout=15)
            elif method == "DELETE":
                r = requests.delete(url, timeout=15)
            else:
                return None
            if r.status_code in [200, 201, 204]:
                return r.json() if r.text else {}
            logger.warning(f"DB {method} {path} -> {r.status_code}: {r.text[:200]}")
            return None
        except Exception as e:
            logger.error(f"DB error {method} {path}: {e}")
            return None

    def get_user(self, username):
        return self.req("GET", f"users/{username}")

    def save_user(self, username, data):
        return self.req("PUT", f"users/{username}", data) is not None

    def patch_user(self, username, data):
        return self.req("PATCH", f"users/{username}", data) is not None

    def delete_user(self, username):
        return self.req("DELETE", f"users/{username}") is not None

    def all_users(self):
        return self.req("GET", "users") or {}

    def new_session(self, username):
        token = secrets.token_urlsafe(32)
        expires = (datetime.now() + timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
        self.req("PUT", f"sessions/{token}", {"username": username, "expires": expires})
        return token

    def get_session(self, token):
        s = self.req("GET", f"sessions/{token}")
        if not s:
            return None
        try:
            if datetime.strptime(s["expires"], "%Y-%m-%d %H:%M:%S") < datetime.now():
                self.req("DELETE", f"sessions/{token}")
                return None
        except Exception:
            return None
        return s

    def kill_session(self, token):
        return self.req("DELETE", f"sessions/{token}") is not None

db = DB()

# ==================== AUTH ====================
def current_user():
    auth = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
    token = auth or request.args.get("token", "")
    if not token:
        return None, None
    sess = db.get_session(token)
    if not sess:
        return None, None
    return sess["username"], token

def auth_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        username, _ = current_user()
        if not username:
            return jsonify({"status": "error", "message": "Login required"}), 401
        return f(*args, username=username, **kwargs)
    return wrapper

def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if request.args.get("pass", "") == ADMIN_SECRET:
            return f(*args, **kwargs)
        if request.headers.get("X-Admin-Secret", "") == ADMIN_SECRET:
            return f(*args, **kwargs)
        username, _ = current_user()
        if username:
            u = db.get_user(username)
            if u and u.get("role") == "admin":
                return f(*args, username=username, **kwargs)
        return jsonify({"status": "error", "message": "Admin required — add ?pass=jack"}), 403
    return wrapper

def safe_user(u):
    if not u:
        return u
    u = dict(u)
    u.pop("password_hash", None)
    u.pop("secondary_hash", None)
    return u

def build_card_item(pid, p, qty, price, sub):
    """Build card item response with full card details (NEW)."""
    cc = p.get("cc_string", "") or p.get("description", "")
    parts = cc.split("|") if cc else []
    return {
        "product_id": pid,
        "title": p.get("title", "Unknown"),
        "name": p.get("name", ""),
        "bin": p.get("bin", ""),
        "brand": p.get("brand", ""),
        "country": p.get("country", ""),
        "level": p.get("level", ""),
        "cc_string": cc,
        "card": parts[0] if len(parts) > 0 else "",
        "exp_month": parts[1] if len(parts) > 1 else "",
        "exp_year": parts[2] if len(parts) > 2 else "",
        "cvv": parts[3] if len(parts) > 3 else "",
        "price": price,
        "quantity": qty,
        "subtotal": sub,
    }

# ==================== AUTH ROUTES ====================
@app.route('/auth/signup', methods=['POST'])
def signup():
    data = request.get_json() or {}
    username = (data.get('username') or '').strip().lower()
    password = data.get('password') or ''
    secondary = data.get('secondary_password') or ''
    name = data.get('name') or username

    if len(username) < 3:
        return jsonify({"status": "error", "message": "Username min 3 chars"}), 400
    if len(password) < 4:
        return jsonify({"status": "error", "message": "Password min 4 chars"}), 400
    if len(secondary) < 4:
        return jsonify({"status": "error", "message": "Secondary password min 4 chars"}), 400
    if password == secondary:
        return jsonify({"status": "error", "message": "Passwords must differ"}), 400
    if db.get_user(username):
        return jsonify({"status": "error", "message": "Username taken"}), 409

    ok = db.save_user(username, {
        "username": username,
        "name": name,
        "password_hash": hash_pw(password),
        "secondary_hash": hash_pw(secondary),
        "joined_at": now(),
        "balance": 0,
        "cart": {},
        "orders": {},
        "total_spent": 0,
        "is_banned": False,
        "role": "user"
    })
    if not ok:
        return jsonify({"status": "error", "message": "Signup failed"}), 500

    token = db.new_session(username)
    return jsonify({"status": "success", "message": "Signup ok", "token": token, "user": safe_user(db.get_user(username))}), 201

@app.route('/auth/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    username = (data.get('username') or '').strip().lower()
    password = data.get('password') or ''
    user = db.get_user(username)
    if not user or not check_pw(password, user.get("password_hash", "")):
        return jsonify({"status": "error", "message": "Invalid credentials"}), 401
    if user.get("is_banned"):
        return jsonify({"status": "error", "message": "Account banned"}), 403
    token = db.new_session(username)
    return jsonify({"status": "success", "message": "Login ok", "token": token, "user": safe_user(user)}), 200

@app.route('/auth/logout', methods=['POST'])
@auth_required
def logout(username):
    _, token = current_user()
    db.kill_session(token)
    return jsonify({"status": "success", "message": "Logged out"}), 200

@app.route('/auth/change-password', methods=['POST'])
@auth_required
def change_password(username):
    data = request.get_json() or {}
    old = data.get('old_password') or ''
    new = data.get('new_password') or ''
    new_sec = data.get('new_secondary_password')
    user = db.get_user(username)
    if not check_pw(old, user.get("password_hash", "")):
        return jsonify({"status": "error", "message": "Old password wrong"}), 401
    if len(new) < 4:
        return jsonify({"status": "error", "message": "New password min 4 chars"}), 400
    upd = {"password_hash": hash_pw(new)}
    if new_sec:
        if len(new_sec) < 4:
            return jsonify({"status": "error", "message": "Secondary min 4 chars"}), 400
        upd["secondary_hash"] = hash_pw(new_sec)
    db.patch_user(username, upd)
    return jsonify({"status": "success", "message": "Password changed"}), 200

@app.route('/auth/forgot-password', methods=['POST'])
def forgot_password():
    data = request.get_json() or {}
    username = (data.get('username') or '').strip().lower()
    secondary = data.get('secondary_password') or ''
    new = data.get('new_password') or ''
    user = db.get_user(username)
    if not user:
        return jsonify({"status": "error", "message": "User not found"}), 404
    if not check_pw(secondary, user.get("secondary_hash", "")):
        return jsonify({"status": "error", "message": "Secondary password wrong"}), 401
    if len(new) < 4:
        return jsonify({"status": "error", "message": "New password min 4 chars"}), 400
    db.patch_user(username, {"password_hash": hash_pw(new)})
    return jsonify({"status": "success", "message": "Password reset ok"}), 200

# ==================== USER GET ROUTES ====================
@app.route('/me', methods=['GET'])
@auth_required
def get_me(username):
    return jsonify({"status": "success", "user": safe_user(db.get_user(username))}), 200

@app.route('/balance', methods=['GET'])
@auth_required
def get_balance(username):
    u = db.get_user(username)
    return jsonify({"status": "success", "balance": u.get("balance", 0), "total_spent": u.get("total_spent", 0)}), 200

# ==================== PRODUCTS ====================
@app.route('/products', methods=['GET'])
def list_products():
    return jsonify({"status": "success", "products": db.req("GET", "products") or {}}), 200

@app.route('/products/<pid>', methods=['GET'])
def get_product(pid):
    p = db.req("GET", f"products/{pid}")
    if not p:
        return jsonify({"status": "error", "message": "Product not found"}), 404
    return jsonify({"status": "success", "product": p}), 200

# ==================== CART ====================
@app.route('/cart', methods=['GET'])
@auth_required
def get_cart(username):
    user = db.get_user(username)
    cart = user.get("cart", {}) or {}
    products = db.req("GET", "products") or {}
    items = []
    total = 0
    for pid, item in cart.items():
        p = products.get(pid, {})
        price = float(p.get("price", 0))
        qty = int(item.get("quantity", 1))
        sub = price * qty
        total += sub
        items.append(build_card_item(pid, p, qty, price, sub))
    return jsonify({"status": "success", "cart": items, "total": round(total, 2)}), 200

@app.route('/cart/add', methods=['POST'])
@auth_required
def cart_add(username):
    data = request.get_json() or {}
    pid = data.get('product_id')
    qty = int(data.get('quantity', 1))
    if not pid or qty < 1:
        return jsonify({"status": "error", "message": "product_id & quantity required"}), 400
    if not db.req("GET", f"products/{pid}"):
        return jsonify({"status": "error", "message": "Product not found"}), 404
    user = db.get_user(username)
    cart = user.get("cart", {}) or {}
    cart[pid] = {"quantity": int(cart.get(pid, {}).get("quantity", 0)) + qty}
    db.patch_user(username, {"cart": cart})
    return jsonify({"status": "success", "message": "Added", "cart": cart}), 200

@app.route('/cart/remove', methods=['POST'])
@auth_required
def cart_remove(username):
    data = request.get_json() or {}
    pid = data.get('product_id')
    if not pid:
        return jsonify({"status": "error", "message": "product_id required"}), 400
    user = db.get_user(username)
    cart = user.get("cart", {}) or {}
    cart.pop(pid, None)
    db.patch_user(username, {"cart": cart})
    return jsonify({"status": "success", "message": "Removed"}), 200

@app.route('/cart/clear', methods=['POST'])
@auth_required
def cart_clear(username):
    db.patch_user(username, {"cart": {}})
    return jsonify({"status": "success", "message": "Cart cleared"}), 200

# ==================== ORDERS ====================
@app.route('/orders/checkout', methods=['POST'])
@auth_required
def checkout(username):
    user = db.get_user(username)
    cart = user.get("cart", {}) or {}
    if not cart:
        return jsonify({"status": "error", "message": "Cart empty"}), 400
    products = db.req("GET", "products") or {}
    items, total = [], 0
    for pid, item in cart.items():
        p = products.get(pid)
        if not p:
            return jsonify({"status": "error", "message": f"Product {pid} unavailable"}), 400
        qty = int(item.get("quantity", 1))
        price = float(p.get("price", 0))
        sub = price * qty
        total += sub
        items.append(build_card_item(pid, p, qty, price, sub))
    balance = float(user.get("balance", 0))
    if balance < total:
        return jsonify({"status": "error", "message": "Insufficient balance",
                        "required": total, "balance": balance}), 400
    order_id = f"ORD{datetime.now().strftime('%Y%m%d%H%M%S')}{secrets.token_hex(2)}"
    order = {"order_id": order_id, "items": items, "total": round(total, 2),
             "status": "pending", "created_at": now(),
             "note": (request.get_json() or {}).get("note", "")}
    db.req("PUT", f"orders/{order_id}", {**order, "username": username})
    orders = user.get("orders", {}) or {}
    orders[order_id] = order
    new_balance = balance - total
    db.patch_user(username, {
        "orders": orders,
        "balance": new_balance,
        "cart": {},
        "total_spent": float(user.get("total_spent", 0)) + total
    })
    return jsonify({"status": "success", "message": "Order placed",
                    "order": order, "new_balance": new_balance}), 201

@app.route('/orders', methods=['GET'])
@auth_required
def my_orders(username):
    user = db.get_user(username)
    orders = list((user.get("orders", {}) or {}).values())
    orders.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return jsonify({"status": "success", "orders": orders}), 200

@app.route('/orders/<order_id>', methods=['GET'])
@auth_required
def order_detail(username, order_id):
    user = db.get_user(username)
    orders = user.get("orders", {}) or {}
    if order_id not in orders:
        return jsonify({"status": "error", "message": "Order not found"}), 404
    return jsonify({"status": "success", "order": orders[order_id]}), 200

# ==================== ADMIN GET ROUTES ====================
@app.route('/admin/users', methods=['GET'])
@admin_required
def admin_users():
    users = db.all_users()
    safe = {k: safe_user(v) for k, v in users.items()}
    return jsonify({"status": "success", "count": len(safe), "users": safe}), 200

@app.route('/admin/user/<username>', methods=['GET'])
@admin_required
def admin_user(username):
    u = db.get_user(username)
    if not u:
        return jsonify({"status": "error", "message": "Not found"}), 404
    return jsonify({"status": "success", "user": safe_user(u)}), 200

@app.route('/admin/orders', methods=['GET'])
@admin_required
def admin_orders():
    orders = list((db.req("GET", "orders") or {}).values())
    orders.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return jsonify({"status": "success", "count": len(orders), "orders": orders}), 200

@app.route('/admin/order/<order_id>', methods=['GET'])
@admin_required
def admin_order(order_id):
    o = db.req("GET", f"orders/{order_id}")
    if not o:
        return jsonify({"status": "error", "message": "Not found"}), 404
    return jsonify({"status": "success", "order": o}), 200

@app.route('/admin/products', methods=['GET'])
@admin_required
def admin_products():
    return jsonify({"status": "success", "products": db.req("GET", "products") or {}}), 200

@app.route('/admin/stats', methods=['GET'])
@admin_required
def admin_stats():
    users = db.all_users()
    orders = db.req("GET", "orders") or {}
    products = db.req("GET", "products") or {}
    total_balance = sum(float(u.get("balance", 0)) for u in users.values())
    total_spent = sum(float(u.get("total_spent", 0)) for u in users.values())
    return jsonify({"status": "success", "stats": {
        "total_users": len(users),
        "total_products": len(products),
        "total_orders": len(orders),
        "total_balance": round(total_balance, 2),
        "total_revenue": round(total_spent, 2)
    }}), 200

# ==================== ADMIN ACTIONS (POST) ====================
@app.route('/admin/balance', methods=['POST'])
@admin_required
def admin_balance():
    data = request.get_json() or {}
    username = data.get('username')
    amount = data.get('amount')
    if not username or amount is None:
        return jsonify({"status": "error", "message": "username & amount required"}), 400
    u = db.get_user(username)
    if not u:
        return jsonify({"status": "error", "message": "User not found"}), 404
    new_bal = float(u.get("balance", 0)) + float(amount)
    if new_bal < 0:
        return jsonify({"status": "error", "message": "Balance would go negative"}), 400
    db.patch_user(username, {"balance": new_bal})
    return jsonify({"status": "success", "balance": new_bal}), 200

@app.route('/admin/user/delete', methods=['POST'])
@admin_required
def admin_delete_user():
    data = request.get_json() or {}
    username = data.get('username')
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400
    if db.delete_user(username):
        return jsonify({"status": "success", "message": "Deleted"}), 200
    return jsonify({"status": "error", "message": "Failed"}), 500

@app.route('/admin/ban', methods=['POST'])
@admin_required
def admin_ban():
    data = request.get_json() or {}
    username = data.get('username')
    banned = bool(data.get('banned', True))
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400
    db.patch_user(username, {"is_banned": banned})
    return jsonify({"status": "success", "banned": banned}), 200

@app.route('/admin/order/status', methods=['POST'])
@admin_required
def admin_order_status():
    data = request.get_json() or {}
    order_id = data.get('order_id')
    status = data.get('status')
    if not order_id or not status:
        return jsonify({"status": "error", "message": "order_id & status required"}), 400
    order = db.req("GET", f"orders/{order_id}")
    if not order:
        return jsonify({"status": "error", "message": "Order not found"}), 404
    db.req("PATCH", f"orders/{order_id}", {"status": status, "updated_at": now()})
    uname = order.get("username")
    if uname:
        db.req("PATCH", f"users/{uname}/orders/{order_id}", {"status": status, "updated_at": now()})
    return jsonify({"status": "success", "message": "Updated"}), 200

@app.route('/admin/order/delete', methods=['POST'])
@admin_required
def admin_delete_order():
    data = request.get_json() or {}
    order_id = data.get('order_id')
    if not order_id:
        return jsonify({"status": "error", "message": "order_id required"}), 400
    db.req("DELETE", f"orders/{order_id}")
    return jsonify({"status": "success", "message": "Deleted"}), 200

@app.route('/admin/product/add', methods=['POST'])
@admin_required
def admin_add_product():
    data = request.get_json() or {}
    pid = data.get("product_id") or f"P{secrets.token_hex(4)}"
    if not data.get("title") or data.get("price") is None:
        return jsonify({"status": "error", "message": "title & price required"}), 400

    # CC card fields (NEW) — cart/order me full details ke liye
    cc_string = data.get("cc_string") or data.get("description", "")
    parts = cc_string.split("|") if cc_string else []
    product = {
        "product_id": pid,
        "title": data["title"],
        "price": float(data["price"]),
        "description": data.get("description", ""),
        "image": data.get("image", ""),
        "stock": int(data.get("stock", 999)),
        "created_at": now(),
        # CC card details (NEW)
        "name": data.get("name", ""),
        "bin": data.get("bin", "") or (parts[0][:6] if parts else ""),
        "brand": data.get("brand", ""),
        "country": data.get("country", ""),
        "level": data.get("level", ""),
        "cc_string": cc_string,
        "card": parts[0] if len(parts) > 0 else "",
        "exp_month": parts[1] if len(parts) > 1 else "",
        "exp_year": parts[2] if len(parts) > 2 else "",
        "cvv": parts[3] if len(parts) > 3 else "",
    }
    db.req("PUT", f"products/{pid}", product)
    return jsonify({"status": "success", "product": product}), 201

@app.route('/admin/product/update', methods=['POST'])
@admin_required
def admin_update_product():
    data = request.get_json() or {}
    pid = data.get('product_id')
    if not pid:
        return jsonify({"status": "error", "message": "product_id required"}), 400
    update = {k: v for k, v in data.items() if k != 'product_id'}
    db.req("PATCH", f"products/{pid}", update)
    return jsonify({"status": "success", "message": "Updated"}), 200

@app.route('/admin/product/delete', methods=['POST'])
@admin_required
def admin_delete_product():
    data = request.get_json() or {}
    pid = data.get('product_id')
    if not pid:
        return jsonify({"status": "error", "message": "product_id required"}), 400
    db.req("DELETE", f"products/{pid}")
    return jsonify({"status": "success", "message": "Deleted"}), 200

# ==================== HOME / HEALTH ====================
@app.route('/', methods=['GET'])
def home():
    return jsonify({
        "status": "ok",
        "message": "E-Commerce API running",
        "endpoints": {
            "auth": ["/auth/signup", "/auth/login", "/auth/logout", "/auth/change-password", "/auth/forgot-password"],
            "user": ["/me", "/balance"],
            "products": ["/products", "/products/<id>"],
            "cart": ["/cart", "/cart/add", "/cart/remove", "/cart/clear"],
            "orders": ["/orders/checkout", "/orders", "/orders/<id>"],
            "admin_get": ["/admin/users", "/admin/user/<username>", "/admin/orders", "/admin/order/<id>", "/admin/products", "/admin/stats"],
            "admin_post": ["/admin/balance", "/admin/user/delete", "/admin/ban", "/admin/order/status", "/admin/order/delete", "/admin/product/add", "/admin/product/update", "/admin/product/delete"],
            "admin_panel": "/doc?pass=jack"
        }
    }), 200

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "healthy", "time": now(), "firebase": FIREBASE_URL}), 200

# ==================== ERRORS ====================
@app.errorhandler(404)
def nf(e):
    return jsonify({"status": "error", "message": "Not found"}), 404

@app.errorhandler(500)
def se(e):
    return jsonify({"status": "error", "message": "Server error"}), 500

# ==================== ADMIN PANEL (Tailwind CSS) ====================
@app.route('/doc', methods=['GET'])
def admin_panel():
    if request.args.get("pass", "") != ADMIN_SECRET:
        return jsonify({"status": "error", "message": "Admin required — add ?pass=jack"}), 403

    html = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Admin Panel</title>
<script src="https://cdn.tailwindcss.com"></script>
<style>
  body { background: #0f172a; }
  .card { background: #1e293b; border: 1px solid #334155; }
  .btn { transition: all 0.15s; }
  .btn:active { transform: scale(0.97); }
  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-track { background: #0f172a; }
  ::-webkit-scrollbar-thumb { background: #475569; border-radius: 4px; }
</style>
</head>
<body class="text-slate-100 min-h-screen">

<header class="bg-slate-800 border-b border-slate-700 sticky top-0 z-40">
  <div class="max-w-7xl mx-auto px-4 py-3 flex items-center justify-between">
    <div class="flex items-center gap-3">
      <div class="w-10 h-10 bg-gradient-to-br from-blue-500 to-purple-600 rounded-lg flex items-center justify-center font-bold text-xl">A</div>
      <div>
        <h1 class="font-bold text-lg">Admin Panel</h1>
        <p class="text-xs text-slate-400" id="apiUrl">Loading...</p>
      </div>
    </div>
    <button onclick="loadAll()" class="btn bg-blue-600 hover:bg-blue-700 px-4 py-2 rounded-lg text-sm font-medium">🔄 Refresh</button>
  </div>
</header>

<div class="max-w-7xl mx-auto px-4 py-4 grid grid-cols-2 md:grid-cols-5 gap-3">
  <div class="card rounded-lg p-3"><p class="text-xs text-slate-400">Users</p><p class="text-2xl font-bold text-blue-400" id="statUsers">-</p></div>
  <div class="card rounded-lg p-3"><p class="text-xs text-slate-400">Products</p><p class="text-2xl font-bold text-green-400" id="statProducts">-</p></div>
  <div class="card rounded-lg p-3"><p class="text-xs text-slate-400">Orders</p><p class="text-2xl font-bold text-yellow-400" id="statOrders">-</p></div>
  <div class="card rounded-lg p-3"><p class="text-xs text-slate-400">Total Balance</p><p class="text-2xl font-bold text-purple-400" id="statBalance">-</p></div>
  <div class="card rounded-lg p-3"><p class="text-xs text-slate-400">Revenue</p><p class="text-2xl font-bold text-pink-400" id="statRevenue">-</p></div>
</div>

<div class="max-w-7xl mx-auto px-4 pb-4">
  <div class="flex gap-2 flex-wrap border-b border-slate-700 mb-4">
    <button onclick="showTab('users', event)" class="tab-btn px-4 py-2 font-medium border-b-2 border-blue-500 text-blue-400">👥 Users</button>
    <button onclick="showTab('products', event)" class="tab-btn px-4 py-2 font-medium border-b-2 border-transparent text-slate-400 hover:text-white">📦 Products</button>
    <button onclick="showTab('orders', event)" class="tab-btn px-4 py-2 font-medium border-b-2 border-transparent text-slate-400 hover:text-white">📋 Orders</button>
    <button onclick="showTab('actions', event)" class="tab-btn px-4 py-2 font-medium border-b-2 border-transparent text-slate-400 hover:text-white">⚡ Quick Actions</button>
  </div>

  <div id="tab-users" class="tab-content">
    <div class="flex justify-between items-center mb-3">
      <h2 class="text-xl font-bold">All Users <span class="text-sm text-slate-400" id="usersCount"></span></h2>
      <button onclick="loadUsers()" class="btn bg-slate-700 hover:bg-slate-600 px-3 py-1.5 rounded text-sm">🔄 Reload</button>
    </div>
    <div class="card rounded-lg overflow-hidden"><div class="overflow-x-auto">
      <table class="w-full text-sm">
        <thead class="bg-slate-700"><tr>
          <th class="px-3 py-2 text-left">Username</th>
          <th class="px-3 py-2 text-left">Name</th>
          <th class="px-3 py-2 text-right">Balance</th>
          <th class="px-3 py-2 text-right">Spent</th>
          <th class="px-3 py-2 text-center">Banned</th>
          <th class="px-3 py-2 text-center">Role</th>
          <th class="px-3 py-2 text-center">Actions</th>
        </tr></thead>
        <tbody id="usersTable" class="divide-y divide-slate-700">
          <tr><td colspan="7" class="px-3 py-8 text-center text-slate-500">Loading...</td></tr>
        </tbody>
      </table>
    </div></div>
  </div>

  <div id="tab-products" class="tab-content hidden">
    <div class="flex justify-between items-center mb-3">
      <h2 class="text-xl font-bold">All Products <span class="text-sm text-slate-400" id="productsCount"></span></h2>
      <button onclick="showProductForm()" class="btn bg-green-600 hover:bg-green-700 px-3 py-1.5 rounded text-sm">+ Add Product</button>
    </div>
    <div id="productForm" class="card rounded-lg p-4 mb-3 hidden">
      <h3 class="font-bold mb-3">Add / Update Product</h3>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
        <input id="p_title" placeholder="Title *" class="bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm">
        <input id="p_price" placeholder="Price *" type="number" step="0.01" class="bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm">
        <input id="p_name" placeholder="Card Holder Name" class="bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm">
        <input id="p_cc" placeholder="CC String (num|mm|yy|cvv)" class="bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm">
        <input id="p_bin" placeholder="BIN" class="bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm">
        <input id="p_brand" placeholder="Brand (VISA/MASTERCARD)" class="bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm">
        <input id="p_country" placeholder="Country" class="bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm">
        <input id="p_level" placeholder="Level/Type" class="bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm">
        <input id="p_image" placeholder="Image URL" class="bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm">
        <input id="p_stock" placeholder="Stock" type="number" value="999" class="bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm">
        <input id="p_id" placeholder="Product ID (auto if empty)" class="bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm">
      </div>
      <div class="flex gap-2 mt-3">
        <button onclick="addProduct()" class="btn bg-green-600 hover:bg-green-700 px-4 py-2 rounded text-sm">Save</button>
        <button onclick="hideProductForm()" class="btn bg-slate-700 hover:bg-slate-600 px-4 py-2 rounded text-sm">Cancel</button>
      </div>
    </div>
    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3" id="productsGrid">
      <p class="text-slate-500 col-span-full text-center py-8">Loading...</p>
    </div>
  </div>

  <div id="tab-orders" class="tab-content hidden">
    <div class="flex justify-between items-center mb-3">
      <h2 class="text-xl font-bold">All Orders <span class="text-sm text-slate-400" id="ordersCount"></span></h2>
      <button onclick="loadOrders()" class="btn bg-slate-700 hover:bg-slate-600 px-3 py-1.5 rounded text-sm">🔄 Reload</button>
    </div>
    <div class="space-y-3" id="ordersList"><p class="text-slate-500 text-center py-8">Loading...</p></div>
  </div>

  <div id="tab-actions" class="tab-content hidden">
    <h2 class="text-xl font-bold mb-3">⚡ Quick Actions</h2>
    <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div class="card rounded-lg p-4">
        <h3 class="font-bold mb-3 text-blue-400">💰 Balance Management</h3>
        <input id="qa_username" placeholder="Username" class="w-full bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm mb-2">
        <input id="qa_amount" placeholder="Amount (+/-)" type="number" class="w-full bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm mb-2">
        <button onclick="quickBalance()" class="btn w-full bg-blue-600 hover:bg-blue-700 px-4 py-2 rounded text-sm">Update Balance</button>
      </div>
      <div class="card rounded-lg p-4">
        <h3 class="font-bold mb-3 text-red-400">🚫 Ban / Unban User</h3>
        <input id="qa_banuser" placeholder="Username" class="w-full bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm mb-2">
        <div class="flex gap-2">
          <button onclick="quickBan(true)" class="btn flex-1 bg-red-600 hover:bg-red-700 px-4 py-2 rounded text-sm">Ban</button>
          <button onclick="quickBan(false)" class="btn flex-1 bg-green-600 hover:bg-green-700 px-4 py-2 rounded text-sm">Unban</button>
        </div>
      </div>
      <div class="card rounded-lg p-4">
        <h3 class="font-bold mb-3 text-yellow-400">📦 Order Status</h3>
        <input id="qa_orderid" placeholder="Order ID" class="w-full bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm mb-2">
        <select id="qa_status" class="w-full bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm mb-2">
          <option value="pending">pending</option><option value="confirmed">confirmed</option>
          <option value="shipped">shipped</option><option value="delivered">delivered</option>
          <option value="cancelled">cancelled</option>
        </select>
        <button onclick="quickOrderStatus()" class="btn w-full bg-yellow-600 hover:bg-yellow-700 px-4 py-2 rounded text-sm">Update Status</button>
      </div>
      <div class="card rounded-lg p-4">
        <h3 class="font-bold mb-3 text-purple-400">🗑️ Delete User</h3>
        <input id="qa_deluser" placeholder="Username" class="w-full bg-slate-900 border border-slate-600 rounded px-3 py-2 text-sm mb-2">
        <button onclick="quickDeleteUser()" class="btn w-full bg-purple-600 hover:bg-purple-700 px-4 py-2 rounded text-sm">Delete Permanently</button>
      </div>
    </div>
  </div>
</div>

<div id="toast" class="fixed bottom-4 right-4 px-4 py-3 rounded-lg shadow-lg hidden z-50"></div>

<script>
const API = window.location.origin;
const PASS = new URLSearchParams(window.location.search).get('pass') || 'jack';
document.getElementById('apiUrl').textContent = API;

function toast(msg, type='success') {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'fixed bottom-4 right-4 px-4 py-3 rounded-lg shadow-lg z-50 ' + 
    (type === 'success' ? 'bg-green-600' : type === 'error' ? 'bg-red-600' : 'bg-blue-600');
  t.classList.remove('hidden');
  setTimeout(() => t.classList.add('hidden'), 3000);
}

async function api(method, path, body=null) {
  const sep = path.includes('?') ? '&' : '?';
  const url = API + path + sep + 'pass=' + PASS;
  const opts = { method, headers: { 'Content-Type': 'application/json' } };
  if (body) opts.body = JSON.stringify(body);
  try {
    const r = await fetch(url, opts);
    return { status: r.status, data: await r.json() };
  } catch (e) {
    return { status: 0, data: { error: e.message } };
  }
}

function showTab(name, ev) {
  document.querySelectorAll('.tab-content').forEach(el => el.classList.add('hidden'));
  document.getElementById('tab-' + name).classList.remove('hidden');
  document.querySelectorAll('.tab-btn').forEach(el => {
    el.classList.remove('border-blue-500', 'text-blue-400');
    el.classList.add('border-transparent', 'text-slate-400');
  });
  ev.target.classList.remove('border-transparent', 'text-slate-400');
  ev.target.classList.add('border-blue-500', 'text-blue-400');
}

async function loadStats() {
  const r = await api('GET', '/admin/stats');
  if (r.data.status === 'success') {
    const s = r.data.stats;
    document.getElementById('statUsers').textContent = s.total_users;
    document.getElementById('statProducts').textContent = s.total_products;
    document.getElementById('statOrders').textContent = s.total_orders;
    document.getElementById('statBalance').textContent = '$' + s.total_balance;
    document.getElementById('statRevenue').textContent = '$' + s.total_revenue;
  }
}

async function loadUsers() {
  const tbody = document.getElementById('usersTable');
  tbody.innerHTML = '<tr><td colspan="7" class="px-3 py-8 text-center text-slate-500">Loading...</td></tr>';
  const r = await api('GET', '/admin/users');
  if (r.data.status !== 'success') {
    tbody.innerHTML = '<tr><td colspan="7" class="px-3 py-8 text-center text-red-400">Error</td></tr>';
    return;
  }
  const users = r.data.users || {};
  document.getElementById('usersCount').textContent = '(' + r.data.count + ')';
  if (Object.keys(users).length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="px-3 py-8 text-center text-slate-500">No users yet</td></tr>';
    return;
  }
  tbody.innerHTML = Object.entries(users).map(([uname, u]) => `
    <tr class="hover:bg-slate-800/50">
      <td class="px-3 py-2 font-mono text-blue-400">${uname}</td>
      <td class="px-3 py-2">${u.name || '-'}</td>
      <td class="px-3 py-2 text-right font-bold ${(u.balance||0) > 0 ? 'text-green-400' : 'text-slate-400'}">$${u.balance || 0}</td>
      <td class="px-3 py-2 text-right text-slate-400">$${u.total_spent || 0}</td>
      <td class="px-3 py-2 text-center">${u.is_banned ? '🚫' : '✅'}</td>
      <td class="px-3 py-2 text-center"><span class="px-2 py-0.5 rounded text-xs ${u.role === 'admin' ? 'bg-purple-600' : 'bg-slate-600'}">${u.role || 'user'}</span></td>
      <td class="px-3 py-2 text-center">
        <button onclick="promptBalance('${uname}')" class="text-blue-400 hover:text-blue-300 text-xs mr-2">💰</button>
        <button onclick="promptBan('${uname}', ${!u.is_banned})" class="text-yellow-400 hover:text-yellow-300 text-xs mr-2">${u.is_banned ? 'Unban' : 'Ban'}</button>
        <button onclick="promptDelete('${uname}')" class="text-red-400 hover:text-red-300 text-xs">Del</button>
      </td>
    </tr>
  `).join('');
}

async function promptBalance(uname) {
  const amt = prompt(`Add/subtract balance for ${uname} (+500 or -200):`);
  if (!amt) return;
  const r = await api('POST', '/admin/balance', { username: uname, amount: parseFloat(amt) });
  if (r.data.status === 'success') { toast('Balance: $' + r.data.balance); loadUsers(); loadStats(); }
  else toast('Failed: ' + r.data.message, 'error');
}

async function promptBan(uname, banned) {
  const r = await api('POST', '/admin/ban', { username: uname, banned });
  if (r.data.status === 'success') { toast(banned ? 'Banned' : 'Unbanned'); loadUsers(); }
  else toast('Failed: ' + r.data.message, 'error');
}

async function promptDelete(uname) {
  if (!confirm(`Delete user "${uname}" permanently?`)) return;
  const r = await api('POST', '/admin/user/delete', { username: uname });
  if (r.data.status === 'success') { toast('User deleted'); loadUsers(); loadStats(); }
  else toast('Failed: ' + r.data.message, 'error');
}

async function loadProducts() {
  const grid = document.getElementById('productsGrid');
  const r = await api('GET', '/admin/products');
  if (r.data.status !== 'success') {
    grid.innerHTML = '<p class="text-red-400 col-span-full text-center py-8">Error</p>';
    return;
  }
  const products = r.data.products || {};
  document.getElementById('productsCount').textContent = '(' + Object.keys(products).length + ')';
  if (Object.keys(products).length === 0) {
    grid.innerHTML = '<p class="text-slate-500 col-span-full text-center py-8">No products</p>';
    return;
  }
  grid.innerHTML = Object.entries(products).map(([pid, p]) => `
    <div class="card rounded-lg p-4">
      ${p.image ? `<img src="${p.image}" class="w-full h-32 object-cover rounded mb-2" onerror="this.style.display='none'">` : '<div class="w-full h-32 bg-slate-700 rounded mb-2 flex items-center justify-center text-4xl">📦</div>'}
      <h3 class="font-bold">${p.title}</h3>
      ${p.name ? `<p class="text-sm text-brand-400 font-semibold">${p.name}</p>` : ''}
      <p class="text-sm text-slate-400 mb-1">${p.cc_string || p.description || ''}</p>
      <p class="text-lg font-bold text-green-400">$${p.price}</p>
      <p class="text-xs text-slate-500 mb-2">Stock: ${p.stock} · ${pid}</p>
      <div class="flex gap-2">
        <button onclick='editProduct(${JSON.stringify(p).replace(/'/g, "&apos;")})' class="flex-1 btn bg-blue-600 hover:bg-blue-700 px-3 py-1.5 rounded text-xs">Edit</button>
        <button onclick="deleteProduct('${pid}')" class="flex-1 btn bg-red-600 hover:bg-red-700 px-3 py-1.5 rounded text-xs">Delete</button>
      </div>
    </div>
  `).join('');
}

function showProductForm() {
  document.getElementById('productForm').classList.remove('hidden');
  ['p_title','p_price','p_name','p_cc','p_bin','p_brand','p_country','p_level','p_image','p_stock','p_id'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
  document.getElementById('p_stock').value = '999';
}

function hideProductForm() { document.getElementById('productForm').classList.add('hidden'); }

function editProduct(p) {
  showProductForm();
  document.getElementById('p_title').value = p.title || '';
  document.getElementById('p_price').value = p.price || '';
  document.getElementById('p_name').value = p.name || '';
  document.getElementById('p_cc').value = p.cc_string || p.description || '';
  document.getElementById('p_bin').value = p.bin || '';
  document.getElementById('p_brand').value = p.brand || '';
  document.getElementById('p_country').value = p.country || '';
  document.getElementById('p_level').value = p.level || '';
  document.getElementById('p_image').value = p.image || '';
  document.getElementById('p_stock').value = p.stock || 999;
  document.getElementById('p_id').value = p.product_id || '';
}

async function addProduct() {
  const id = document.getElementById('p_id').value.trim();
  const title = document.getElementById('p_title').value.trim();
  const price = parseFloat(document.getElementById('p_price').value);
  if (!title || isNaN(price)) { toast('Title & price required', 'error'); return; }
  const body = {
    title, price,
    name: document.getElementById('p_name').value.trim(),
    cc_string: document.getElementById('p_cc').value.trim(),
    bin: document.getElementById('p_bin').value.trim(),
    brand: document.getElementById('p_brand').value.trim(),
    country: document.getElementById('p_country').value.trim(),
    level: document.getElementById('p_level').value.trim(),
    description: document.getElementById('p_cc').value.trim(),
    image: document.getElementById('p_image').value.trim(),
    stock: parseInt(document.getElementById('p_stock').value) || 999
  };
  let r;
  if (id) { body.product_id = id; r = await api('POST', '/admin/product/update', body); }
  else { r = await api('POST', '/admin/product/add', body); }
  if (r.data.status === 'success') { toast(id ? 'Updated' : 'Added'); hideProductForm(); loadProducts(); loadStats(); }
  else toast('Failed: ' + r.data.message, 'error');
}

async function deleteProduct(pid) {
  if (!confirm(`Delete product ${pid}?`)) return;
  const r = await api('POST', '/admin/product/delete', { product_id: pid });
  if (r.data.status === 'success') { toast('Deleted'); loadProducts(); loadStats(); }
  else toast('Failed: ' + r.data.message, 'error');
}

async function loadOrders() {
  const list = document.getElementById('ordersList');
  const r = await api('GET', '/admin/orders');
  if (r.data.status !== 'success') { list.innerHTML = '<p class="text-red-400 text-center py-8">Error</p>'; return; }
  const orders = r.data.orders || [];
  document.getElementById('ordersCount').textContent = '(' + r.data.count + ')';
  if (orders.length === 0) { list.innerHTML = '<p class="text-slate-500 text-center py-8">No orders</p>'; return; }
  const statusColors = { pending: 'bg-yellow-600', confirmed: 'bg-blue-600', shipped: 'bg-purple-600', delivered: 'bg-green-600', cancelled: 'bg-red-600' };
  list.innerHTML = orders.map(o => `
    <div class="card rounded-lg p-4">
      <div class="flex justify-between items-start mb-2">
        <div>
          <h3 class="font-bold font-mono text-blue-400">${o.order_id}</h3>
          <p class="text-xs text-slate-400">${o.username || '?'} · ${o.created_at || ''}</p>
        </div>
        <span class="px-2 py-1 rounded text-xs font-bold ${statusColors[o.status] || 'bg-slate-600'}">${o.status}</span>
      </div>
      <div class="text-sm mb-2 space-y-1">
        ${(o.items || []).map(i => `
          <p class="text-slate-300">• <b>${i.name || i.title}</b> ${i.card ? `— ${i.card} | ${i.exp_month}/${i.exp_year} | CVV ${i.cvv}` : ''} × ${i.quantity} = $${i.subtotal}</p>
        `).join('')}
      </div>
      <p class="font-bold text-green-400">Total: $${o.total}</p>
      ${o.note ? `<p class="text-xs text-slate-400 italic mt-1">Note: ${o.note}</p>` : ''}
      <div class="flex gap-2 mt-3 flex-wrap">
        ${['pending','confirmed','shipped','delivered','cancelled'].map(s => s !== o.status ? `<button onclick="setOrderStatus('${o.order_id}','${s}')" class="btn bg-slate-700 hover:bg-slate-600 px-2 py-1 rounded text-xs">${s}</button>` : '').join('')}
        <button onclick="deleteOrder('${o.order_id}')" class="btn bg-red-700 hover:bg-red-800 px-2 py-1 rounded text-xs ml-auto">Delete</button>
      </div>
    </div>
  `).join('');
}

async function setOrderStatus(oid, status) {
  const r = await api('POST', '/admin/order/status', { order_id: oid, status });
  if (r.data.status === 'success') { toast('Status: ' + status); loadOrders(); }
  else toast('Failed: ' + r.data.message, 'error');
}

async function deleteOrder(oid) {
  if (!confirm(`Delete order ${oid}?`)) return;
  const r = await api('POST', '/admin/order/delete', { order_id: oid });
  if (r.data.status === 'success') { toast('Deleted'); loadOrders(); loadStats(); }
  else toast('Failed: ' + r.data.message, 'error');
}

async function quickBalance() {
  const u = document.getElementById('qa_username').value.trim();
  const a = parseFloat(document.getElementById('qa_amount').value);
  if (!u || isNaN(a)) { toast('Required', 'error'); return; }
  const r = await api('POST', '/admin/balance', { username: u, amount: a });
  if (r.data.status === 'success') { toast(`Balance: $${r.data.balance}`); loadUsers(); loadStats(); }
  else toast('Failed: ' + r.data.message, 'error');
}

async function quickBan(banned) {
  const u = document.getElementById('qa_banuser').value.trim();
  if (!u) { toast('Username required', 'error'); return; }
  const r = await api('POST', '/admin/ban', { username: u, banned });
  if (r.data.status === 'success') { toast(banned ? 'Banned' : 'Unbanned'); loadUsers(); }
  else toast('Failed: ' + r.data.message, 'error');
}

async function quickOrderStatus() {
  const oid = document.getElementById('qa_orderid').value.trim();
  const status = document.getElementById('qa_status').value;
  if (!oid) { toast('Order ID required', 'error'); return; }
  const r = await api('POST', '/admin/order/status', { order_id: oid, status });
  if (r.data.status === 'success') { toast('Updated'); loadOrders(); }
  else toast('Failed: ' + r.data.message, 'error');
}

async function quickDeleteUser() {
  const u = document.getElementById('qa_deluser').value.trim();
  if (!u) { toast('Username required', 'error'); return; }
  if (!confirm(`Delete "${u}"?`)) return;
  const r = await api('POST', '/admin/user/delete', { username: u });
  if (r.data.status === 'success') { toast('Deleted'); loadUsers(); loadStats(); }
  else toast('Failed: ' + r.data.message, 'error');
}

function loadAll() { loadStats(); loadUsers(); loadProducts(); loadOrders(); }

loadAll();
</script>
</body>
</html>
"""
    return render_template_string(html)


# ==================== RUN ====================
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    print(f"🚀 Server on port {port}")
    print(f"🔧 Firebase: {FIREBASE_URL}")
    app.run(host='0.0.0.0', port=port, debug=False)
