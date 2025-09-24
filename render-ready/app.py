import os, time, datetime, sqlite3
from collections import defaultdict, deque
from functools import wraps
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, jsonify
)
from werkzeug.security import generate_password_hash, check_password_hash
from jinja2 import DictLoader

# ===================== CẤU HÌNH =====================
LOGIN_LIMIT          = int(os.environ.get("LOGIN_LIMIT", 20))     # 20 lần
LOGIN_WINDOW_SEC     = int(os.environ.get("LOGIN_WINDOW_SEC", 60)) # trong 60s
LOCKDOWN_SECONDS     = int(os.environ.get("LOCKDOWN_SECONDS", 120))# sập 120s
ACCOUNT_FAIL_LIMIT   = int(os.environ.get("ACCOUNT_FAIL_LIMIT", 5))# 5 sai
ACCOUNT_LOCK_MIN     = int(os.environ.get("ACCOUNT_LOCK_MIN", 15)) # khoá 15'
ADMIN_TOKEN          = os.environ.get("ADMIN_TOKEN", "")           # để mở khoá thủ công

DB_PATH = os.environ.get("DB_PATH", "data.db")

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-me-please")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=datetime.timedelta(hours=3),
)

# ===================== TRẠNG THÁI & BỘ ĐẾM =====================
ip_login_hits = defaultdict(deque)     # ip -> deque[timestamps]
account_fails = defaultdict(deque)     # username -> deque[timestamps]
LOCKDOWN_UNTIL = 0.0

def is_lockdown() -> bool:
    return time.time() < LOCKDOWN_UNTIL

def trigger_lockdown(seconds=LOCKDOWN_SECONDS):
    global LOCKDOWN_UNTIL
    LOCKDOWN_UNTIL = max(LOCKDOWN_UNTIL, time.time() + seconds)

def get_client_ip():
    xff = request.headers.get("X-Forwarded-For", "")
    return (xff.split(",")[0].strip() if xff else request.remote_addr) or "unknown"

def record_ip_login(ip):
    now = time.time()
    q = ip_login_hits[ip]
    q.append(now)
    # loại bỏ lượt quá cửa sổ
    while q and now - q[0] > LOGIN_WINDOW_SEC:
        q.popleft()
    return len(q)

def recent_ip_hits(ip):
    """Đếm lượt trong cửa sổ mà không thêm mới (dùng cho GET hiển thị)."""
    now = time.time()
    q = ip_login_hits[ip]
    while q and now - q[0] > LOGIN_WINDOW_SEC:
        q.popleft()
    return len(q)

def record_account_fail(username):
    now = time.time()
    q = account_fails[username]
    q.append(now)
    # giữ lại 24h để nhìn tổng thể, nhưng đủ dùng
    while q and now - q[0] > 24 * 3600:
        q.popleft()
    return len([t for t in q if now - t < ACCOUNT_LOCK_MIN * 60])

def account_locked(username):
    now = time.time()
    q = account_fails[username]
    if not q:
        return False
    # nếu trong 15' gần nhất có >= ACCOUNT_FAIL_LIMIT lần sai → khoá
    recent = [t for t in q if now - t < ACCOUNT_LOCK_MIN * 60]
    return len(recent) >= ACCOUNT_FAIL_LIMIT

# ===================== DB =====================
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = db()
    conn.execute("""
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    """)
    conn.commit(); conn.close()

init_db()

# ===================== TEMPLATES =====================
templates = {
"base.html": r"""
<!doctype html>
<html lang="vi">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{{ title or "Secure Auth Demo" }}</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
      .glass { backdrop-filter: blur(10px); background: rgba(255,255,255,0.12); }
      .btn { @apply inline-flex items-center justify-center rounded-xl px-4 py-2 font-semibold bg-white/90 text-slate-900 hover:bg-white; }
      .btn-danger { @apply inline-flex items-center justify-center rounded-xl px-4 py-2 font-semibold bg-red-500/90 text-white hover:bg-red-500; }
      .card { @apply p-6 md:p-8 rounded-3xl glass shadow-xl border border-white/20; }
      .muted { @apply text-white/70; }
      .chip { @apply inline-flex items-center gap-2 px-3 py-1 rounded-full text-sm font-semibold; }
    </style>
  </head>
  <body class="min-h-screen text-white"
        style="background: radial-gradient(1000px 500px at 0% 0%, #5a7cff55, transparent),
                         radial-gradient(800px 400px at 100% 10%, #ff6ec755, transparent),
                         linear-gradient(120deg,#0f172a,#111827);">
    <div class="container mx-auto px-4 py-10">
      <div class="max-w-5xl mx-auto">
        <div class="flex items-center justify-between mb-8">
          <div>
            <h1 class="text-2xl md:text-3xl font-extrabold tracking-tight">🔐 Secure Auth Demo</h1>
            <div class="muted text-sm">IP: {{ ip }} • Login window: {{ window }}s • Limit: {{ limit }}/IP</div>
          </div>
          <div>
            {% if lockdown %}
              <span class="chip bg-red-500/20 border border-red-400/50">● Lockdown</span>
            {% else %}
              <span class="chip bg-emerald-500/20 border border-emerald-400/50">● Normal</span>
            {% endif %}
          </div>
        </div>

        {% with msgs = get_flashed_messages(with_categories=true) %}
          {% if msgs %}
          <div class="space-y-3 mb-6">
            {% for cat, m in msgs %}
              <div class="p-3 rounded-xl {{ 'bg-green-500/20 border border-green-400/40' if cat=='success' else 'bg-red-500/20 border border-red-400/40' }}">
                {{ m }}
              </div>
            {% endfor %}
          </div>
          {% endif %}
        {% endwith %}

        {% block content %}{% endblock %}
      </div>
    </div>
  </body>
</html>
""",

"index.html": r"""
{% extends "base.html" %}
{% block content %}
<div class="grid md:grid-cols-2 gap-6">
  <div class="card">
    <h2 class="text-xl md:text-2xl font-bold mb-4">Đăng ký</h2>
    <form method="post" action="{{ url_for('register') }}" class="space-y-3">
      <input class="w-full px-4 py-3 rounded-xl border border-white/30 bg-white/10 text-white placeholder-white/70 focus:outline-none focus:ring-2 focus:ring-white/60"
             name="username" placeholder="Tên đăng nhập" required>
      <input class="w-full px-4 py-3 rounded-xl border border-white/30 bg-white/10 text-white placeholder-white/70 focus:outline-none focus:ring-2 focus:ring-white/60"
             type="password" name="password" placeholder="Mật khẩu" required minlength="6">
      <button class="btn">Tạo tài khoản</button>
    </form>
    <p class="mt-3 text-sm muted">Mật khẩu được băm trước khi lưu.</p>
  </div>

  <div class="card">
    <h2 class="text-xl md:text-2xl font-bold mb-4">Đăng nhập</h2>
    <form method="post" action="{{ url_for('login') }}" class="space-y-3">
      <input class="w-full px-4 py-3 rounded-xl border border-white/30 bg-white/10 text-white placeholder-white/70 focus:outline-none focus:ring-2 focus:ring-white/60"
             name="username" placeholder="Tên đăng nhập" required>
      <input class="w-full px-4 py-3 rounded-xl border border-white/30 bg-white/10 text-white placeholder-white/70 focus:outline-none focus:ring-2 focus:ring-white/60"
             type="password" name="password" placeholder="Mật khẩu" required>
      <button class="btn">Vào hệ thống</button>
    </form>
    <p class="mt-3 text-sm muted">
      Nếu một IP thử đăng nhập quá <b>{{ limit }}</b> lần trong <b>{{ window }}s</b>, hệ thống sẽ bật <em>Lockdown</em> (giả lập "sập")
      trong <b>{{ lock_secs }}s</b>.
    </p>
    <p class="text-sm muted">IP của bạn còn <b>{{ remain }}</b> lần trong cửa sổ hiện tại.</p>
  </div>
</div>
{% endblock %}
""",

"down.html": r"""
{% extends "base.html" %}
{% block content %}
<div class="card border-red-400/40 bg-red-500/10">
  <div class="text-3xl font-black mb-2">🚨 Site tạm ngừng (Lockdown)</div>
  <p class="muted">
    Hệ thống phát hiện lưu lượng đăng nhập bất thường. Để bảo vệ dịch vụ, site đang tạm ngừng trong thời gian ngắn.
  </p>
  <div class="mt-6 flex gap-3">
    <a href="{{ url_for('home') }}" class="btn">Thử lại</a>
    <a href="{{ url_for('status') }}" class="btn">Xem trạng thái</a>
  </div>
</div>
{% endblock %}
""",

"dashboard.html": r"""
{% extends "base.html" %}
{% block content %}
<div class="card">
  <h2 class="text-xl md:text-2xl font-bold mb-2">Xin chào, {{ username }} 👋</h2>
  <p class="muted">Bạn đã đăng nhập thành công.</p>
</div>
{% endblock %}
"""
}
app.jinja_loader = DictLoader(templates)

# ===================== HELPERS & GUARDS =====================
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("uid"):
            flash("Vui lòng đăng nhập.", "error")
            return redirect(url_for("home"))
        return f(*args, **kwargs)
    return wrapper

# ===================== ROUTES =====================
@app.get("/")
def home():
    ip = get_client_ip()
    # hiển thị còn bao nhiêu lượt trong cửa sổ
    hits = recent_ip_hits(ip)
    remain = max(0, LOGIN_LIMIT - hits)

    if is_lockdown():
        return render_template("down.html",
                               title="Lockdown",
                               ip=ip, window=LOGIN_WINDOW_SEC, limit=LOGIN_LIMIT,
                               lock_secs=LOCKDOWN_SECONDS, lockdown=True), 503

    return render_template("index.html",
                           title="Đăng nhập / Đăng ký",
                           ip=ip, window=LOGIN_WINDOW_SEC, limit=LOGIN_LIMIT,
                           lock_secs=LOCKDOWN_SECONDS, remain=remain, lockdown=False)

@app.post("/register")
def register():
    if is_lockdown():  # khi sập, chặn đăng ký
        return redirect(url_for("home"))

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    if not username or not password:
        flash("Thiếu username/password.", "error")
        return redirect(url_for("home"))

    conn = db()
    cur = conn.execute("SELECT id FROM users WHERE username = ?", (username,))
    if cur.fetchone():
        conn.close()
        flash("Tên đăng nhập đã tồn tại.", "error")
        return redirect(url_for("home"))

    pw_hash = generate_password_hash(password)
    conn.execute(
        "INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)",
        (username, pw_hash, datetime.datetime.utcnow().isoformat())
    )
    conn.commit(); conn.close()
    flash("Tạo tài khoản thành công. Hãy đăng nhập.", "success")
    return redirect(url_for("home"))

@app.post("/login")
def login():
    ip = get_client_ip()

    # Ghi nhận lượt đăng nhập (dù thành công hay thất bại)
    hits = record_ip_login(ip)
    if hits > LOGIN_LIMIT:
        trigger_lockdown()
        return redirect(url_for("home"))

    if is_lockdown():
        return redirect(url_for("home"))

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    # Khoá tài khoản nếu sai nhiều
    if account_locked(username):
        flash(f"Tài khoản tạm khoá {ACCOUNT_LOCK_MIN} phút do thử sai quá nhiều.", "error")
        return redirect(url_for("home"))

    conn = db()
    cur = conn.execute("SELECT id, password_hash FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    conn.close()

    if not row or not check_password_hash(row["password_hash"], password):
        fails = record_account_fail(username)
        if fails >= ACCOUNT_FAIL_LIMIT:
            flash(f"Tài khoản bị tạm khoá {ACCOUNT_LOCK_MIN} phút.", "error")
        else:
            flash("Sai tên đăng nhập hoặc mật khẩu.", "error")
        return redirect(url_for("home"))

    # OK
    session["uid"] = str(row["id"])
    flash("Đăng nhập thành công!", "success")
    return redirect(url_for("dashboard"))

@app.get("/dashboard")
@login_required
def dashboard():
    conn = db()
    cur = conn.execute("SELECT username FROM users WHERE id = ?", (session["uid"],))
    row = cur.fetchone()
    conn.close()
    ip = get_client_ip()
    return render_template("dashboard.html",
                           title="Bảng điều khiển",
                           username=row["username"] if row else "user",
                           ip=ip, window=LOGIN_WINDOW_SEC, limit=LOGIN_LIMIT,
                           lockdown=is_lockdown())

@app.get("/logout")
def logout():
    session.clear()
    flash("Đã đăng xuất.", "success")
    return redirect(url_for("home"))

# Trang "sập"
@app.get("/down")
def down():
    ip = get_client_ip()
    return render_template("down.html",
                           title="Lockdown",
                           ip=ip, window=LOGIN_WINDOW_SEC, limit=LOGIN_LIMIT,
                           lock_secs=LOCKDOWN_SECONDS, lockdown=True), 503

# Trạng thái & Health
@app.get("/status")
def status():
    return jsonify({
        "lockdown": is_lockdown(),
        "lockdown_until": LOCKDOWN_UNTIL,
        "login_limit": LOGIN_LIMIT,
        "window_sec": LOGIN_WINDOW_SEC
    })

@app.get("/health")
def health():
    return {"ok": True, "lockdown": is_lockdown()}, 200

# Admin mở khoá thủ công: /admin/unlock?token=XXXX
@app.post("/admin/unlock")
def admin_unlock():
    if not ADMIN_TOKEN or request.args.get("token") != ADMIN_TOKEN:
        return {"error": "unauthorized"}, 401
    global LOCKDOWN_UNTIL
    LOCKDOWN_UNTIL = 0.0
    return {"ok": True}

# ===================== MAIN =====================
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    app.run(host="0.0.0.0", port=port, debug=True)
