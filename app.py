#!/usr/bin/env python3
# MadScan web application
import os
import json
import time
import csv
import threading
import zipfile
import secrets
import hashlib
import sqlite3
from datetime import datetime, timezone
from core import traffic
from core.baseline import Memory, hourly_worker, WARMUP
from core.traffic import packet_to_row
from io import BytesIO
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, send_file, abort, jsonify
)
# SocketIO is optional, but recommended for progress push
try:
    from flask_socketio import SocketIO, emit
    SOCKET_IO_OK = True
except Exception:
    SOCKET_IO_OK = False

# Scapy optional
try:
    from scapy.all import AsyncSniffer, rdpcap, wrpcap, get_if_list, PcapReader
    SCAPY_OK = True
except Exception:
    SCAPY_OK = False

# ---------- Paths ----------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(BASE_DIR, "web")
TEMPLATES_DIR = os.path.join(WEB_DIR, "templates")
STATIC_DIR = os.path.join(WEB_DIR, "static")
CAP_DIR = os.path.join(BASE_DIR, "captures")
EXPORT_DIR = os.path.join(BASE_DIR, "exports")
DB_PATH = os.path.join(BASE_DIR, "packetcatcher.db")
STATS_PATH = os.path.join(BASE_DIR, "stats.json")
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")

memory = Memory(os.path.join(BASE_DIR, ".madscan", "learning.sqlite3"))
os.makedirs(CAP_DIR, exist_ok=True)
os.makedirs(EXPORT_DIR, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)

# ---------- Flask ----------
app = Flask(__name__, template_folder=TEMPLATES_DIR, static_folder=STATIC_DIR)
app.secret_key = os.environ.get("PACKETCATCHER_SECRET", secrets.token_hex(32))
if SOCKET_IO_OK:
    socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")
else:
    socketio = None

# ---------- DB & Auth ----------
@app.template_filter("utc")
def utc(value):
    return datetime.fromtimestamp(value, timezone.utc).strftime("%d %b %Y · %H:%M UTC")


@app.template_filter("capture_date")
def capture_date(value):
    try:
        return datetime.strptime(value, "%Y%m%d-%H%M%S").strftime("%d %b %Y · %H:%M")
    except (ValueError, TypeError):
        return value


@app.template_filter("number")
def number(value):
    return f"{value:,}"


def db_conn():
    con = sqlite3.connect(DB_PATH, check_same_thread=False)
    con.row_factory = sqlite3.Row
    return con

def sha256_digest(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()

def make_password(password: str):
    salt = secrets.token_hex(16)
    digest = sha256_digest(salt + password)
    return salt, digest

def verify_password(password: str, salt: str, digest: str) -> bool:
    return sha256_digest(salt + password) == digest

def init_db():
    con = db_conn()
    cur = con.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
    """)
    con.commit()
    # ensure default admin
    cur.execute("SELECT id FROM users WHERE role='admin' LIMIT 1")
    if not cur.fetchone():
        salt, digest = make_password("admin")
        cur.execute(
            "INSERT INTO users (username, password_hash, salt, role, active, created_at) VALUES (?,?,?,?,?,?)",
            ("admin", digest, salt, "admin", 1, datetime.utcnow().isoformat())
        )
        con.commit()
        print("[init_db] Default admin created: username=admin password=admin")
    con.close()

def login_required(f):
    @wraps(f)
    def inner(*a, **kw):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        return f(*a, **kw)
    return inner

def admin_required(f):
    @wraps(f)
    def inner(*a, **kw):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        if session.get("role") != "admin":
            flash("Admin only", "danger")
            return redirect(url_for("index"))
        return f(*a, **kw)
    return inner

# ---------- JSON helpers ----------
def safe_write_json(path: str, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)

def load_json_or_default(path: str, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default

# ---------- Config & Stats ----------
def load_config():
    default = {
        "max_connections": 200,
        "firewall_backend": "auto",
        "allow_registration": True,
        "firewall_rules": [],
        "thresholds": traffic.DEFAULTS.copy(),
        "last_scan": None
    }
    cfg = load_json_or_default(CONFIG_PATH, default)
    cfg["thresholds"] = traffic.thresholds(cfg.get("thresholds") or {})
    return cfg

def save_config(cfg):
    safe_write_json(CONFIG_PATH, cfg)

def get_thresholds():
    return load_config().get("thresholds", {})

def set_thresholds(new):
    cfg = load_config()
    cfg["thresholds"] = new
    save_config(cfg)

def save_last_scan(iface, duration, bpf_filter=""):
    cfg = load_config()
    cfg["last_scan"] = {"iface": iface, "duration": int(duration), "filter": bpf_filter or ""}
    save_config(cfg)

def get_last_scan():
    return load_config().get("last_scan")

class ScanHistoryUnavailable(RuntimeError):
    """Existing scan history could not be read safely."""


def load_stats():
    default = dict(total_packets=0, malicious=0, scan_runs=0, max_packets_in_run=0,
                   history=[], connections=[])
    try:
        with open(STATS_PATH, "r", encoding="utf-8") as f:
            saved = json.load(f)
        if not isinstance(saved, dict):
            raise ValueError("Expected a scan statistics object")
        history = saved.get("history", [])
        if not isinstance(history, list) or not all(isinstance(row, dict) for row in history):
            raise ValueError("Invalid capture history")
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as exc:
        app.logger.warning("Could not read scan history: %s", exc)
        raise ScanHistoryUnavailable("Scan history unavailable. Check stats.json and try again.") from exc
    return {**default, **saved}


def report_stats():
    try:
        return load_stats()
    except ScanHistoryUnavailable:
        flash("Scan history unavailable. Reports are using current alert thresholds.", "danger")
        return {}

def save_stats(s):
    safe_write_json(STATS_PATH, s)

# ---------- PCAP helpers ----------
def list_pcap_files(*, strict=False):
    entries = []
    try:
        with os.scandir(CAP_DIR) as directory:
            for entry in directory:
                if not entry.name.lower().endswith(".pcap"):
                    continue
                try:
                    if entry.is_file(follow_symlinks=False):
                        entries.append((entry.stat().st_mtime_ns, entry.name))
                except OSError:
                    if strict:
                        raise
                    continue  # A missing or unreadable file should not hide the others.
    except OSError:
        if strict:
            raise
        return []
    # Use the filename as a stable tie-breaker across independent page loads.
    return [name for _, name in sorted(entries, reverse=True)]


def capture_metadata(history, name):
    return next((h for h in history if h.get("file") == name), {"file": name})

def latest_pcap_path():
    files = list_pcap_files()
    return os.path.join(CAP_DIR, files[0]) if files else None


def selected_pcap_path(name):
    if not name:
        return latest_pcap_path()
    # Match the actual directory entry. Rewriting spaces or Unicode can select another file.
    for filename in list_pcap_files():
        if filename == name:
            return os.path.join(CAP_DIR, filename)
    return None


def analyze_file(path, limits, **options):
    if not SCAPY_OK:
        raise RuntimeError("Scapy is required to read captures")
    with PcapReader(path) as packets:
        return traffic.analyze(packets, limits, **options)


def capture_revision(path):
    info = os.stat(path)
    return {"size": info.st_size, "mtime_ns": info.st_mtime_ns, "file_id": info.st_ino}


def save_report(name, timestamp, iface, duration, limits):
    path = os.path.join(CAP_DIR, name)
    # A change during analysis should invalidate the summary on the next view.
    revision = capture_revision(path)
    # Use the saved timestamps for both views, including their PCAP precision.
    report, sources, _, _ = analyze_file(path, limits)
    stats = load_stats()
    stats["total_packets"] = stats.get("total_packets", 0) + report["packets"]
    stats["scan_runs"] = stats.get("scan_runs", 0) + 1
    stats["max_packets_in_run"] = max(stats.get("max_packets_in_run", 0), report["packets"])
    stats["rule_hits"] = stats.get("rule_hits", 0) + report["rule_count"]
    top = sources.most_common(load_config().get("max_connections", 200))
    stats["connections"] = [{"src": src, "count": count} for src, count in top]
    entry = dict(time=timestamp, duration=duration, iface=iface, packets=report["packets"],
                 file=name, limits=report["limits"], rule_count=report["rule_count"])
    stats["history"] = [entry, *stats.get("history", [])[:199]]
    stats["latest_report"] = dict(file=name, revision=revision, summary=report)
    save_stats(stats)
    try:
        memory.capture(name, iface, duration, report)
    except (OSError, sqlite3.Error):
        app.logger.exception("Could not save the learning sample")
    return report


def export_to_csv(pcap_file, out_path):
    pkts = rdpcap(pcap_file)
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["time", "src", "dst", "proto", "len", "summary"])
        writer.writeheader()
        for p in pkts:
            writer.writerow(packet_to_row(p))

def export_to_json(pcap_file, out_path):
    pkts = rdpcap(pcap_file)
    data = [packet_to_row(p) for p in pkts]
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

# ---------- Scan job state ----------
JOB = {
    "id": None,
    "status": "idle",
    "started_at": None,
    "duration": 0,
    "interface": "",
    "captured": 0,
    "pcap_path": None,
    "error": None,
    "progress": 0.0
}
JOB_LOCK = threading.Lock()
STOP_EVENT = threading.Event()


def reset_job():
    with JOB_LOCK:
        if JOB["status"] == "analyzing":
            return False
        STOP_EVENT.set()
        JOB.update(id=None, status="idle", started_at=None, duration=0, interface="",
                   captured=0, pcap_path=None, error=None, progress=0.0)
        return True


def start_scan_thread(iface, duration_s, job_id, stop):
    # An old worker must never publish a partial record after reset or restart.
    packets = []
    limits = get_thresholds()
    try:
        if not SCAPY_OK:
            raise RuntimeError("Scapy is not available")
        sniffer = AsyncSniffer(iface=iface or None, prn=packets.append, store=False)
        started = time.monotonic()
        sniffer.start()
        try:
            while not stop.wait(0.35):
                elapsed = time.monotonic() - started
                if elapsed >= duration_s:
                    break
                with JOB_LOCK:
                    if JOB["id"] != job_id:
                        return
                    JOB.update(captured=len(packets), progress=100 * elapsed / duration_s)
                    progress = dict(captured=len(packets), progress=JOB["progress"])
                if socketio:
                    socketio.emit("scan_progress", progress)
        finally:
            sniffer.stop()
        with JOB_LOCK:
            if stop.is_set() or JOB["id"] != job_id:
                return
            JOB.update(status="analyzing", captured=len(packets), progress=100.0)
            progress = JOB.copy()
        if socketio:
            socketio.emit("scan_progress", progress)
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        name = f"scan-{ts}-{job_id}.pcap"
        wrpcap(os.path.join(CAP_DIR, name), packets)
        packets.clear()
        report = save_report(name, ts, iface or "default", duration_s, limits)
        final = dict(status="done", pcap_path=name, progress=100.0, captured=report["packets"])
    except Exception as exc:
        app.logger.exception("Scan failed")
        final = dict(status="error", error=str(exc))
    with JOB_LOCK:
        if JOB["id"] != job_id:
            return
        JOB.update(final)
        result = JOB.copy()
    if socketio:
        socketio.emit("scan_complete", result)


# ---------- Routes ----------
@app.route("/")
@login_required
def index():
    stats = report_stats()
    files = list_pcap_files()
    available = set(files)
    history = [h for h in stats.get("history", []) if h.get("file") in available]
    latest = capture_metadata(history, files[0]) if files else None
    report = None
    event = None
    if latest:
        name = latest["file"]
        path = os.path.join(CAP_DIR, name)
        cached = stats.get("latest_report", {})
        try:
            if cached.get("file") == name and cached.get("revision") == capture_revision(path):
                report = cached["summary"]
            else:
                report, _, _, _ = analyze_file(path, latest.get("limits") or get_thresholds())
        except Exception as exc:
            flash(f"Could not read the latest capture: {exc}", "danger")
        event = memory.for_capture(name)
    return render_template("index.html", stats=stats, history=history[:10], latest=latest,
                           report=report, event=event, learning=memory.status())


@app.get("/learning")
@login_required
def learning():
    page = max(1, request.args.get("page", 1, type=int))
    pending = request.args.get("view") == "pending"
    sample = request.args.get("sample", type=int)
    if sample and not pending:
        page = memory.page_for(sample)
    state, events, current_page, more = memory.observation_page(pending, page)
    if current_page != page:
        return redirect(url_for("learning", view="pending" if pending else "all", page=current_page))
    available = set(list_pcap_files())
    for event in events:
        event["available"] = event["reference"] in available
    return render_template("learning.html", state=state, events=events,
                           pending=pending, page=page, more=more, warmup=WARMUP)


@app.post("/learning/settings")
@admin_required
def learning_settings():
    action = request.form.get("action")
    if action not in ("enable", "pause"):
        abort(400)
    memory.enable(action == "enable")
    return redirect(url_for("learning"))


@app.post("/learning/<int:event_id>/review")
@admin_required
def review(event_id):
    label = request.form.get("label")
    if label not in ("normal", "suspicious", "undo"):
        abort(400)
    if not memory.review(event_id, None if label == "undo" else label):
        abort(404)
    flash("Review saved. Future comparisons will use this feedback.", "success")
    if request.form.get("view") == "pending":
        page = max(1, request.form.get("page", 1, type=int))
        return redirect(url_for("learning", view="pending", page=page))
    return redirect(url_for("learning", sample=event_id, _anchor=f"sample-{event_id}"))


@app.route("/login", methods=["GET", "POST"])
def login():
    cfg = load_config()
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        con = db_conn()
        cur = con.cursor()
        cur.execute("SELECT * FROM users WHERE username = ?", (username,))
        u = cur.fetchone()
        con.close()
        if not u:
            flash("Invalid username or password", "danger")
        else:
            if int(u["active"]) != 1:
                flash("Account disabled", "danger")
            elif verify_password(password, u["salt"], u["password_hash"]):
                session["user_id"] = u["id"]
                session["username"] = u["username"]
                session["role"] = u["role"]
                nxt = request.args.get("next") or url_for("index")
                flash("Login successful", "success")
                return redirect(nxt)
            else:
                flash("Invalid username or password", "danger")
    return render_template("login.html", allow_register=cfg.get("allow_registration", True))

@app.route("/register", methods=["GET", "POST"])
def register():
    cfg = load_config()
    if not cfg.get("allow_registration", True):
        flash("Registration disabled", "danger")
        return redirect(url_for("login"))
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm") or password
        if not username or not password:
            flash("Username and password required", "danger")
        elif password != confirm:
            flash("Passwords do not match", "danger")
        else:
            try:
                con = db_conn()
                cur = con.cursor()
                salt, digest = make_password(password)
                cur.execute(
                    "INSERT INTO users (username, password_hash, salt, role, active, created_at) VALUES (?,?,?,?,?,?)",
                    (username, digest, salt, "user", 1, datetime.utcnow().isoformat())
                )
                con.commit()
                con.close()
                flash("Account created. Please login.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Username already exists", "danger")
    return render_template("register.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out", "success")
    return redirect(url_for("login"))

@app.route("/config", methods=["GET", "POST"])
@login_required
def config():
    cfg = load_config()
    if request.method == "POST":
        try:
            maxc = int(request.form.get("max_connections", cfg.get("max_connections", 200)))
            maxc = max(100, min(300, maxc))
        except Exception:
            maxc = cfg.get("max_connections", 200)
        fw = request.form.get("firewall_backend", cfg.get("firewall_backend", "auto"))
        if fw not in ("auto", "iptables", "windows"):
            fw = "auto"
        cfg["max_connections"] = maxc
        cfg["firewall_backend"] = fw
        save_config(cfg)
        flash("Configuration saved", "success")
        return redirect(url_for("config"))
    rules = cfg.get("firewall_rules", [])
    thresholds = cfg.get("thresholds", {})
    last_scan = cfg.get("last_scan")
    return render_template("config.html", cfg=cfg, rules=rules, thresholds=thresholds, last_scan=last_scan)

@app.route("/scan")
@login_required
def scan():
    ifaces = []
    if SCAPY_OK:
        try:
            ifaces = get_if_list()
        except Exception:
            ifaces = []
    durations = [
        ("5","5 seconds"),("10","10 seconds"),("15","15 seconds"),("30","30 seconds"),
        ("60","1 minute"),("300","5 minutes"),("600","10 minutes"),("900","15 minutes"),
        ("1800","30 minutes"),("3600","1 hour"),("86400","24 hours")
    ]
    last_scan = get_last_scan()
    return render_template("scan.html", ifaces=ifaces, durations=durations, scapy_ok=SCAPY_OK, job=JOB, last_scan=last_scan)

@app.route("/results")
@login_required
def results():
    file = request.args.get("file")
    proto_filter = (request.args.get("proto") or "").upper().strip()
    target = selected_pcap_path(file)
    if not target:
        if file:
            flash("File not found", "danger")
            return redirect(url_for("index"))
        flash("No capture yet", "danger")
        return redirect(url_for("scan"))

    name = os.path.basename(target)
    history = report_stats().get("history", [])
    saved = capture_metadata(history, name)
    limits = saved.get("limits") or get_thresholds()
    page = max(1, request.args.get("page", 1, type=int))
    # Match the mixed-case labels used by analysis and the protocol selector.
    proto_filter = {"IPV6": "IPv6", "OTHER": "Other"}.get(proto_filter, proto_filter)
    try:
        report, _, rows, total = analyze_file(target, limits, protocol=proto_filter,
                                              page=page, include_rows=True)
    except Exception as exc:
        flash(f"Could not read capture: {exc}", "danger")
        return redirect(url_for("index"))
    pages = max(1, (total + traffic.PAGE_SIZE - 1) // traffic.PAGE_SIZE)
    if page > pages:
        return redirect(url_for("results", file=name, proto=proto_filter, page=pages))
    return render_template("results.html", file=name, rows=rows, total=total, page=page,
                           pages=pages, report=report, proto_filter=proto_filter,
                           event=memory.for_capture(name), saved_limits=bool(saved.get("limits")))


def export_source():
    path = selected_pcap_path(request.args.get("file"))
    if not path:
        abort(404)
    return path


@app.route("/export/csv")
@login_required
def export_csv():
    p = export_source()
    out = os.path.join(EXPORT_DIR, os.path.splitext(os.path.basename(p))[0] + ".csv")
    try:
        export_to_csv(p, out)
        return send_file(out, as_attachment=True, download_name=os.path.basename(out))
    except Exception as e:
        flash(f"Export failed: {e}", "danger")
        return redirect(url_for("results", file=os.path.basename(p)))

@app.route("/export/json")
@login_required
def export_json():
    p = export_source()
    out = os.path.join(EXPORT_DIR, os.path.splitext(os.path.basename(p))[0] + ".json")
    try:
        export_to_json(p, out)
        return send_file(out, as_attachment=True, download_name=os.path.basename(out))
    except Exception as e:
        flash(f"Export failed: {e}", "danger")
        return redirect(url_for("results", file=os.path.basename(p)))

@app.route("/export/pcap")
@login_required
def export_pcap():
    p = export_source()
    return send_file(p, as_attachment=True, download_name=os.path.basename(p))

# ---------- Admin ----------
@app.route("/admin", methods=["GET", "POST"])
@admin_required
def admin():
    con = db_conn()
    cur = con.cursor()
    if request.method == "POST":
        action = request.form.get("action")
        uid = request.form.get("user_id")
        if not uid:
            flash("No user selected", "danger")
            return redirect(url_for("admin"))
        if int(uid) == int(session.get("user_id")) and action in {"delete", "deactivate"}:
            flash("Cannot delete/deactivate yourself", "danger")
            return redirect(url_for("admin"))
        if action == "role":
            new_role = request.form.get("role", "user")
            cur.execute("UPDATE users SET role=? WHERE id=?", (new_role, uid))
            con.commit()
            flash("Role updated", "success")
        elif action == "toggle":
            cur.execute("SELECT active FROM users WHERE id=?", (uid,))
            row = cur.fetchone()
            if row:
                new_val = 0 if int(row["active"]) == 1 else 1
                cur.execute("UPDATE users SET active=? WHERE id=?", (new_val, uid))
                con.commit()
                flash("Account state updated", "success")
        elif action == "resetpw":
            new_pw = secrets.token_urlsafe(10)
            salt, digest = make_password(new_pw)
            cur.execute("UPDATE users SET password_hash=?, salt=? WHERE id=?", (digest, salt, uid))
            con.commit()
            flash(f"Password reset. Temp: {new_pw}", "success")
        elif action == "delete":
            cur.execute("DELETE FROM users WHERE id=?", (uid,))
            con.commit()
            flash("User deleted", "success")
        return redirect(url_for("admin"))

    cur.execute("SELECT id, username, role, active, created_at FROM users ORDER BY id ASC")
    users = cur.fetchall()
    con.close()
    stats = report_stats()
    live_connections = stats.get("connections", [])[:20]
    return render_template("admin.html", users=users, stats=stats, live_connections=live_connections)

@app.route("/admin/purge_pcaps", methods=["POST"])
@admin_required
def admin_purge_pcaps():
    # The scan worker enters "analyzing" under this lock before writing its PCAP and stats.
    with JOB_LOCK:
        if JOB["status"] == "analyzing":
            return jsonify(ok=False, removed=0, error="A scan report is being saved. Try again shortly."), 409
        try:
            stats = load_stats()
            files = list_pcap_files(strict=True)
        except ScanHistoryUnavailable as exc:
            return jsonify(ok=False, removed=0, error=str(exc)), 503
        except OSError:
            return jsonify(ok=False, removed=0, error="Could not list captures. No files were removed."), 500

        removed = 0
        failed = set()
        for name in files:
            try:
                os.remove(os.path.join(CAP_DIR, name))
                removed += 1
            except FileNotFoundError:
                continue
            except OSError:
                failed.add(name)

        if removed or not failed:
            history = stats.get("history", [])
            latest = stats.get("latest_report") or (history[0] if history else {})
            if latest.get("file") not in failed:
                stats.pop("latest_report", None)
                stats["connections"] = []
            stats["history"] = [h for h in history if h.get("file") in failed]
            save_stats(stats)
        return jsonify(ok=not failed, removed=removed, failed=len(failed))

@app.route("/admin/export_logs")
@admin_required
def admin_export_logs():
    bio = BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as zf:
        if os.path.exists(STATS_PATH):
            zf.write(STATS_PATH, arcname=os.path.basename(STATS_PATH))
        if os.path.exists(CONFIG_PATH):
            zf.write(CONFIG_PATH, arcname=os.path.basename(CONFIG_PATH))
        for f in list_pcap_files():
            fp = os.path.join(CAP_DIR, f)
            if os.path.exists(fp):
                zf.write(fp, arcname=os.path.join("captures", f))
    bio.seek(0)
    return send_file(bio, as_attachment=True, download_name=f"pcatcher-export-{int(time.time())}.zip")

# ---------- API endpoints ----------
@app.route("/api/scan/start", methods=["POST"])
@login_required
def api_scan_start():
    global STOP_EVENT
    data = request.get_json(silent=True) or request.form
    iface = (data.get("interface") or "").strip()
    try:
        duration = int(data.get("duration") or 30)
        if not 1 <= duration <= 86400:
            raise ValueError
    except (ValueError, TypeError):
        return jsonify(ok=False, error="Invalid duration"), 400
    with JOB_LOCK:
        if JOB["status"] in ("running", "analyzing"):
            return jsonify({"ok": False, "error": "Scan already running"}), 400
        try:
            load_stats()  # Check before starting and read again when the scan finishes.
        except ScanHistoryUnavailable as exc:
            return jsonify(ok=False, error=str(exc)), 503
        save_last_scan(iface, duration, data.get("filter") or "")
        STOP_EVENT = threading.Event()
        JOB.update({
            "id": secrets.token_hex(8),
            "status": "running",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "duration": duration,
            "interface": iface,
            "captured": 0,
            "pcap_path": None,
            "error": None,
            "progress": 0.0
        })
        args = (iface, duration, JOB["id"], STOP_EVENT)
    t = threading.Thread(target=start_scan_thread, args=args, daemon=True)
    t.start()
    return jsonify({"ok": True, "job": JOB})

@app.route("/api/scan/status")
@login_required
def api_scan_status():
    with JOB_LOCK:
        return jsonify(JOB)

@app.route("/api/scan/reset", methods=["POST"])
@login_required
def api_scan_reset():
    if not reset_job():
        return jsonify(ok=False, error="The capture is complete. Analysis is finishing."), 409
    if socketio:
        socketio.emit("scan_complete", JOB)
    return jsonify({"ok": True, "job": JOB})

@app.route("/api/thresholds", methods=["GET", "POST"])
@login_required
def api_thresholds():
    if request.method == "GET":
        return jsonify(get_thresholds())
    if session.get("role") != "admin":
        return jsonify({"error": "admin only"}), 403
    data = request.get_json(silent=True) or request.form
    new = get_thresholds()
    for key in traffic.DEFAULTS:
        if key in data:
            try:
                n = int(str(data[key]))
                if n < 1:
                    raise ValueError
            except (TypeError, ValueError):
                return jsonify(error="Use a positive whole number for each threshold."), 400
            new[key] = n
    set_thresholds(new)
    flash("Thresholds updated", "success")
    return jsonify(new)

@app.route("/api/firewall/rules", methods=["GET", "POST", "DELETE"])
@login_required
def api_firewall_rules():
    if request.method == "GET":
        return jsonify(load_config().get("firewall_rules", []))
    if session.get("role") != "admin":
        return jsonify({"error": "admin only"}), 403
    if request.method == "POST":
        data = request.get_json(silent=True) or request.form
        rule = {
            "app_path": data.get("app_path", ""),
            "max_connections": int(data.get("max_connections", 0) or 0),
            "action": data.get("action", "limit")
        }
        cfg = load_config()
        arr = cfg.get("firewall_rules", [])
        arr.append(rule)
        cfg["firewall_rules"] = arr
        save_config(cfg)
        return jsonify({"ok": True, "rules": arr})
    if request.method == "DELETE":
        data = request.get_json(silent=True) or {}
        idx = int(data.get("index", -1))
        cfg = load_config()
        arr = cfg.get("firewall_rules", [])
        if 0 <= idx < len(arr):
            arr.pop(idx)
        cfg["firewall_rules"] = arr
        save_config(cfg)
        return jsonify({"ok": True, "rules": arr})

# ---------- SocketIO handlers ----------
if SOCKET_IO_OK:
    @socketio.on("connect")
    def _on_connect():
        emit("hello", {"msg": "connected"})

# ---------- Run ----------
if __name__ == "__main__":
    init_db()
    if not os.path.exists(STATS_PATH):
        save_stats(load_stats())
    if not os.path.exists(CONFIG_PATH):
        save_config(load_config())
    worker_stop = threading.Event()
    threading.Thread(target=hourly_worker, args=(memory, worker_stop, app.logger),
                     name="madscan-hourly", daemon=True).start()
    try:
        if SOCKET_IO_OK:
            socketio.run(app, host="127.0.0.1", port=5000, use_reloader=False,
                         allow_unsafe_werkzeug=True)
        else:
            app.run(host="127.0.0.1", port=5000, use_reloader=False)
    finally:
        worker_stop.set()
