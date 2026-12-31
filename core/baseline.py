"""Local novelty detection and feedback memory. No payloads or network calls."""
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from statistics import median

WARMUP = 8
WINDOW = 60
HOUR = 3600
EVENTS_PER_PAGE = 20
FEATURES = (("Packets/s", 1.0), ("KiB/s", 1.0), ("Bytes/packet", 32.0))


def classify(sample, history, rule_hits):
    """Compare only with earlier samples from the same stream, newest first."""
    accepted = []
    candidate = None
    reviewed = None
    for event in history:
        label = event["label"]
        past = json.loads(event["features"])
        if label == "normal" or (label is None and event["accepted"]):
            if len(accepted) < WINDOW:
                accepted.append(past)
        similar = all(abs(x - y) <= max(0.10 * y, floor / 4)
                      for x, y, (_, floor) in zip(sample, past, FEATURES))
        if similar and label:
            # Keep observation order for baseline sampling and ties between legacy labels.
            if reviewed is None or event["review_order"] > reviewed["review_order"]:
                reviewed = event
        elif similar and not candidate and event["verdict"] in ("Rule alert", "Unusual"):
            candidate = event["id"]
    if reviewed is not None:
        label = reviewed["label"]
        reason = f"Similar to example #{reviewed['id']} marked {label}."
        if label == "suspicious":
            return "Reviewed match", reason, False
        if not rule_hits:
            return "Expected match", reason, True
    if rule_hits:
        return "Rule alert", f"{rule_hits} capture rule hits. Held for review.", False
    if candidate:
        return "Repeat pattern", f"Similar to unconfirmed alert #{candidate}.", False
    if len(accepted) < WARMUP:
        return "Learning", f"{len(accepted) + 1} of {WARMUP} initial samples.", True
    changes = []
    for x, values, (name, floor) in zip(sample, zip(*accepted), FEATURES):
        center = median(values)
        mad = median(abs(value - center) for value in values)
        # Robust spread and a noise floor for quiet or constant interfaces.
        if abs(x - center) >= 4 * max(1.4826 * mad, floor, center * 0.10):
            changes.append(f"{name} {x:,.2f} vs typical {center:,.2f}")
    if changes:
        return "Unusual", " · ".join(changes), False
    return "Typical", f"Within the range of {len(accepted)} accepted samples.", True


class Memory:
    def __init__(self, path):
        self.path = path

    @contextmanager
    def db(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("""CREATE TABLE IF NOT EXISTS settings (
                    id INTEGER PRIMARY KEY, enabled INTEGER DEFAULT 0,
                    started REAL, counters TEXT, checked REAL, error TEXT)""")
                conn.execute("INSERT OR IGNORE INTO settings(id) VALUES (1)")
                conn.execute("""CREATE TABLE IF NOT EXISTS observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, stream TEXT, interface TEXT,
                    reference TEXT UNIQUE, created REAL, features TEXT,
                    verdict TEXT, reason TEXT, accepted INTEGER, label TEXT,
                    review_order INTEGER NOT NULL DEFAULT 0)""")
                columns = {row["name"] for row in conn.execute("PRAGMA table_info(observations)")}
                if "review_order" not in columns:
                    conn.execute("ALTER TABLE observations ADD COLUMN review_order INTEGER NOT NULL DEFAULT 0")
                conn.execute("""CREATE INDEX IF NOT EXISTS by_stream
                    ON observations(stream, interface, id)""")
                yield conn
        finally:
            conn.close()

    def enable(self, enabled):
        with self.db() as db:
            db.execute("""UPDATE settings SET enabled=?, started=NULL, counters=NULL,
                          error=NULL WHERE enabled != ?""", (enabled, enabled))

    def review(self, event_id, label):
        if label not in ("normal", "suspicious", None):
            raise ValueError("Invalid review")
        with self.db() as db:
            # BEGIN IMMEDIATE serializes reviews even if two arrive in the same clock tick.
            order = 0
            if label is not None:
                order = db.execute("SELECT COALESCE(MAX(review_order), 0) + 1 FROM observations").fetchone()[0]
            return db.execute("UPDATE observations SET label=?, review_order=? WHERE id=?",
                              (label, order, event_id)).rowcount

    def status(self):
        with self.db() as db:
            return self._status(db)

    @staticmethod
    def _status(db):
        state = dict(db.execute("SELECT enabled, started, checked, error FROM settings").fetchone())
        state["total"], state["pending"] = db.execute(
            "SELECT count(*), count(CASE WHEN accepted=0 AND label IS NULL THEN 1 END) FROM observations"
        ).fetchone()
        return state

    def events(self, pending=False, page=1):
        with self.db() as db:
            return self._events(db, pending, page)

    @staticmethod
    def _events(db, pending, page):
        where = "WHERE accepted=0 AND label IS NULL" if pending else ""
        rows = db.execute(f"SELECT * FROM observations {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                          (EVENTS_PER_PAGE + 1, (page - 1) * EVENTS_PER_PAGE)).fetchall()
        events = [dict(row, values=json.loads(row["features"])) for row in rows[:EVENTS_PER_PAGE]]
        return events, len(rows) > EVENTS_PER_PAGE

    def observation_page(self, pending, page):
        # Keep counts and rows consistent if another reviewer clears the last page.
        with self.db() as db:
            state = self._status(db)
            count = state["pending" if pending else "total"]
            last = max(1, (count + EVENTS_PER_PAGE - 1) // EVENTS_PER_PAGE)
            page = min(max(1, page), last)
            events, more = self._events(db, pending, page)
            return state, events, page, more

    def for_capture(self, filename):
        with self.db() as db:
            return db.execute("SELECT * FROM observations WHERE reference=?", (filename,)).fetchone()

    def page_for(self, event_id):
        with self.db() as db:
            newer = db.execute("SELECT count(*) FROM observations WHERE id>?", (event_id,)).fetchone()[0]
            return 1 + newer // EVENTS_PER_PAGE

    @staticmethod
    def _record(db, stream, interface, reference, now, packets, size, seconds, hits=0):
        if packets <= 0 or seconds <= 0:
            return
        sample = [packets / seconds, size / 1024 / seconds, size / packets]
        history = db.execute("""SELECT * FROM observations WHERE stream=? AND interface=?
                                ORDER BY id DESC LIMIT 720""", (stream, interface))
        verdict, reason, accepted = classify(sample, history, hits)
        db.execute("""INSERT OR IGNORE INTO observations
            (stream, interface, reference, created, features, verdict, reason, accepted)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (stream, interface, reference, now, json.dumps(sample), verdict, reason, accepted))
        db.execute("""DELETE FROM observations WHERE stream=? AND interface=? AND id <= (
            SELECT id FROM observations WHERE stream=? AND interface=?
            ORDER BY id DESC LIMIT 1 OFFSET 720)""", (stream, interface, stream, interface))

    def capture(self, filename, interface, duration, report):
        with self.db() as db:
            if db.execute("SELECT enabled FROM settings").fetchone()[0] and not report["untimed"]:
                self._record(db, "Capture", interface, filename, time.time(),
                             report["packets"], report["bytes"], duration, report["rule_count"])

    def tick(self, read_counters, now=None):
        """Claim a due hour transactionally so restarts and duplicate workers are safe."""
        now = time.time() if now is None else now
        with self.db() as db:
            state = db.execute("SELECT * FROM settings").fetchone()
            if not state["enabled"]:
                return
            start = state["started"]
            elapsed = now - start if start is not None else None
            if elapsed is not None and 0 <= elapsed < HOUR:
                return
            counters = read_counters()
            if elapsed is not None and HOUR <= elapsed <= HOUR + 300:
                previous = json.loads(state["counters"])
                for iface, current in counters.items():
                    if iface not in previous:
                        continue
                    delta = [n - old for n, old in zip(current, previous[iface])]
                    if min(delta) < 0:  # a counter reset or adapter replacement
                        continue
                    self._record(db, "Hourly", iface, None, now, delta[0] + delta[1],
                                 delta[2] + delta[3], elapsed)
                db.execute("UPDATE settings SET checked=?", (now,))
            db.execute("UPDATE settings SET started=?, counters=?, error=NULL",
                       (now, json.dumps(counters)))


def local_counters():
    import psutil
    return {name: [item.packets_recv, item.packets_sent, item.bytes_recv, item.bytes_sent]
            for name, item in psutil.net_io_counters(pernic=True, nowrap=False).items()}


def hourly_worker(memory, stop, logger):
    while not stop.is_set():
        try:
            memory.tick(local_counters)
        except Exception:
            logger.exception("Hourly traffic review failed")
            try:
                with memory.db() as db:
                    db.execute("UPDATE settings SET error='Hourly review unavailable. Retrying in one minute.'")
            except (OSError, sqlite3.Error):
                # The database directory itself may be unavailable. Keep retrying.
                logger.exception("Could not record worker status")
        stop.wait(60)
