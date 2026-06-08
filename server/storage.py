"""Thread-safe SQLite storage for callbacks."""
import sqlite3
import threading
import time
import json
from datetime import datetime


class Storage:
    def __init__(self, db_path: str, max_hits: int = 1000):
        self.db_path = db_path
        self.max_hits = max_hits
        self._lock = threading.Lock()
        # check_same_thread=False because HTTP + DNS threads share it;
        # the lock serialises all writes.
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self):
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS hits (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts          REAL    NOT NULL,
                    iso         TEXT    NOT NULL,
                    proto       TEXT    NOT NULL,   -- DNS | HTTP | DTD
                    source_ip   TEXT    NOT NULL,
                    probe_id    TEXT,
                    query_name  TEXT,               -- DNS qname / HTTP path
                    method      TEXT,
                    exfil       TEXT,               -- decoded data, if any
                    raw         TEXT    NOT NULL,    -- full raw request dump
                    meta        TEXT                -- JSON: headers etc.
                )
                """
            )
            self._conn.commit()

    def add(self, *, proto, source_ip, probe_id=None, query_name=None,
            method=None, exfil=None, raw="", meta=None):
        now = time.time()
        iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            self._conn.execute(
                """INSERT INTO hits
                   (ts, iso, proto, source_ip, probe_id, query_name,
                    method, exfil, raw, meta)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (now, iso, proto, source_ip, probe_id, query_name,
                 method, exfil, raw, json.dumps(meta or {})),
            )
            # prune
            self._conn.execute(
                """DELETE FROM hits WHERE id NOT IN
                   (SELECT id FROM hits ORDER BY id DESC LIMIT ?)""",
                (self.max_hits,),
            )
            self._conn.commit()

    def list(self, limit=500):
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM hits ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get(self, hit_id):
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM hits WHERE id = ?", (hit_id,)
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def stats(self):
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM hits").fetchone()[0]
            dns = self._conn.execute(
                "SELECT COUNT(*) FROM hits WHERE proto='DNS'").fetchone()[0]
            http = self._conn.execute(
                "SELECT COUNT(*) FROM hits WHERE proto='HTTP'").fetchone()[0]
            dtd = self._conn.execute(
                "SELECT COUNT(*) FROM hits WHERE proto='DTD'").fetchone()[0]
            probes = self._conn.execute(
                "SELECT COUNT(DISTINCT probe_id) FROM hits "
                "WHERE probe_id IS NOT NULL AND probe_id != ''").fetchone()[0]
        return {"total": total, "dns": dns, "http": http,
                "dtd": dtd, "probes": probes}

    def clear(self):
        with self._lock:
            self._conn.execute("DELETE FROM hits")
            self._conn.commit()

    @staticmethod
    def _row_to_dict(row):
        d = dict(row)
        try:
            d["meta"] = json.loads(d.get("meta") or "{}")
        except (json.JSONDecodeError, TypeError):
            d["meta"] = {}
        return d
