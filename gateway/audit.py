"""Metadata-only UTC audit records, parameterized DB operations."""
from datetime import datetime, timezone
import sqlite3
import threading

DDL = """CREATE TABLE IF NOT EXISTS audit_events (
    request_id TEXT PRIMARY KEY, created_at TEXT NOT NULL,
    principal TEXT NOT NULL, action TEXT NOT NULL, decision TEXT NOT NULL,
    reason TEXT NOT NULL, status INTEGER NOT NULL, latency_ms INTEGER NOT NULL,
    pii_count INTEGER NOT NULL, input_chars INTEGER NOT NULL
)"""
COLS = "request_id,created_at,principal,action,decision,reason,status,latency_ms,pii_count,input_chars"

class AuditStore:
    def __init__(self, url, postgres=False):
        self.url=url
        self.postgres=postgres
        self.lock=threading.RLock()
        self.sqlite=None
        if postgres:
            with self._connect() as conn:
                conn.execute(DDL)
                conn.execute("CREATE INDEX IF NOT EXISTS audit_created_idx ON audit_events(created_at)")
        else:
            self.sqlite=sqlite3.connect(url,check_same_thread=False)
            self.sqlite.row_factory=sqlite3.Row
            self.sqlite.execute(DDL)
            self.sqlite.commit()

    def _connect(self):
        import psycopg
        from psycopg.rows import dict_row
        return psycopg.connect(self.url,connect_timeout=3,row_factory=dict_row)

    def write(self, request_id, principal, action, decision, reason, status, latency_ms, pii_count=0,input_chars=0):
        args=(request_id,datetime.now(timezone.utc).isoformat(),principal,action,decision,reason,status,latency_ms,pii_count,input_chars)
        mark="%s" if self.postgres else "?"
        sql=f"INSERT INTO audit_events ({COLS}) VALUES ({','.join([mark]*10)})"
        if self.postgres:
            with self._connect() as conn:
                conn.execute(sql,args)
        else:
            with self.lock:
                self.sqlite.execute(sql,args)
                self.sqlite.commit()

    def recent(self, limit):
        sql="SELECT "+COLS+" FROM audit_events ORDER BY created_at DESC LIMIT "+("%s" if self.postgres else "?")
        if self.postgres:
            with self._connect() as conn:
                return list(conn.execute(sql,(limit,)).fetchall())
        with self.lock:
            return [dict(row) for row in self.sqlite.execute(sql,(limit,)).fetchall()]

    def ping(self):
        if self.postgres:
            with self._connect() as conn:
                return bool(conn.execute("SELECT 1 AS ok").fetchone())
        with self.lock:
            return bool(self.sqlite.execute("SELECT 1").fetchone())

    def close(self):
        if self.sqlite:
            self.sqlite.close()
