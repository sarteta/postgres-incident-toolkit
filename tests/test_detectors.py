"""Test detectors against fakes — no live database required."""
from pg_incident_toolkit.detectors import (
    Finding,
    detect_long_queries,
    detect_lock_waits,
    detect_replication_lag,
    detect_idle_in_transaction,
    detect_connection_saturation,
    run_all,
)


class FakeCursor:
    """Minimal DB-API cursor stub used to feed detectors fixed rows."""

    def __init__(self, rows_by_sql: dict):
        self.rows_by_sql = rows_by_sql
        self._rows: list = []

    def execute(self, sql: str, params=None):
        # Pick rows for the matching detector — simple substring match
        for key, rows in self.rows_by_sql.items():
            if key in sql:
                self._rows = list(rows)
                return
        self._rows = []

    def fetchall(self):
        return self._rows

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def __enter__(self): return self
    def __exit__(self, *a): pass


class FakeConn:
    def __init__(self, rows_by_sql): self._r = rows_by_sql
    def cursor(self): return FakeCursor(self._r)


def test_long_queries_emits_critical_above_2x_threshold():
    conn = FakeConn({
        "FROM pg_stat_activity\nWHERE state = 'active'": [
            (123, "app", "reporting", "10.0.0.1", "active",
             900, "Lock", "transactionid",
             "SELECT * FROM huge_table WHERE x = $1"),
        ],
    })
    out = detect_long_queries(conn, min_sec=300)
    assert len(out) == 1
    f = out[0]
    assert f.detector == "long_queries"
    assert f.severity == "critical"  # 900 > 600 (2x of 300)
    assert f.detail["pid"] == 123
    assert f.detail["duration_sec"] == 900


def test_long_queries_warning_below_2x_threshold():
    conn = FakeConn({
        "FROM pg_stat_activity\nWHERE state = 'active'": [
            (123, "app", "rep", "10.0.0.1", "active", 350,
             None, None, "SELECT 1"),
        ],
    })
    out = detect_long_queries(conn, min_sec=300)
    assert out[0].severity == "warning"


def test_lock_waits_emits_finding_with_blocker():
    conn = FakeConn({
        "FROM pg_stat_activity AS blocked": [
            (200, "app", "UPDATE...", 90,
             100, "long_writer", "BEGIN; UPDATE accounts SET balance...",
             "idle in transaction"),
        ],
    })
    out = detect_lock_waits(conn, min_sec=30)
    assert len(out) == 1
    assert out[0].detail["blocked_pid"] == 200
    assert out[0].detail["blocking_pid"] == 100
    assert out[0].severity == "critical"  # 60 > 30*2


def test_replication_lag_critical_above_5x():
    conn = FakeConn({
        "FROM pg_stat_replication": [
            ("standby-1", "10.0.0.50", "streaming", "async",
             100, 120, 487, 50_000_000),
        ],
    })
    out = detect_replication_lag(conn, max_lag_sec=60)
    assert len(out) == 1
    assert out[0].severity == "critical"
    assert out[0].detail["replay_lag_sec"] == 487


def test_replication_lag_skipped_below_threshold():
    conn = FakeConn({
        "FROM pg_stat_replication": [
            ("standby-1", "10.0.0.50", "streaming", "async",
             1, 1, 5, 1024),
        ],
    })
    out = detect_replication_lag(conn, max_lag_sec=60)
    assert out == []


def test_idle_in_transaction_emits_critical_above_5x():
    conn = FakeConn({
        "WHERE state = 'idle in transaction'": [
            (300, "app", "worker", 600, 12345, "BEGIN; SELECT 1;"),
        ],
    })
    out = detect_idle_in_transaction(conn, min_sec=60)
    assert out[0].severity == "critical"
    assert out[0].detail["pid"] == 300


def test_connection_saturation_critical_at_90pct():
    conn = FakeConn({
        "name = 'max_connections'": [(100,)],
        "GROUP BY datname": [("app", 90)],
    })
    out = detect_connection_saturation(conn, warn_pct=0.7, crit_pct=0.9)
    assert len(out) == 1
    assert out[0].severity == "critical"
    assert out[0].detail["total_connections"] == 90


def test_connection_saturation_no_finding_below_warn():
    conn = FakeConn({
        "name = 'max_connections'": [(100,)],
        "GROUP BY datname": [("app", 30)],
    })
    out = detect_connection_saturation(conn)
    assert out == []


def test_run_all_aggregates_all_detectors():
    conn = FakeConn({
        "FROM pg_stat_activity\nWHERE state = 'active'": [
            (1, "u", "a", "1.1.1.1", "active", 400, None, None, "SELECT 1"),
        ],
        "FROM pg_stat_activity AS blocked": [],
        "FROM pg_stat_replication": [],
        "WHERE state = 'idle in transaction'": [],
        "name = 'max_connections'": [(100,)],
        "GROUP BY datname": [("app", 5)],
    })
    out = run_all(conn)
    # Expect at least the long_queries finding
    types = {f.detector for f in out}
    assert "long_queries" in types
