"""Read-only Postgres incident detectors.

Each detector takes a DB-API connection (psycopg-style) and returns
a list of Finding records. Detectors NEVER mutate — they query
pg_stat_* and pg_locks and report.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any


@dataclass
class Finding:
    severity: str          # critical | warning | info
    detector: str
    summary: str
    detail: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Long-running active queries — usually a sign of missing index or
# runaway report query. Returns one finding per query above threshold.
# ---------------------------------------------------------------------------
SQL_LONG_QUERIES = """
SELECT
  pid,
  usename,
  application_name,
  client_addr::text AS client_addr,
  state,
  EXTRACT(EPOCH FROM (now() - query_start))::int AS duration_sec,
  wait_event_type,
  wait_event,
  query
FROM pg_stat_activity
WHERE state = 'active'
  AND backend_type = 'client backend'
  AND now() - query_start > make_interval(secs => %s)
ORDER BY duration_sec DESC
LIMIT 50;
"""


def detect_long_queries(conn, min_sec: int = 300) -> list[Finding]:
    """Active queries running longer than min_sec seconds."""
    out: list[Finding] = []
    with conn.cursor() as cur:
        cur.execute(SQL_LONG_QUERIES, (min_sec,))
        for row in cur.fetchall():
            pid, user, app, client, state, dur, wet, we, query = row
            sev = "critical" if dur > min_sec * 2 else "warning"
            out.append(Finding(
                severity=sev,
                detector="long_queries",
                summary=f"pid {pid} running {dur}s — {(query or '')[:80]}...",
                detail={
                    "pid": pid, "user": user, "application": app,
                    "client_addr": client, "state": state,
                    "duration_sec": dur,
                    "wait_event": f"{wet}/{we}" if wet else None,
                    "query": query,
                },
            ))
    return out


# ---------------------------------------------------------------------------
# Lock waits — sessions blocked by another session for > threshold
# ---------------------------------------------------------------------------
SQL_LOCK_WAITS = """
SELECT
  blocked.pid AS blocked_pid,
  blocked.usename AS blocked_user,
  blocked.query AS blocked_query,
  EXTRACT(EPOCH FROM (now() - blocked.query_start))::int AS blocked_sec,
  blocking.pid AS blocking_pid,
  blocking.usename AS blocking_user,
  blocking.query AS blocking_query,
  blocking.state AS blocking_state
FROM pg_stat_activity AS blocked
JOIN pg_stat_activity AS blocking
  ON blocking.pid = ANY(pg_blocking_pids(blocked.pid))
WHERE pg_blocking_pids(blocked.pid)::text != '{}'
  AND now() - blocked.query_start > make_interval(secs => %s)
LIMIT 50;
"""


def detect_lock_waits(conn, min_sec: int = 30) -> list[Finding]:
    """Sessions waiting on locks > min_sec, with the blocker."""
    out: list[Finding] = []
    with conn.cursor() as cur:
        cur.execute(SQL_LOCK_WAITS, (min_sec,))
        for row in cur.fetchall():
            (b_pid, b_user, b_q, b_sec,
             holder_pid, holder_user, holder_q, holder_state) = row
            out.append(Finding(
                severity="critical" if b_sec > min_sec * 2 else "warning",
                detector="lock_waits",
                summary=f"pid {b_pid} blocked {b_sec}s by pid {holder_pid}",
                detail={
                    "blocked_pid": b_pid, "blocked_user": b_user,
                    "blocked_query": b_q, "blocked_sec": b_sec,
                    "blocking_pid": holder_pid,
                    "blocking_user": holder_user,
                    "blocking_query": holder_q,
                    "blocking_state": holder_state,
                },
            ))
    return out


# ---------------------------------------------------------------------------
# Replication lag — standby replicas behind primary
# ---------------------------------------------------------------------------
SQL_REPLICATION_LAG = """
SELECT
  application_name,
  client_addr::text AS client_addr,
  state,
  sync_state,
  EXTRACT(EPOCH FROM (write_lag))::int AS write_lag_sec,
  EXTRACT(EPOCH FROM (flush_lag))::int AS flush_lag_sec,
  EXTRACT(EPOCH FROM (replay_lag))::int AS replay_lag_sec,
  pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) AS replay_lsn_diff_bytes
FROM pg_stat_replication
ORDER BY replay_lag_sec DESC NULLS LAST;
"""


def detect_replication_lag(conn, max_lag_sec: int = 60) -> list[Finding]:
    """Standby replicas with replay_lag > threshold."""
    out: list[Finding] = []
    try:
        with conn.cursor() as cur:
            cur.execute(SQL_REPLICATION_LAG)
            for row in cur.fetchall():
                (app, addr, state, sync, w_lag, f_lag, r_lag, lsn_diff) = row
                lag = r_lag or 0
                if lag <= max_lag_sec:
                    continue
                sev = "critical" if lag > max_lag_sec * 5 else "warning"
                out.append(Finding(
                    severity=sev,
                    detector="replication_lag",
                    summary=f"standby '{app}' replay_lag {lag}s ({sync})",
                    detail={
                        "application": app, "client_addr": addr,
                        "state": state, "sync_state": sync,
                        "write_lag_sec": w_lag,
                        "flush_lag_sec": f_lag,
                        "replay_lag_sec": r_lag,
                        "replay_lsn_diff_bytes": lsn_diff,
                    },
                ))
    except Exception as e:
        # Some managed services (Aurora) don't expose this view to non-admins
        out.append(Finding(
            severity="info",
            detector="replication_lag",
            summary="pg_stat_replication not accessible",
            detail={"error": str(e)},
        ))
    return out


# ---------------------------------------------------------------------------
# Idle in transaction — sessions stuck holding xid (vacuum can't reclaim)
# ---------------------------------------------------------------------------
SQL_IDLE_IN_XACT = """
SELECT
  pid, usename, application_name,
  EXTRACT(EPOCH FROM (now() - state_change))::int AS idle_sec,
  backend_xmin, query
FROM pg_stat_activity
WHERE state = 'idle in transaction'
  AND now() - state_change > make_interval(secs => %s)
ORDER BY idle_sec DESC LIMIT 50;
"""


def detect_idle_in_transaction(conn, min_sec: int = 60) -> list[Finding]:
    out: list[Finding] = []
    with conn.cursor() as cur:
        cur.execute(SQL_IDLE_IN_XACT, (min_sec,))
        for row in cur.fetchall():
            pid, user, app, idle, xmin, q = row
            sev = "critical" if idle > min_sec * 5 else "warning"
            out.append(Finding(
                severity=sev,
                detector="idle_in_transaction",
                summary=f"pid {pid} idle in xact {idle}s — holds xid",
                detail={
                    "pid": pid, "user": user, "application": app,
                    "idle_sec": idle, "backend_xmin": str(xmin),
                    "last_query": q,
                },
            ))
    return out


# ---------------------------------------------------------------------------
# Connection saturation — close to max_connections
# ---------------------------------------------------------------------------
SQL_CONN_COUNT = """
SELECT
  setting::int AS max_connections
FROM pg_settings WHERE name = 'max_connections';
"""

SQL_CONN_BY_DB = """
SELECT datname, count(*)::int AS conns
FROM pg_stat_activity
WHERE datname IS NOT NULL
GROUP BY datname ORDER BY conns DESC;
"""


def detect_connection_saturation(conn, warn_pct: float = 0.7,
                                  crit_pct: float = 0.9) -> list[Finding]:
    out: list[Finding] = []
    with conn.cursor() as cur:
        cur.execute(SQL_CONN_COUNT)
        max_conn = cur.fetchone()[0]
        cur.execute(SQL_CONN_BY_DB)
        rows = cur.fetchall()
        total = sum(r[1] for r in rows)
        pct = total / max_conn if max_conn else 0
        if pct >= crit_pct:
            sev = "critical"
        elif pct >= warn_pct:
            sev = "warning"
        else:
            return []
        out.append(Finding(
            severity=sev,
            detector="connection_saturation",
            summary=f"{total}/{max_conn} connections used ({pct*100:.0f}%)",
            detail={
                "max_connections": max_conn,
                "total_connections": total,
                "by_database": {r[0]: r[1] for r in rows},
            },
        ))
    return out


# ---------------------------------------------------------------------------
# All-in-one runner
# ---------------------------------------------------------------------------
def run_all(conn, *,
            long_query_min_sec: int = 300,
            lock_wait_min_sec: int = 30,
            replication_max_lag_sec: int = 60,
            idle_in_xact_min_sec: int = 60) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(detect_long_queries(conn, long_query_min_sec))
    findings.extend(detect_lock_waits(conn, lock_wait_min_sec))
    findings.extend(detect_replication_lag(conn, replication_max_lag_sec))
    findings.extend(detect_idle_in_transaction(conn, idle_in_xact_min_sec))
    findings.extend(detect_connection_saturation(conn))
    return findings
