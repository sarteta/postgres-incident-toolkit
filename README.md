# postgres-incident-toolkit

[![tests](https://github.com/sarteta/postgres-incident-toolkit/actions/workflows/tests.yml/badge.svg)](https://github.com/sarteta/postgres-incident-toolkit/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) ![Python](https://img.shields.io/badge/python-3.10%2B-blue)

CLI for production Postgres incident response. When something is on
fire at 3am -- replication lagging, queries piling up, locks
deadlocked, bloat eating disk -- this tool gives you a structured
report in 30 seconds instead of 30 minutes of `psql` typing.

Read-only by construction. No `DROP`, `KILL`, `VACUUM` from this
tool. It tells you what's wrong; you decide what to do.

```mermaid
flowchart LR
    DBA([DBA / oncall]) -- pgincident scan --> T[postgres-incident-toolkit]
    T -- read-only SQL --> DB[(Postgres prod)]
    DB --> T
    T --> M[Markdown runbook]
    T --> J[JSON for AI agents]
    M --> DBA
    J --> Claude([Claude / MCP])
```

## What it detects

| Detector | What it surfaces |
|---|---|
| `long_queries` | Active queries running > N minutes (default 5) |
| `lock_waits` | Sessions waiting on locks > N seconds + the holder |
| `replication_lag` | Standby replicas with lag > N seconds + last WAL replay |
| `bloat_top_tables` | Top tables by estimated bloat % (no pgstattuple required) |
| `idle_in_transaction` | Sessions stuck in `idle in transaction` consuming xid |
| `connection_saturation` | Per-database connection counts vs `max_connections` |
| `unused_indexes` | Indexes with 0 scans since last stats reset |

## Install

```bash
pip install postgres-incident-toolkit
# or from source:
pip install git+https://github.com/sarteta/postgres-incident-toolkit
```

## Use during an incident

```bash
# Scan all detectors, write Markdown + JSON
pgincident scan \
  --dsn "postgresql://oncall:***@db-prod.internal:5432/app" \
  --out-md /tmp/incident-2026-05-06.md \
  --out-json /tmp/incident-2026-05-06.json \
  --long-query-min 5 \
  --lock-wait-sec 30
```

Output excerpt:

```markdown
# Postgres incident report -- 2026-05-06 14:32 UTC

- DB: db-prod (PostgreSQL 16.4)
- Detectors run: 7
- Findings: 3 critical · 4 warning · 0 info

## CRITICAL -- Replication lag (standby-1)
- Lag: 487 seconds (threshold: 60)
- Last WAL replay: 2026-05-06 14:24 UTC
- Standby last seen: 2026-05-06 14:32 UTC
- Likely root cause: long-running query on primary blocking WAL replay
- See finding `long_queries` below -- query running 12 min on `app_db`.

## CRITICAL -- Long query
- pid: 187234
- duration: 12 min
- query: SELECT * FROM events WHERE ts > $1 ORDER BY ts; (no index)
- application: reporting-cron
- backend_xmin held: yes
```

## Pair with mcp-postgres-doctor

This repo is the **CLI**. Its sibling
[mcp-postgres-doctor](https://github.com/sarteta/mcp-postgres-doctor)
exposes the same scanners as MCP tools so an AI agent (Claude,
Cursor) can run them mid-conversation:

```
> Hey, db-prod is alarming. Anything obvious?

[claude calls long_queries + replication_lag + lock_waits]

Yes -- replication lag at 487s on standby-1.
Root cause: a 12-minute query on the primary holding xmin.
Query: SELECT * FROM events WHERE ts > $1 ORDER BY ts;
Recommend: kill pid 187234, then add an index on events(ts).
```

## Safety

| Concern | How this tool handles it |
|---|---|
| Will this tool kill anything? | No. Tools start with `list_*` / `top_*` / `summarize_*`. There is no `kill_pid_tool`. By design. |
| Will it lock anything? | No. All queries hit `pg_stat_*` views and `pg_class` -- no user tables, no shared locks. |
| What permissions does the role need? | `pg_monitor` is enough. Or grant SELECT on `pg_stat_activity`, `pg_stat_replication`, `pg_locks`, `pg_class`, `pg_index`, `pg_stat_user_indexes`. |
| Does it work on managed Postgres? | Yes -- RDS, Aurora, Cloud SQL. Some bloat estimates are approximate without `pgstattuple` (extension). |

## Related

- [`postgres-production-playbook`](https://github.com/sarteta/postgres-production-playbook) -- diagnostic SQL queries indexed by symptom
- [`mcp-postgres-doctor`](https://github.com/sarteta/mcp-postgres-doctor) -- the same detectors as MCP tools for AI agents

## License

MIT (c) 2026 Santiago Arteta
