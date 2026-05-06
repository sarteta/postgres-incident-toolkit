"""pgincident scan CLI."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .detectors import run_all
from .report import to_markdown, to_json


def _connect(dsn: str):
    try:
        import psycopg
    except ImportError:
        raise SystemExit("psycopg is required. `pip install 'psycopg[binary]'`")
    return psycopg.connect(dsn, autocommit=True)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pgincident",
                                description="Postgres incident report.")
    sub = p.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="Run all detectors and emit a report.")
    scan.add_argument("--dsn", required=True,
                      help="postgresql://user:pass@host:port/db")
    scan.add_argument("--out-md", type=Path, default=None,
                      help="Write Markdown report here (default: stdout)")
    scan.add_argument("--out-json", type=Path, default=None,
                      help="Also write JSON to this path")
    scan.add_argument("--long-query-min", type=int, default=300,
                      help="Long-query threshold in seconds (default 300 = 5 min)")
    scan.add_argument("--lock-wait-sec", type=int, default=30,
                      help="Lock wait threshold in seconds (default 30)")
    scan.add_argument("--repl-lag-sec", type=int, default=60,
                      help="Replication lag threshold in seconds (default 60)")
    scan.add_argument("--idle-in-xact-sec", type=int, default=60,
                      help="Idle-in-transaction threshold (default 60)")
    scan.add_argument("--db-label", default=None,
                      help="Label to show in the Markdown header")

    args = p.parse_args(argv)

    if args.cmd == "scan":
        with _connect(args.dsn) as conn:
            findings = run_all(
                conn,
                long_query_min_sec=args.long_query_min,
                lock_wait_min_sec=args.lock_wait_sec,
                replication_max_lag_sec=args.repl_lag_sec,
                idle_in_xact_min_sec=args.idle_in_xact_sec,
            )
        label = args.db_label or _redact_dsn(args.dsn)
        md = to_markdown(findings, db_label=label)
        if args.out_md:
            args.out_md.parent.mkdir(parents=True, exist_ok=True)
            args.out_md.write_text(md, encoding="utf-8")
            print(f"wrote {args.out_md}", file=sys.stderr)
        else:
            print(md)
        if args.out_json:
            args.out_json.parent.mkdir(parents=True, exist_ok=True)
            args.out_json.write_text(to_json(findings), encoding="utf-8")
            print(f"wrote {args.out_json}", file=sys.stderr)

        crits = [f for f in findings if f.severity == "critical"]
        return 0 if not crits else 2

    return 1


def _redact_dsn(dsn: str) -> str:
    import re
    return re.sub(r"(postgresql://[^:]+:)[^@]+@", r"\1***@", dsn)


if __name__ == "__main__":
    raise SystemExit(main())
