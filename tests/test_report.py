"""Test report rendering."""
import json

from pg_incident_toolkit.detectors import Finding
from pg_incident_toolkit.report import to_markdown, to_json


def test_markdown_groups_by_severity():
    findings = [
        Finding(severity="critical", detector="long_queries",
                summary="pid 1 stuck", detail={"pid": 1, "duration_sec": 900}),
        Finding(severity="warning", detector="lock_waits",
                summary="pid 2 waiting", detail={"blocked_pid": 2}),
    ]
    md = to_markdown(findings, db_label="db-prod")
    assert "## CRITICAL" in md
    assert "## WARNING" in md
    assert "long_queries" in md
    assert "lock_waits" in md
    assert "db-prod" in md


def test_json_serializes_findings():
    findings = [
        Finding(severity="critical", detector="d", summary="s", detail={"k": "v"}),
    ]
    js = to_json(findings)
    parsed = json.loads(js)
    assert parsed[0]["severity"] == "critical"
    assert parsed[0]["detector"] == "d"
    assert parsed[0]["detail"]["k"] == "v"


def test_markdown_handles_empty():
    md = to_markdown([], db_label="empty-db")
    assert "0 critical" in md
    assert "0 warning" in md
