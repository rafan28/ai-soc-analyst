import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

DEFAULT_DB_PATH = Path(__file__).resolve().parents[2] / "data" / "soc_history.db"
VALID_STATUSES = {"open", "investigating", "resolved", "false_positive"}


def get_db_path() -> Path:
    env_path = os.getenv("SOC_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


@contextmanager
def _connect():
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    """Create the analysis_runs table if it does not already exist."""
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_runs (
                id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                created_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                notes TEXT NOT NULL DEFAULT '',
                total_threats INTEGER NOT NULL DEFAULT 0,
                ml_anomalies_count INTEGER NOT NULL DEFAULT 0,
                incidents_count INTEGER NOT NULL DEFAULT 0,
                max_risk_score INTEGER NOT NULL DEFAULT 0,
                report_source TEXT NOT NULL DEFAULT 'deterministic_fallback',
                payload_json TEXT NOT NULL
            )
            """
        )


def save_analysis_run(response_dict: Dict) -> str:
    """Persist a completed AnalyzeResponse dictionary and return its generated run_id."""
    init_db()
    run_id = f"RUN-{uuid.uuid4().hex[:8].upper()}"
    created_at = datetime.now(timezone.utc).isoformat()
    summary = response_dict.get("summary") or {}

    stored_payload = {**response_dict, "run_id": run_id}
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO analysis_runs (
                id, filename, created_at, status, notes,
                total_threats, ml_anomalies_count, incidents_count,
                max_risk_score, report_source, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                response_dict.get("filename", "uploaded.log"),
                created_at,
                "open",
                "",
                int(summary.get("total_threats", 0)),
                int(summary.get("ml_anomalies_count", 0)),
                int(summary.get("incidents_count", 0)),
                int(summary.get("max_risk_score", 0)),
                str(response_dict.get("report_source", "deterministic_fallback")),
                json.dumps(stored_payload),
            ),
        )
    return run_id


def list_analysis_runs(limit: int = 50) -> List[Dict]:
    """Return lightweight summaries of recent analysis runs (newest first)."""
    init_db()
    safe_limit = max(1, min(limit, 200))
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT id, filename, created_at, status, notes,
                   total_threats, ml_anomalies_count, incidents_count,
                   max_risk_score, report_source
            FROM analysis_runs
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_analysis_run(run_id: str) -> Optional[Dict]:
    """Fetch a single saved analysis run including its full payload."""
    init_db()
    with _connect() as conn:
        row = conn.execute(
            """
            SELECT id, filename, created_at, status, notes,
                   total_threats, ml_anomalies_count, incidents_count,
                   max_risk_score, report_source, payload_json
            FROM analysis_runs
            WHERE id = ?
            """,
            (run_id,),
        ).fetchone()
    if not row:
        return None
    record = dict(row)
    record["payload"] = json.loads(record.pop("payload_json"))
    return record


def update_analysis_triage(
    run_id: str,
    status: Optional[str] = None,
    notes: Optional[str] = None,
) -> Optional[Dict]:
    """Update analyst triage status and/or notes for a saved run."""
    init_db()
    with _connect() as conn:
        existing = conn.execute(
            "SELECT id, status, notes FROM analysis_runs WHERE id = ?",
            (run_id,),
        ).fetchone()
        if not existing:
            return None

        new_status = status if status is not None else existing["status"]
        new_notes = notes if notes is not None else existing["notes"]
        if new_status not in VALID_STATUSES:
            raise ValueError(f"Invalid status '{new_status}'.")

        conn.execute(
            "UPDATE analysis_runs SET status = ?, notes = ? WHERE id = ?",
            (new_status, new_notes, run_id),
        )
    return get_analysis_run(run_id)


def delete_analysis_run(run_id: str) -> bool:
    """Delete a saved analysis run. Returns True if a row was deleted."""
    init_db()
    with _connect() as conn:
        cur = conn.execute("DELETE FROM analysis_runs WHERE id = ?", (run_id,))
        return cur.rowcount > 0
