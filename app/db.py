import json
import aiosqlite
from contextlib import asynccontextmanager
from typing import List, Optional, Dict, Any
from app.config import settings
from app.engine.models import AnalysisReport

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS analyses (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    sender TEXT,
    subject TEXT,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    findings_count INTEGER NOT NULL,
    summary TEXT,
    full_report_json TEXT NOT NULL
);
"""

@asynccontextmanager
async def get_db():
    async with aiosqlite.connect(settings.DATABASE_PATH) as db:
        await db.execute(CREATE_TABLE_SQL)
        await db.commit()
        yield db

async def init_db():
    async with get_db() as db:
        pass

async def save_analysis(report: AnalysisReport) -> None:
    async with get_db() as db:
        await db.execute(
            """
            INSERT OR REPLACE INTO analyses (
                id, created_at, sender, subject, risk_score, risk_level, findings_count, summary, full_report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report.id,
                report.created_at,
                report.email.sender_email or report.email.sender_raw or "Unknown Sender",
                report.email.subject or "(No Subject)",
                report.risk.score,
                report.risk.level.value,
                len(report.findings),
                report.ai_assessment.summary,
                report.model_dump_json()
            )
        )
        await db.commit()

async def get_recent_analyses(limit: int = 50) -> List[Dict[str, Any]]:
    async with get_db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            """
            SELECT id, created_at, sender, subject, risk_score, risk_level, findings_count, summary
            FROM analyses
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,)
        ) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]

async def get_analysis_by_id(report_id: str) -> Optional[AnalysisReport]:
    async with get_db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT full_report_json FROM analyses WHERE id = ?",
            (report_id,)
        ) as cursor:
            row = await cursor.fetchone()
            if row:
                data = json.loads(row["full_report_json"])
                return AnalysisReport.model_validate(data)
            return None

async def delete_analysis(report_id: str) -> bool:
    async with get_db() as db:
        cur = await db.execute("DELETE FROM analyses WHERE id = ?", (report_id,))
        await db.commit()
        return cur.rowcount > 0

async def clear_history() -> int:
    async with get_db() as db:
        cur = await db.execute("DELETE FROM analyses")
        await db.commit()
        return cur.rowcount
