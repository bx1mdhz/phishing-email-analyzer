#!/usr/bin/env python3
"""Tiny SQLite store for analysis history (optional — the tool works without it)."""
import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "phishing.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS analyses (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               subject TEXT, sender TEXT, sender_domain TEXT,
               risk_score INTEGER, verdict TEXT,
               created_at TEXT, result_json TEXT)"""
    )
    conn.commit()
    return conn


def save_analysis(result, path=None):
    conn = get_db(path)
    cur = conn.execute(
        "INSERT INTO analyses (subject, sender, sender_domain, risk_score,"
        " verdict, created_at, result_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (result.subject, result.sender, result.sender_domain,
         result.risk_score, result.verdict, result.created_at,
         json.dumps(result.to_dict())),
    )
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def list_analyses(limit=20, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT id, subject, sender, risk_score, verdict, created_at"
        " FROM analyses ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [
        {"id": r[0], "subject": r[1], "sender": r[2], "risk_score": r[3],
         "verdict": r[4], "created_at": r[5]} for r in rows
    ]


def get_analysis(analysis_id, path=None):
    conn = get_db(path)
    row = conn.execute(
        "SELECT result_json FROM analyses WHERE id = ?", (analysis_id,)
    ).fetchone()
    conn.close()
    if not row:
        return None
    return json.loads(row[0])
