"""
logger.py - Audit Logging System for Data Lakehouse
Captures every data access event with role, table, columns, and timestamp.
"""

import os
import json
from datetime import datetime

LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "audit_log.txt")


def _ensure_log_dir():
    """Create logs directory if it does not exist."""
    os.makedirs(LOG_DIR, exist_ok=True)


def log_access(role: str, table: str, action: str, status: str,
               columns: list = None, row_count: int = None,
               details: str = ""):
    """
    Write a structured audit log entry.

    Args:
        role      : The IAM role performing the action (e.g. 'admin').
        table     : The table being accessed (e.g. 'employees').
        action    : The operation attempted (e.g. 'READ', 'DENIED').
        status    : 'SUCCESS' or 'DENIED'.
        columns   : List of columns returned (optional).
        row_count : Number of rows returned (optional).
        details   : Any additional notes/messages (optional).
    """
    _ensure_log_dir()

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cols_str = ", ".join(columns) if columns else "N/A"
    rows_str = str(row_count) if row_count is not None else "N/A"

    log_entry = (
        f"[{timestamp}] | ROLE: {role:<10} | TABLE: {table:<12} | "
        f"ACTION: {action:<8} | STATUS: {status:<8} | "
        f"COLUMNS: [{cols_str}] | ROWS: {rows_str}"
    )

    if details:
        log_entry += f" | DETAILS: {details}"

    log_entry += "\n"

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(log_entry)


def log_session_start(role: str):
    """Log when a user session begins."""
    _ensure_log_dir()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"\n{'='*90}\n[{timestamp}] SESSION STARTED | ROLE: {role}\n{'='*90}\n"
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(entry)


def log_session_end(role: str):
    """Log when a user session ends."""
    _ensure_log_dir()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] SESSION ENDED   | ROLE: {role}\n{'='*90}\n"
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(entry)


def get_recent_logs(n: int = 20) -> list:
    """Return the last N lines from the audit log."""
    if not os.path.exists(LOG_FILE):
        return []
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()
    return lines[-n:]
