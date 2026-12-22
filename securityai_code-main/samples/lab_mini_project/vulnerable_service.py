"""Mini-projet de laboratoire volontairement vulnérable (CWE-89 + CWE-78) pour la soutenance SecureCode-AI."""

import sqlite3
import subprocess


def find_user_by_name(conn: sqlite3.Connection, username: str):
    """CWE-89: SQL Injection via f-string query concatenation."""
    cursor = conn.cursor()
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()


def ping_host_diagnostic(hostname: str) -> str:
    """CWE-78: OS Command Injection via shell=True."""
    result = subprocess.run(
        f"echo checking {hostname}",
        shell=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return result.stdout.strip()
