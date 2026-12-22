"""Version corrigée de démonstration du mini-projet de laboratoire (CWE-89 + CWE-78 corrigés)."""

import re
import sqlite3

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.\-]{1,64}$")


def find_user_by_name(conn: sqlite3.Connection, username: str):
    """Correctif CWE-89: requête paramétrée avec placeholder '?'."""
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, username, role FROM users WHERE username = ?",
        (username,),
    )
    return cursor.fetchall()


def ping_host_diagnostic(hostname: str) -> str:
    """Correctif CWE-78: validation stricte par liste blanche sans appel shell/subprocess."""
    if not _SAFE_HOST_RE.match(hostname):
        raise ValueError("Invalid hostname format")
    return f"checking {hostname}"
