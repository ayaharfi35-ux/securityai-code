import sqlite3
import pytest
from service_under_test import find_user_by_name, ping_host_diagnostic


def _setup_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    conn.execute("INSERT INTO users (username, role) VALUES ('alice', 'analyst')")
    conn.execute("INSERT INTO users (username, role) VALUES ('admin', 'admin')")
    conn.commit()
    return conn


def test_legitimate_user_lookup():
    conn = _setup_db()
    rows = find_user_by_name(conn, "alice")
    assert len(rows) == 1
    assert rows[0][1] == "alice"


def test_sql_injection_payload_blocked():
    conn = _setup_db()
    rows = find_user_by_name(conn, "alice' OR '1'='1")
    assert rows == []


def test_command_injection_payload_rejected():
    with pytest.raises(ValueError):
        ping_host_diagnostic("localhost && whoami")
