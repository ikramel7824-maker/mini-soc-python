import pandas as pd

from src.detector import detect_threats


def make_logs(events):
    return pd.DataFrame([
        {
            "timestamp": pd.Timestamp(
                "2026-01-01", tz="UTC"
            ) + pd.Timedelta(seconds=seconds),
            "ip": ip,
            "username": username,
            "event": event
        }
        for seconds, ip, username, event in events
    ])


def test_normal_activity():
    logs = make_logs([
        (0, "192.0.2.10", "alice", "SUCCESS"),
        (10, "192.0.2.10", "alice", "FAILED"),
        (20, "192.0.2.10", "alice", "SUCCESS")
    ])

    assert detect_threats(logs).empty


def test_brute_force():
    logs = make_logs([
        (i * 5, "198.51.100.45", "admin", "FAILED")
        for i in range(10)
    ])

    alerts = detect_threats(logs)

    assert len(alerts) == 1
    assert alerts.iloc[0]["type"] == "Brute Force"
    assert alerts.iloc[0]["severity"] == "HIGH"


def test_account_compromise():
    events = [
        (i * 5, "203.0.113.77", "admin", "FAILED")
        for i in range(5)
    ]

    events.append(
        (30, "203.0.113.77", "admin", "SUCCESS")
    )

    alerts = detect_threats(make_logs(events))

    assert len(alerts) == 2
    assert "CRITICAL" in alerts["severity"].values


def test_failures_outside_window():
    logs = make_logs([
        (i * 120, "192.0.2.10", "alice", "FAILED")
        for i in range(10)
    ])

    assert detect_threats(logs).empty


def test_separate_ip_addresses():
    logs = make_logs([
        (i, f"192.0.2.{i+1}", "admin", "FAILED")
        for i in range(10)
    ])

    assert detect_threats(logs).empty


def test_different_accounts():
    events = [
        (i * 5, "192.0.2.10", "alice", "FAILED")
        for i in range(5)
    ]

    events.append(
        (30, "192.0.2.10", "bob", "SUCCESS")
    )

    alerts = detect_threats(make_logs(events))

    assert "CRITICAL" not in alerts["severity"].values


def test_custom_threshold():
    logs = make_logs([
        (i * 5, "192.0.2.10", "admin", "FAILED")
        for i in range(5)
    ])

    assert detect_threats(logs, threshold=10).empty
