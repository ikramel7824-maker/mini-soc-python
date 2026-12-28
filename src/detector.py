from collections import deque, defaultdict
from datetime import timedelta
import pandas as pd

from src.parser import load_logs


def detect_threats(logs, threshold=5, window_seconds=60):
    alerts = []
    window = timedelta(seconds=window_seconds)

    for ip, events in logs.groupby("ip"):
        failures = deque()
        account_failures = defaultdict(deque)
        brute_force_active = False

        events = events.sort_values("timestamp")

        for row in events.itertuples(index=False):
            timestamp = row.timestamp
            username = row.username
            account = account_failures[username]

            # Remove failures outside the time window
            while failures and timestamp - failures[0] > window:
                failures.popleft()

            while account and timestamp - account[0] > window:
                account.popleft()

            if len(failures) < threshold:
                brute_force_active = False

            if row.event == "FAILED":
                failures.append(timestamp)
                account.append(timestamp)

                # Rule 1: brute-force detection
                if len(failures) >= threshold and not brute_force_active:
                    alerts.append({
                        "timestamp": timestamp,
                        "ip": ip,
                        "username": username,
                        "type": "Brute Force",
                        "severity": "HIGH",
                        "failed_attempts": len(failures)
                    })

                    brute_force_active = True

            elif row.event == "SUCCESS":

                # Rule 2: success after repeated failures
                if len(account) >= threshold:
                    alerts.append({
                        "timestamp": timestamp,
                        "ip": ip,
                        "username": username,
                        "type": "Possible Account Compromise",
                        "severity": "CRITICAL",
                        "failed_attempts": len(account)
                    })

                account.clear()

    columns = [
        "timestamp",
        "ip",
        "username",
        "type",
        "severity",
        "failed_attempts"
    ]

    return pd.DataFrame(
        alerts, columns=columns
    ).sort_values("timestamp").reset_index(drop=True)


if __name__ == "__main__":
    logs = load_logs()
    alerts = detect_threats(logs)

    print(f"[OK] {len(alerts)} security alerts detected.")
    print(alerts.to_string(index=False))

