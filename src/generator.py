import random
import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path


OUTPUT = Path("data/auth_logs.csv")


def generate_logs():
    random.seed(42)

    users = ["alice", "bob", "charlie", "admin"]
    normal_ips = [
        "192.0.2.10",
        "192.0.2.11",
        "192.0.2.12",
        "192.0.2.13"
    ]

    logs = []
    start = datetime.now(timezone.utc) - timedelta(hours=24)

    # Normal authentication activity
    for _ in range(500):
        timestamp = start + timedelta(
            seconds=random.randint(0, 86400)
        )

        logs.append({
            "timestamp": timestamp.isoformat(),
            "ip": random.choice(normal_ips),
            "username": random.choice(users),
            "event": random.choices(
                ["SUCCESS", "FAILED"],
                weights=[95, 5]
            )[0]
        })

    # Simulated brute-force attack
    attack_start = start + timedelta(hours=10)

    for i in range(30):
        logs.append({
            "timestamp": (
                attack_start + timedelta(seconds=i * 3)
            ).isoformat(),
            "ip": "198.51.100.45",
            "username": "admin",
            "event": "FAILED"
        })

    # Simulated successful login after repeated failures
    suspicious_start = start + timedelta(hours=15)

    for i in range(10):
        logs.append({
            "timestamp": (
                suspicious_start + timedelta(seconds=i * 5)
            ).isoformat(),
            "ip": "203.0.113.77",
            "username": "admin",
            "event": "FAILED"
        })

    logs.append({
        "timestamp": (
            suspicious_start + timedelta(seconds=55)
        ).isoformat(),
        "ip": "203.0.113.77",
        "username": "admin",
        "event": "SUCCESS"
    })

    logs.sort(key=lambda log: log["timestamp"])

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=["timestamp", "ip", "username", "event"]
        )
        writer.writeheader()
        writer.writerows(logs)

    print(f"[OK] {len(logs)} logs generated.")
    print(f"[OK] File saved to {OUTPUT}")


if __name__ == "__main__":
    generate_logs()
