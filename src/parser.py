import pandas as pd
from ipaddress import ip_address


def is_valid_ip(value):
    try:
        ip_address(str(value))
        return True
    except ValueError:
        return False


def load_logs(filepath="data/auth_logs.csv"):
    df = pd.read_csv(filepath)

    required_columns = {
        "timestamp", "ip", "username", "event"
    }

    if not required_columns.issubset(df.columns):
        raise ValueError("Missing required columns")

    # Convert timestamps to datetime
    df["timestamp"] = pd.to_datetime(
        df["timestamp"], errors="coerce", utc=True
    )

    # Remove incomplete records
    df = df.dropna(subset=list(required_columns))

    # Normalize event names
    df["event"] = df["event"].str.strip().str.upper()

    # Validate IP addresses and event types
    df = df[df["ip"].apply(is_valid_ip)]
    df = df[df["event"].isin(["SUCCESS", "FAILED"])]

    # Sort events chronologically
    df = df.sort_values("timestamp").reset_index(drop=True)

    return df


if __name__ == "__main__":
    logs = load_logs()

    print("[OK] Logs successfully loaded")
    print(f"Total events: {len(logs)}")
    print(logs.head())
    print("\nEvent distribution:")
    print(logs["event"].value_counts())
