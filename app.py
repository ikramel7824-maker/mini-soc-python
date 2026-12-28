import streamlit as st
import plotly.express as px

from src.parser import load_logs
from src.detector import detect_threats


st.set_page_config(
    page_title="Mini-SOC | Security Monitor",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Mini-SOC | Security Monitor")
st.caption("Authentication monitoring & threat detection")

# Sidebar configuration
st.sidebar.header("Detection settings")

threshold = st.sidebar.slider(
    "Failed attempts threshold", 3, 20, 5
)

window = st.sidebar.slider(
    "Time window (seconds)", 10, 300, 60
)

st.sidebar.divider()

uploaded_file = st.sidebar.file_uploader(
    "Upload authentication logs",
    type=["csv"]
)

st.sidebar.info(
    "Default dataset: synthetic authentication logs."
)

# Load and analyze data
try:
    logs = load_logs(
        uploaded_file if uploaded_file is not None
        else "data/auth_logs.csv"
    )
except Exception as error:
    st.error(f"Unable to load logs: {error}")
    st.stop()

if logs.empty:
    st.warning("No valid authentication events found.")
    st.stop()

alerts = detect_threats(
    logs,
    threshold=threshold,
    window_seconds=window
)

failed = logs[logs["event"] == "FAILED"]

critical = alerts[
    alerts["severity"] == "CRITICAL"
]

# Key performance indicators
col1, col2, col3, col4 = st.columns(4)

col1.metric("Total events", len(logs))
col2.metric("Failed logins", len(failed))
col3.metric("Security alerts", len(alerts))
col4.metric("Critical alerts", len(critical))

st.divider()

# Data visualization
left, right = st.columns(2)

with left:
    st.subheader("Authentication overview")

    fig = px.pie(
        logs,
        names="event",
        hole=0.55,
        color="event",
        color_discrete_map={
            "SUCCESS": "#22c55e",
            "FAILED": "#ef4444"
        }
    )

    st.plotly_chart(fig, use_container_width=True)

with right:
    st.subheader("Failed logins by IP")

    failed_by_ip = (
        failed.groupby("ip")
        .size()
        .reset_index(name="failed_attempts")
        .sort_values("failed_attempts", ascending=False)
    )

    fig = px.bar(
        failed_by_ip,
        x="ip",
        y="failed_attempts",
        color="failed_attempts",
        color_continuous_scale="Reds"
    )

    st.plotly_chart(fig, use_container_width=True)

# Authentication timeline
st.subheader("Authentication timeline")

timeline = (
    logs.groupby([
        logs["timestamp"].dt.floor("h"),
        "event"
    ])
    .size()
    .reset_index(name="count")
)

fig = px.line(
    timeline,
    x="timestamp",
    y="count",
    color="event",
    markers=True,
    color_discrete_map={
        "SUCCESS": "#22c55e",
        "FAILED": "#ef4444"
    }
)

st.plotly_chart(fig, use_container_width=True)

# Security alerts
st.divider()
st.subheader("🚨 Security alerts")

if alerts.empty:
    st.success("No threats detected by the current rules.")
else:
    if not critical.empty:
        st.error(
            f"{len(critical)} critical alert(s) detected."
        )

    severity = st.multiselect(
        "Filter by severity",
        ["HIGH", "CRITICAL"],
        default=["HIGH", "CRITICAL"]
    )

    filtered = alerts[
        alerts["severity"].isin(severity)
    ].sort_values("timestamp", ascending=False)

    st.dataframe(
        filtered,
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        "Download security report",
        data=filtered.to_csv(index=False),
        file_name="security_alerts.csv",
        mime="text/csv"
    )

# Raw logs
with st.expander("View authentication logs"):
    st.dataframe(
        logs,
        use_container_width=True,
        hide_index=True
    )

st.divider()
st.caption(
    "Mini-SOC | Developed by Ikram El Kaddari"
    " | Educational cybersecurity project"
)
