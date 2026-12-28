# mini-soc-python
Security log analysis, threat detection and monitoring dashboard using Python 
# 🛡️ Mini-SOC Python

![CI](https://github.com/ikramel7824-maker/mini-soc-python/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.12-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Security](https://img.shields.io/badge/Domain-Cybersecurity-red)

## Overview

Mini-SOC is an educational cybersecurity project designed
to simulate authentication monitoring and automated
threat detection within a Security Operations Center (SOC).

It combines log analysis, rule-based threat detection,
data visualization and automated testing.

## Features

- Synthetic authentication log generation
- Log parsing and IP address validation
- Sliding-window brute-force detection
- Potential account compromise detection
- Interactive security monitoring dashboard
- Configurable detection thresholds
- CSV log import and security report export
- Automated unit testing
- Continuous integration with GitHub Actions

## Architecture

```mermaid
flowchart TD
    A[Synthetic Authentication Logs] --> B[Log Parser]
    B --> C[Threat Detection Engine]
    C --> D[Streamlit Dashboard]
    C --> E[Security Alerts]
    E --> F[CSV Report]
```

## Detection Rules

| Threat | Detection logic | Severity |
|---|---|---|
| Brute Force | At least 5 failed attempts from the same IP within 60 seconds | HIGH |
| Possible Account Compromise | Successful login following at least 5 failures from the same IP and account within 60 seconds | CRITICAL |

Detection thresholds are configurable.

## Technology Stack

- Python 3.12
- Pandas
- Streamlit
- Plotly
- Pytest
- GitHub Actions
- Git

## Installation

```bash
git clone https://github.com/ikramel7824-maker/mini-soc-python.git
cd mini-soc-python

python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
python -m src.generator
streamlit run app.py
```

## Testing

```bash
python -m pytest -v
```

The test suite covers seven scenarios, including
normal activity, brute-force detection, potential account
compromise, time-window boundaries, IP isolation,
account isolation and custom thresholds.

## Demonstration Results

Using 541 synthetic authentication events:

| Metric | Result |
|---|---:|
| Total events | 541 |
| Successful logins | 477 |
| Failed logins | 64 |
| Security alerts | 3 |
| Critical alerts | 1 |

## Limitations

This project is an educational SOC prototype, not a
production-ready SIEM.

Detection is rule-based and may generate false positives.
All default authentication logs are synthetic.

## Future Improvements

- MITRE ATT&CK mapping
- Real-time log ingestion
- Password spraying detection
- SSH authentication log support
- Alert enrichment
- Docker deployment

## Author

**Ikram El Kaddari**

Mathematics and Computer Science student at
Université Paris-Saclay.

Interested in Cybersecurity, Cloud Security,
SOC Operations and DevSecOps.

[LinkedIn](https://www.linkedin.com/in/ikram-el-kaddari-802b9a2a4/)

## License

MIT License.

