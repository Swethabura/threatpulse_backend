# ThreatPulse — Cyber Threat Intelligence Engine

ThreatPulse is a Python-based Cyber Threat Intelligence Engine designed to collect, normalize, enrich, analyze, and prioritize vulnerability intelligence from multiple security data sources.

The project combines vulnerability information from the **National Vulnerability Database (NVD)** and the **CISA Known Exploited Vulnerabilities (KEV) Catalog** to provide actionable security insights through a REST API.

## Features

- **Multi-source Intelligence Collection:** Collect vulnerability data from NVD and CISA KEV.
- **Data Normalization:** Convert different external data formats into a consistent internal vulnerability model.
- **Vulnerability Enrichment:** Correlate NVD records with CISA KEV records using CVE identifiers.
- **Risk Scoring:** Calculate risk scores using CVSS severity and known exploitation status.
- **Vulnerability Prioritization:** Rank vulnerabilities according to their calculated risk scores.
- **Filtering and Pagination:** Retrieve vulnerability intelligence with configurable filters and pagination.
- **Intelligence Reports:** Generate security summaries, risk distributions, known exploited counts, top risks, and common weaknesses.
- **Centralized Error Handling:** Provide consistent API error responses and logging.

## Technology Stack

- Python 3.13
- FastAPI
- HTTPX
- Pydantic
- Pydantic Settings
- Pytest
- Ruff

## Architecture

```text
ThreatPulse
│
├── Data Collection
│   ├── NVD Collector
│   └── CISA KEV Collector
│
├── Normalization
│   └── Standardized Vulnerability Model
│
├── Intelligence Enrichment
│   └── NVD + CISA KEV Correlation
│
├── Risk Analysis
│   ├── Risk Scoring
│   └── Vulnerability Prioritization
│
├── Intelligence Reporting
│   ├── Risk Distribution
│   ├── Known Exploited Vulnerabilities
│   ├── Top Risks
│   └── Common Weaknesses
│
└── FastAPI REST API
```

## API Endpoints

Base URL: `/api/v1/intelligence`

| Method | Endpoint | Description |
|---|---|---|
| GET | `/cves` | Retrieve NVD vulnerability records |
| GET | `/cves/enriched` | Retrieve enriched and prioritized vulnerability intelligence |
| GET | `/report` | Generate an intelligence report |

Interactive API documentation is available through `/docs` when the application is running.

## Getting Started

### 1. Clone the repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd threatpulse
```

### 2. Create a virtual environment

```bash
py -3.13 -m venv .venv
```

Activate it on Windows:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install "fastapi[standard]" httpx pydantic-settings python-dotenv
pip install pytest pytest-asyncio ruff
```

### 4. Configure environment variables

Copy `.env.example` to `.env` and configure the required values.

```env
APP_NAME=ThreatPulse
APP_ENV=development
DEBUG=true

NVD_API_KEY=
NVD_API_BASE_URL=https://services.nvd.nist.gov/rest/json/cves/2.0

CISA_KEV_URL=https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

HTTP_TIMEOUT=15
```

An NVD API key is optional.

### 5. Run the application

```bash
uvicorn app.main:app --reload
```

Open the interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

## Risk Scoring

ThreatPulse currently uses an internal risk-scoring heuristic:

- Base score: CVSS score.
- Exploitation bonus: +2.0 for vulnerabilities listed in CISA KEV.
- Maximum score: 10.0.

Risk levels:

| Score | Risk Level |
|---|---|
| 0.0–3.9 | LOW |
| 4.0–6.9 | MEDIUM |
| 7.0–8.9 | HIGH |
| 9.0–10.0 | CRITICAL |

**Note:** This is a project-specific prioritization heuristic, not an official CVSS calculation.

## Project Status

The initial intelligence pipeline and reporting API are implemented.

Future enhancements may include MITRE ATT&CK integration, additional intelligence sources, persistent storage, and more advanced threat correlation.

## Disclaimer

ThreatPulse is an educational and portfolio project intended for cybersecurity research and vulnerability intelligence analysis. Its risk scores are heuristic and should not be treated as a substitute for a professional security assessment.

## License

This project is currently unlicensed. A license can be added when the repository is published.
