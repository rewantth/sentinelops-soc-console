# SentinelOps: SOC alert triage and investigation console

![CI](https://github.com/rewantth/sentinelops-soc-console/actions/workflows/ci.yml/badge.svg)

**Author:** Rewantth Babh Vadlakonda
**LinkedIn:** https://www.linkedin.com/in/rewantth-babh

SentinelOps is a full-stack web app that walks through the daily work of a SOC analyst: triaging alerts, mapping them to MITRE ATT&CK, enriching source IPs, writing case notes, and closing out investigations. Every alert is synthetic and generated locally. There is no offensive code, no malware, and no real attack traffic, so it is safe to run anywhere.

The interface is a single page split into focused workspaces. Picking a module from the sidebar swaps the whole view instead of stacking every panel on one screen.

## What it does

- Generates realistic but safe SOC alert logs and ingests them into SQLite
- Serves a Flask + SQLAlchemy API behind a single-page dashboard
- Filters the alert queue by severity, status, type, source IP, destination IP, alert ID, or assigned analyst
- Maps each alert type to a MITRE ATT&CK tactic and technique
- Enriches source IPs through VirusTotal when a key is set, with a clean fallback when it is not
- Stores analyst notes, investigation summaries, and a per-case timeline
- Moves cases through new, investigating, escalated, and closed, stamping the close time
- Assigns cases to analysts from a shared roster and tracks the open workload for each one
- Tracks mean time to detect and mean time to respond from real status changes
- Correlates related alerts by source IP, tactic, and type, and flags likely coordinated activity
- Builds an eight-hour shift handoff report
- Walks a per-alert incident response playbook with saved progress
- Generates a Sigma-style detection rule from any alert
- Exports a full investigation as JSON
- Charts severity, status, and tactic distributions with Chart.js

## Workspace modules

Command Center, Live Alert Feed, Case Queue, Investigation War Room, Threat Market View, MITRE Heatmap, Threat Intel Lookup, Detection Lab, Case Reports, and Analyst Profile. Each opens as its own full-screen view with the active module highlighted in the sidebar.

## Threat Market View

This module borrows the look of a trading terminal to show alert volatility, case pressure, and investigation workload. It includes a ticker tape, a candlestick-style volatility monitor, a workload-derived threat index, a case pressure board, sparklines, and a live movement feed. These are SOC visualizations dressed in market styling, not finance features, and the numbers are simulated for the demo.

## Tech stack

| Layer | Technology |
| --- | --- |
| Backend | Python, Flask |
| Database | SQLite, SQLAlchemy, Flask-SQLAlchemy |
| Data generation | Faker |
| Enrichment | requests, python-dotenv |
| Frontend | HTML, CSS, JavaScript |
| Charts | Chart.js |
| Serving | gunicorn (in Docker) |

## Running it locally

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python generate_alerts.py
python ingest_alerts.py
python app.py
```

Then open http://127.0.0.1:5000.

If port 5000 is taken:

```bash
PORT=5001 python app.py
```

To turn off Flask debug mode, set `FLASK_DEBUG=0`.

## Running it with Docker

```bash
docker compose up --build
```

The container seeds the database on first boot, then serves the app with gunicorn on http://127.0.0.1:5000. Alerts persist in a named volume across restarts. Pass your VirusTotal key through the environment if you want live enrichment:

```bash
VIRUSTOTAL_API_KEY=your_api_key_here docker compose up --build
```

## VirusTotal enrichment

IP enrichment is optional. Without a key the app returns a clear message and keeps working:

```text
VirusTotal API key not configured. Create a .env file and add VIRUSTOTAL_API_KEY=your_api_key_here to enable live IP reputation checks.
```

To enable it, copy `.env.example` to `.env` and set your key:

```bash
VIRUSTOTAL_API_KEY=your_api_key_here
```

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The suite runs against an isolated temporary database and never makes outbound calls. It covers every API route plus the timestamp, duration, and Sigma-keyword helpers. GitHub Actions runs it on Python 3.11 and 3.12 and builds the Docker image on every push.

## API

| Method | Endpoint | Description |
| --- | --- | --- |
| GET | `/api/health` | Liveness check with database status and alert count |
| GET | `/api/alerts` | Alerts with severity, status, type, assignee, and search filters |
| GET | `/api/alerts/<alert_id>` | Full details for one alert |
| POST | `/api/classify/<alert_id>` | Save MITRE ATT&CK tactic, technique, and description |
| POST | `/api/enrich/<alert_id>` | Run VirusTotal enrichment or the no-key fallback |
| POST | `/api/update_status/<alert_id>` | Update status and set `closed_at` when closed |
| POST | `/api/update_notes/<alert_id>` | Save analyst notes and investigation summary |
| GET | `/api/analysts` | List the SOC analyst roster used for assignment |
| POST | `/api/assign/<alert_id>` | Assign an analyst to a case, or clear the assignment |
| GET | `/api/stats` | Metrics, distributions, top IPs, workload by analyst, and latest alerts |
| GET | `/api/timeline/<alert_id>` | Case timeline events |
| GET | `/api/export/<alert_id>` | Investigation export as JSON |
| POST | `/api/simulate_alert` | Create one new safe simulated alert for live mode |
| GET | `/api/alerts/correlated/<alert_id>` | Related alerts and the coordinated-activity flag |
| GET | `/api/reports/shift` | Eight-hour shift handoff report |
| GET | `/api/playbook/<alert_id>` | Playbook steps and completion status |
| POST | `/api/playbook/<alert_id>/<step_index>` | Toggle a playbook step |
| GET | `/api/sigma/<alert_id>` | Sigma-style detection rule for an alert |

## How it maps to real SOC work

`generate_alerts.py` creates the safe JSON feed and `ingest_alerts.py` loads it into SQLite, standing in for alert ingestion. From there the workflow follows triage, enrichment, classification, investigation notes, escalation through the status states, closure with a timestamp, and reporting through the stats, timeline, and export endpoints.

## What I'd add next

- Analyst login and role-based access
- WebSocket push for live alerts instead of polling
- PDF export of investigation reports
- A simulated Splunk or Elastic integration

## License

MIT. See [LICENSE](LICENSE).
