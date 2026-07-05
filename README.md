# MULTIA — Multi-Agent CVE Triage System

A multi-agent pipeline that automates security vulnerability triage. Given a CVE ID, it fetches the vulnerability data, maps it to MITRE ATT&CK techniques, assesses compliance impact, and produces a human-readable security report — all automatically.

## What it does

1. **Recon** — fetches CVE details (description, CVSS score, affected products) from the NVD API
2. **Threat Intel** — maps the vulnerability to relevant MITRE ATT&CK techniques using semantic search + LLM reranking
3. **Compliance Mapper** — assesses NIST CSF functions, severity tier, remediation timeframe, and escalation requirement
4. **Report Writer** — synthesizes everything into a concise markdown report for a security team lead

## Architecture

The system has two modes that can run independently:

**LangGraph mode** (`graph.py`) — all four stages run as nodes in a single compiled graph. Good for running locally as a script.

**A2A mode** (`orchestrator.py` + `agents/`) — each stage is a separate FastAPI microservice communicating over HTTP using the Agent-to-Agent (A2A) protocol (JSON-RPC 2.0). Each agent exposes a `/.well-known/agent.json` discovery endpoint.

Both modes are exposed through `server.py`:
- `GET /triage?cve_id=...` — LangGraph pipeline, streamed via SSE
- `GET /triage-a2a?cve_id=...` — A2A pipeline, streamed via SSE

The frontend (`dashboard.html`) connects to either endpoint and displays live progress as each agent completes.

```
[User / Dashboard]
       |
   server.py (port 8000)
       |
  ┌────┴────────────────────┐
  │  LangGraph              │  A2A (orchestrator.py)
  │  graph.py               │  ┌─────────────────────┐
  │  recon → threat_intel   │  │ recon_agent   :9001  │
  │  → compliance_mapper    │  │ threat_intel  :9002  │
  │  → report_writer        │  │ compliance    :9003  │
  └─────────────────────────┘  │ report_writer :9004  │
                                └─────────────────────┘
                                        |
                               cve_server.py (MCP, stdio)
                                        |
                               ┌────────┴────────┐
                               │  NVD API         │
                               │  Qdrant :6333    │
                               └─────────────────┘
```

## Prerequisites

- Python 3.11+
- [Qdrant](https://qdrant.tech/) running locally on port 6333
- An Anthropic API key
- MITRE ATT&CK Enterprise JSON file (see Setup)

## Setup

**1. Clone and create a virtual environment**

```bash
python -m venv venv
venv\Scripts\activate      # Windows
source venv/bin/activate   # macOS/Linux
pip install -r requirements.txt
```

**2. Set environment variables**

Create a `.env` file in the project root:

```
ANTHROPIC_API_KEY=your_key_here
```

**3. Start Qdrant**

```bash
docker run -p 6333:6333 qdrant/qdrant
```

**4. Download the MITRE ATT&CK dataset**

Download `enterprise-attack.json` from the [MITRE ATT&CK STIX repository](https://github.com/mitre/cti) and place it at:

```
data/enterprise-attack.json
```

**5. Ingest ATT&CK techniques into Qdrant**

This only needs to be run once. It embeds all techniques and loads them into Qdrant:

```bash
python ingest_attack.py
```

## Running

### Option A: LangGraph script (simplest)

```bash
python graph.py CVE-2021-44228
```

### Option B: Full server with dashboard

Start all services at once:

```bash
python start_all.py
```

This launches:
- `server.py` on port 8000
- `recon_agent` on port 9001
- `threat_intel_agent` on port 9002
- `compliance_mapper_agent` on port 9003
- `report_writer_agent` on port 9004

Then open `dashboard.html` in a browser and enter a CVE ID.

### Option C: A2A orchestrator (CLI)

With the agent services already running:

```bash
python orchestrator.py CVE-2021-44228
```

## Project Structure

```
MULTIA/
├── agents/
│   ├── recon_agent.py             # A2A microservice: fetches CVE data
│   ├── threat_intel_agent.py      # A2A microservice: maps ATT&CK techniques
│   ├── compliance_mapper_agent.py # A2A microservice: NIST CSF + severity
│   └── report_writer_agent.py     # A2A microservice: generates final report
├── cve_server.py                  # MCP server: fetch_cve_data + search_attack_techniques tools
├── graph.py                       # LangGraph pipeline (single-process mode)
├── orchestrator.py                # A2A orchestrator (CLI runner)
├── server.py                      # FastAPI server: /triage and /triage-a2a SSE endpoints
├── ingest_attack.py               # One-time script: loads ATT&CK into Qdrant
├── start_all.py                   # Launches all services in parallel
├── dashboard.html                 # Browser frontend
└── data/
    └── enterprise-attack.json     # MITRE ATT&CK dataset (not committed)
```

## Key Technologies

| Component | Technology |
|-----------|------------|
| Agent framework | LangGraph, FastAPI |
| Agent protocol | A2A (JSON-RPC 2.0 over HTTP) |
| Tool protocol | MCP (Model Context Protocol, stdio transport) |
| LLM | Claude Haiku 4.5 (via LangChain Anthropic) |
| Vector search | Qdrant + `sentence-transformers` (all-MiniLM-L6-v2) |
| CVE data source | NVD REST API v2.0 |
| ATT&CK data | MITRE ATT&CK Enterprise STIX |
| Streaming | Server-Sent Events (SSE) |

## How the Threat Intel agent works

The technique mapping uses a two-step approach to get better results than pure embedding similarity:

1. The LLM distills the CVE description into a short phrase describing the exploitation mechanism (e.g. "JNDI injection allowing remote code execution")
2. That phrase is embedded and used to retrieve the top-N candidate techniques from Qdrant
3. The LLM then reranks the candidates, selecting only the techniques that genuinely apply at a categorical level
4. If no techniques are found, it retries once with a wider search window (top 25 instead of 15)
