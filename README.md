# Protecto AI — AI-Powered SOC Analyst

![CI](https://github.com/rafan28/ai-soc-analyst/actions/workflows/ci.yml/badge.svg)

A full-stack Security Operations Center (SOC) platform that parses Linux authentication logs, detects threats with a **hybrid Rule Engine + Machine Learning (`IsolationForest`) pipeline**, correlates alerts into **MITRE ATT&CK kill-chain incidents**, grounds investigation reports with **offline RAG playbooks**, and persists analysis history in **SQLite**.

---

## Key Features

- **Unified Linux Auth Log Parser:** Supports both ISO-8601 and classic RFC 3164 syslog timestamps, `invalid user` SSH attempts, IPv6, `sudo`/`su`, `crontab`/`CRON`, and `[preauth]` probes.
- **8 MITRE ATT&CK Rule Detectors + Compromise Correlation:**
  - `T1110` Brute Force & Password Spraying
  - `T1078` Brute Force Compromise & Impossible Travel (with safe rapid-IP-change fallback)
  - `T1548.003` Privilege Escalation (`sudo`/`su`)
  - `T1070.002` Log Clearing (`rm`, `truncate`, `/dev/null`, `shred`, `history -c`)
  - `T1190` Web Exploit Probes (SQLi, XSS, path traversal)
  - `T1595.002` Vulnerability Scanning & SSH `[preauth]` bursts
  - `T1053.003` Cron Persistence
  - `T1098.004` SSH Authorized Keys Manipulation
- **Unsupervised ML Anomaly Detection (`IsolationForest`):** Extracts an 11-feature behavioral profile per IP, calibrates thresholds strictly from the training distribution, and explains top deviating features with z-scores.
- **Attack-Chain Correlation (Union-Find):** Groups related alerts sharing IPs, users, and post-exploitation behavior into cohesive Incidents across the kill chain (`Reconnaissance → Initial Access → Credential Access → Privilege Escalation → Persistence → Defense Evasion`).
- **Offline RAG Incident-Response Playbooks:** Indexes 9 curated playbooks in `knowledge_base/` with TF-IDF cosine-similarity retrieval and cites matched playbooks directly inside every report.
- **Resilient LLM Reporting:** Supports local **Ollama**, cloud **Gemini API**, or an instant **deterministic structured fallback report** with prompt-injection delimiters (`<incident_data>`).
- **Persistent History & Triage Workflow:** SQLite storage with `/history` endpoints to reload past runs, update triage status (`Open`, `Investigating`, `Resolved`, `False Positive`), and delete old runs.
- **Interactive Dashboard:** React + TypeScript + Tailwind + Recharts visualizations (severity & risk-score charts, kill-chain view, ML badges, RAG citations, evidence viewer, and one-click demo logs).

---

## Architecture

```mermaid
flowchart TD
    A["Linux Auth Log (.log / Sample Demo)"] --> B["Parser (ISO-8601 & Syslog)"]
    B --> C["8 MITRE Rule Detectors"]
    B --> D["ML Anomaly Detector (IsolationForest)"]
    C --> E["Risk Scorer (0-100) + MITRE Mapper"]
    D --> E
    E --> F["Timeline Generator"]
    E --> G["Attack-Chain Correlator (Union-Find)"]
    E --> H["RAG Playbook Retriever (TF-IDF)"]
    G --> I["LLM Investigator (Ollama / Gemini / Fallback)"]
    H --> I
    F --> I
    I --> J["SQLite History DB + FastAPI"]
    J --> K["React Dashboard (Recharts + Triage UI)"]
```

---

## ML Benchmark Results

Evaluated via `python -m backend.ml.evaluate` on a held-out test set (**250 benign sessions + 140 attacks** across brute force, password spraying, pre-auth scanning, and web payload probing; separate random seed from training):

| Model | Precision | Recall | F1-Score | FPR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|
| Naive baseline (`failed_logins >= 3`) | 1.0000 | 0.5357 | 0.6977 | 0.000 | — | — |
| `IsolationForest` (ML only) | 0.9487 | 0.7929 | 0.8638 | 0.024 | **0.9792** | **0.9563** |
| **Hybrid (Rules + ML)** | **0.9500** | **0.8143** | **0.8769** | **0.024** | **0.9792** | **0.9563** |

---

## Quick Start

### Option 1: Docker Compose (Recommended)
```bash
# Runs Backend (:8000) + Frontend (:4173) with deterministic fallback report
docker compose up --build

# Or include local Ollama container:
docker compose --profile local-llm up --build
```

### Option 2: Local Development

**Backend:**
```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1   |   macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn backend.api.main:app --reload
```

**Frontend:**
```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173/dashboard/analysis` and click **Run demo** on `attack.log`.

---

## Testing & Verification

```bash
# Run all backend unit & integration tests (Phase 1, 2 & 3)
pytest backend/tests -v

# Reproduce ML anomaly benchmark
python -m backend.ml.evaluate

# Frontend typecheck & production build
cd frontend && npx tsc --noEmit && npm run build
```

---

## Cloud Deployment Notes

- **Backend (Render / Railway / Cloud Run):** Deploy `backend/Dockerfile`, set `LLM_PROVIDER=gemini` (with `GEMINI_API_KEY`) or `LLM_PROVIDER=none`, and set `CORS_ORIGINS` to your frontend URL.
- **Frontend (Vercel / Cloudflare Pages):** Build `frontend/` with `VITE_API_URL` pointing to your deployed backend URL.

---

## Screenshots

<img width="1918" height="737" alt="image" src="https://github.com/user-attachments/assets/c94c24c5-0874-4952-98af-42dfa4809290" />
<img width="1918" height="898" alt="image" src="https://github.com/user-attachments/assets/7c932833-bec0-41b4-8240-d4e0f5efb9c4" />
<img width="1918" height="908" alt="image" src="https://github.com/user-attachments/assets/798de9fb-14fb-4669-9c94-310ab759f4f9" />
<img width="1918" height="887" alt="image" src="https://github.com/user-attachments/assets/8bc8dbfd-f451-4403-8ccd-c4a716f07337" />
<img width="1918" height="893" alt="image" src="https://github.com/user-attachments/assets/6b311ff4-75a0-4e65-9aa7-ce27bc2878fd" />

---

## Authors

- **Rafan Afsar**
- **Joel Stephen Meesala**

## License

For educational and research purposes.
