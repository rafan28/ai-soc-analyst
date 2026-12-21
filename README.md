# Protecto AI — AI-Powered SOC Analyst

![CI](https://github.com/rafan28/ai-soc-analyst/actions/workflows/ci.yml/badge.svg)

A full-stack Security Operations Center (SOC) platform that parses multi-protocol Linux/Unix authentication logs, detects threats with a **hybrid Rule Engine + Machine Learning (`IsolationForest`) pipeline**, correlates alerts into **MITRE ATT&CK kill-chain incidents & campaigns**, grounds investigation reports with **offline RAG playbooks**, and persists analysis history in **SQLite**.

---

## Key Features

- **Universal Two-Pass Log Parser:**
  - Supports **ISO-8601** and **classic RFC 3164 syslog** timestamps (with **embedded year inference** when logs omit years in headers).
  - Handles **Ubuntu/Debian OpenSSH**, **RHEL/CentOS `sshd(pam_unix)`**, **`su(pam_unix)`**, **`ftpd`/`vsftpd`/`proftpd`**, **Kerberos `klogind`**, **local console logins (`ROOT LOGIN ON tty*`)**, **`rsyslog` `message repeated N times`**, and **spaced usernames**.
  - **PID-based deduplication** prevents double-counting when distros emit both PAM and OpenSSH lines for the same event, and ignores `[preauth]` teardowns belonging to normal failed-login PIDs.
- **10 Detection Modules (Rules + Correlation + Multi-Protocol):**
  - `T1110.001` Password Guessing & `T1110.003` Password Spraying
  - `T1078` Brute Force Compromise, Rapid PAM Session Bursts, Unverified Successful Logins, Console Root Logins & Impossible Travel (with safe rapid-IP-change fallback)
  - `T1548.003` Privilege Escalation (`sudo`/`su`)
  - `T1070.002` Log Clearing (`rm`, `truncate`, `/dev/null`, `shred`, `history -c`)
  - `T1190` Web Exploit Probes (SQLi, XSS, path traversal)
  - `T1595.002` Active Vulnerability Scanning & `T1595` SSH Pre-Auth Probing
  - `T1053.003` Cron Persistence & `T1098.004` SSH Authorized Keys Manipulation
  - `T1498` FTP Connection Floods & `T1110` Kerberos (`klogind`) Failure Bursts
- **Unsupervised ML Anomaly Detection (`IsolationForest`):** Extracts an 11-feature behavioral profile per source, calibrates thresholds strictly from the training distribution, and **caps severity by actual security impact** (never letting low-volume outliers eclipse major attackers).
- **Incident & Campaign Correlation (Union-Find):** Groups alerts strictly on concrete shared evidence (same source or non-generic compromised account) plus a **Campaign Overview** for distributed attacks across multiple sources.
- **Offline RAG Incident-Response Playbooks:** Indexes 9 curated playbooks in `knowledge_base/` with TF-IDF cosine-similarity retrieval and **strictly filters citations** to match only observed MITRE techniques.
- **Verdict-First Reports & Persistent History:** Every report starts with an honest Compromise Verdict, time window, target host, ongoing-attack warning, separated numeric IPs vs. DNS hostnames, operational notes (`su` cron, `syslogd` restarts, kernel boots), and a full **Appendix** of every finding — persisted in SQLite with analyst triage statuses (`Open`, `Investigating`, `Resolved`, `False Positive`).
- **Interactive Dashboard:** Redesigned obsidian-emerald SOC UI with a touchpad-swipeable 6-module landing tour, live Recharts visualizations, kill-chain view, ML badges, RAG citations, collapsible evidence viewer, and one-click demo logs.

---

## Architecture

```mermaid
flowchart TD
    A["Linux / Unix Log (.log / .txt)"] --> B["Universal 2-Pass Parser (OpenSSH, PAM, FTP, Kerberos)"]
    B --> C["10 Rule & Multi-Protocol Detectors"]
    B --> D["ML Anomaly Detector (IsolationForest)"]
    C --> E["Impact-Based Risk Scorer (0-100) + MITRE Mapper"]
    D --> E
    E --> F["Timeline Generator"]
    E --> G["Incident & Campaign Correlator"]
    E --> H["Filtered RAG Playbook Retriever (TF-IDF)"]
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

### Option 1: Docker Compose
```bash
docker compose up --build

# Include local Ollama container:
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

Open `http://localhost:5173/dashboard/analysis` and click **Run demo** on `attack.log` (or upload any Linux/Unix `.log` file).

---

## Deploy on Render (Blueprint)

This repository includes a ready-to-use [`render.yaml`](./render.yaml) Blueprint that deploys both services on Render's free tier:

1. Push your latest code to GitHub (`main`).
2. Go to [dashboard.render.com](https://dashboard.render.com) → **New +** → **Blueprint**.
3. Select the **`rafan28/ai-soc-analyst`** repository and click **Apply**.
4. Render builds and launches **`protecto-backend`** (FastAPI + SQLite + `IsolationForest` + offline RAG) and **`protecto-frontend`** (React/Vite).
5. Once **`protecto-backend`** is live, copy its exact `https://...onrender.com` URL. If it differs from `https://protecto-backend.onrender.com`, update **`VITE_API_URL`** in **`protecto-frontend` → Environment**, then click **Manual Deploy → Clear build cache & deploy**.
6. *(Optional)* To enable Gemini AI reports instead of the instant deterministic fallback, add **`GEMINI_API_KEY`** in **`protecto-backend` → Environment** and change **`LLM_PROVIDER`** from `none` to `gemini`.

---

## Testing & Verification

```bash
# Run all 20 backend unit, API & multi-format regression tests
python -m pytest backend/tests -v

# Reproduce ML anomaly benchmark
python -m backend.ml.evaluate

# Frontend typecheck & production build
cd frontend && npx tsc --noEmit && npm run build
```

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
