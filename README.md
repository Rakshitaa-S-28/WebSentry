# WebSentry

**Multi-Input Intelligent Web Application Security Assessment and Vulnerability Analysis Platform**

WebSentry is a centralized security assessment platform built as a final-year undergraduate computer technology project. It is designed to evaluate authorized web applications, source code, dependencies, API specifications, HTTP traffic records, and configuration files through modular security assessment engines.

> **Current Status:** Phase 1 — Environment setup, project architecture, and minimal FastAPI + React scaffolds complete (Node.js/npm still needed locally to install and start the React dev server).

---

## Technology Stack

| Layer | Technology |
| --- | --- |
| Frontend | React.js, JavaScript, HTML5, CSS3 (Vite build tool) |
| Backend | Python, FastAPI, REST APIs |
| Database | MongoDB *(integrated in Phase 3)* |
| DAST | OWASP ZAP *(integrated in Phase 6)* |
| SAST | Semgrep *(integrated in Phase 6)* |
| SCA | OSV-Scanner *(integrated in Phase 6)* |
| Additional Analyzers | API Security Assessment, HTTP Traffic Analysis, Configuration Auditing *(Phase 6)* |

---

## Project Structure

```text
WebSentry/
├── frontend/
│   ├── public/
│   ├── src/
│   │   ├── assets/        # Images, icons, static media
│   │   ├── components/    # Reusable UI components
│   │   ├── context/       # React Context providers (e.g., Auth)
│   │   ├── hooks/         # Custom React hooks
│   │   ├── layouts/       # Shared page layouts
│   │   ├── pages/         # Route-level pages
│   │   ├── services/      # Backend REST API client helpers
│   │   ├── styles/        # CSS stylesheets and design tokens
│   │   ├── utils/         # Shared frontend helper functions
│   │   ├── App.jsx
│   │   └── main.jsx
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
├── backend/
│   ├── app/
│   │   ├── config/        # Environment settings and app config
│   │   ├── database/      # MongoDB connection & repository layer (Phase 3)
│   │   ├── models/        # Domain/document models (Phase 3+)
│   │   ├── schemas/       # Pydantic request/response schemas (Phase 3+)
│   │   ├── routes/        # Modular FastAPI routers
│   │   ├── services/      # Business logic orchestration (Phase 4+)
│   │   ├── scanners/      # ZAP, Semgrep, OSV-Scanner wrappers (Phase 6)
│   │   ├── analyzers/     # API, HTTP & config analyzers (Phase 6)
│   │   ├── utils/         # Security, validation & file helpers (Phase 5+)
│   │   └── main.py        # FastAPI application entrypoint
│   └── requirements.txt
├── reports/               # Generated assessment reports (kept outside public frontend)
├── uploads/               # Isolated user uploads (kept outside public frontend)
├── tests/                 # Automated backend & integration tests
├── .env.example
├── .gitignore
└── README.md
```

---

## How Frontend and Backend Communicate

1. During development, the **React (Vite)** dev server runs on `http://localhost:5173`.
2. The **FastAPI (Uvicorn)** backend runs on `http://127.0.0.1:8000` and exposes JSON REST endpoints under `/api/*`.
3. In `frontend/vite.config.js`, requests starting with `/api` are proxied to `http://127.0.0.1:8000` so the frontend can simply call `/api/health`.
4. FastAPI also configures **CORS** (`ALLOWED_ORIGINS` in `.env`) so direct cross-origin requests from the frontend work securely.
5. In production or custom deployments, set `VITE_API_BASE_URL` in `.env` to the backend's full API URL.

---

## Getting Started (Local Development)

### 1. Environment Configuration

Copy `.env.example` to `.env` in the project root:

```powershell
Copy-Item .env.example .env
```

### 2. Backend (FastAPI)

Recommended (using a dedicated virtual environment once packages can be installed):

```powershell
cd E:\WebSentry\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

If using the already-configured Python environment where FastAPI and Uvicorn are installed globally:

```powershell
cd E:\WebSentry\backend
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Verify in a browser or curl:
- Root endpoint: `http://127.0.0.1:8000/`
- Health check: `http://127.0.0.1:8000/api/health`
- Interactive API docs (Swagger UI): `http://127.0.0.1:8000/docs`

### 3. Frontend (React + Vite)

> **Prerequisite:** Install Node.js LTS (which includes `npm`) from https://nodejs.org/ before running these commands.

```powershell
cd E:\WebSentry\frontend
npm install
npm run dev
```

Open `http://localhost:5173`. The Phase 1 starter view automatically requests `/api/health` from FastAPI and displays the connection status.

### 4. Run Backend Tests

```powershell
cd E:\WebSentry
python -m unittest discover -s tests -v
```

---

## Development Phases

- [x] **Phase 1** — Environment inspection, project architecture, FastAPI & React scaffolds
- [ ] **Phase 2** — Figma-based landing page (12 sections, responsive UI)
- [ ] **Phase 3** — Backend & MongoDB integration
- [ ] **Phase 4** — Authentication & dashboard
- [ ] **Phase 5** — Assessment creation & secure input/upload handling
- [ ] **Phase 6** — Security engines (ZAP, Semgrep, OSV-Scanner, API/HTTP/Config analyzers)
- [ ] **Phase 7** — Normalized findings management & PDF reporting
- [ ] **Phase 8** — Integration, security hardening & testing
- [ ] **Phase 9** — Final documentation & demonstration workflow

---

## Security Notice

WebSentry is intended strictly for **authorized security testing environments**. Do not scan targets without explicit permission. Uploaded files and generated reports are stored outside the public frontend directory.
