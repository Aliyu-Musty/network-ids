# Agile Implementation Plan — Real-Time Network Intrusion Detection System (NIDS)

**Goal:** Get the full-stack NIDS (`ml_engine` + `backend` + `frontend` + `PostgreSQL`) up and running quickly with all core features working end-to-end.

---

## Sprint Overview (Fast-Track: 4 Sprints)

| Sprint | Focus | Outcome |
| :--- | :--- | :--- |
| **Sprint 1** | Environment, DB & ML Baseline | Docker/local DB running; trained XGBoost model artifact ready for inference |
| **Sprint 2** | FastAPI Core & Auth | REST API, PostgreSQL models, JWT authentication, and alert persistence |
| **Sprint 3** | Scapy Sniffer & Real-Time WebSockets | Live packet capture, flow aggregation, ML inference, and WebSocket alert streaming |
| **Sprint 4** | React Dashboard & End-to-End Verification | Live threat feed, traffic charts, alerts history, login, and full-stack smoke test |

---

## Sprint 1: Environment, Database & ML Baseline
**Objective:** Stand up PostgreSQL and produce a working XGBoost model artifact so the backend has something real to load.

- [ ] **1.1 Infrastructure & Env Setup**
  - Verify `docker-compose.yml` services (`postgres`, `backend`, `frontend`).
  - Create `.env` files from `.env.example` (DB URL, JWT secret, CORS origins).
  - Start PostgreSQL and verify connectivity.
- [ ] **1.2 ML Pipeline (`ml_engine/`)**
  - Prepare/verify dataset in `ml_engine/data/` (e.g., CIC-IDS2017 subset or synthetic flow CSV for fast iteration).
  - Implement/verify preprocessing & feature alignment in `ml_engine/src/train.py`.
  - Train baseline XGBoost classifier and export model + label encoder/scaler to `ml_engine/models/`.
  - Implement `ml_engine/src/predictor.py` with a clean `predict(features_dict) -> {label, confidence, severity}` interface.
- **Definition of Done:** `python -m src.train ...` completes and `predictor.py` returns predictions on sample flow data.

---

## Sprint 2: FastAPI Backend, Database Models & Auth
**Objective:** Build the REST API foundation, database schema, and JWT-protected endpoints.

- [ ] **2.1 Database & Core (`backend/app/core/`, `backend/app/models/`)**
  - Configure async SQLAlchemy engine + session dependency for PostgreSQL.
  - Define `User` and `Alert` SQLAlchemy models (timestamp, src_ip, dst_ip, protocol, attack_type, severity, confidence, raw_features).
  - Auto-create tables on startup (or run Alembic migrations).
- [ ] **2.2 Auth & Schemas (`backend/app/schemas/`, `backend/app/api/v1/auth.py`)**
  - Implement password hashing + JWT token generation/verification.
  - Add `/api/v1/auth/register` and `/api/v1/auth/login` endpoints.
- [ ] **2.3 Alerts REST API (`backend/app/api/v1/alerts.py`)**
  - `GET /api/v1/alerts` (paginated, filterable by severity/attack_type).
  - `GET /api/v1/alerts/stats` (counts by severity, top attack types, traffic summary).
  - `POST /api/v1/alerts` (internal/testing endpoint to insert & broadcast a test alert).
- **Definition of Done:** Swagger UI at `http://localhost:8000/docs` loads; user can register/login and query/create alerts in PostgreSQL.

---

## Sprint 3: Scapy Sniffer, Flow Aggregator & Live WebSockets
**Objective:** Connect live network packet capture to the XGBoost predictor and stream alerts in real time.

- [ ] **3.1 Packet Sniffer & Flow Aggregator (`backend/app/services/`)**
  - Implement Scapy packet capture in a background thread/task (with configurable network interface & graceful fallback/simulation mode for environments without raw socket privileges).
  - Aggregate packets into bi-directional flows (5-tuple: src IP, dst IP, src port, dst port, protocol) and extract features matching `ml_engine`.
- [ ] **3.2 Real-Time Inference & Persistence**
  - Pass completed/timed-out flows to `predictor.py`.
  - When an attack is detected (or for sampled benign traffic metrics), persist to PostgreSQL.
- [ ] **3.3 WebSocket Stream (`backend/app/api/v1/ws.py`)**
  - Implement `/api/v1/ws/alerts` WebSocket connection manager.
  - Broadcast new alerts and live traffic stats to all connected dashboard clients.
- **Definition of Done:** Starting the backend captures/simulates flows, runs XGBoost inference, saves alerts to DB, and pushes JSON events over WebSocket.

---

## Sprint 4: React Dashboard & End-to-End Integration
**Objective:** Deliver a responsive, authenticated React UI connected to the FastAPI REST and WebSocket endpoints.

- [ ] **4.1 API & WebSocket Connectors (`frontend/src/services/`)**
  - Configure Axios/fetch client with JWT bearer token interceptor.
  - Implement WebSocket hook/service with auto-reconnect for live alerts.
- [ ] **4.2 Core Pages & Components (`frontend/src/pages/`, `frontend/src/components/`)**
  - **Login Page:** JWT login form + redirect to dashboard.
  - **Dashboard Page:**
    - KPI cards (Total Flows, Active Alerts, Critical Threats, Model Status).
    - `LiveChart`: Real-time traffic & threat volume chart.
    - `AlertsTable`: Live-updating threat feed with severity badges.
  - **Alerts History Page:** Searchable/filterable table backed by `GET /api/v1/alerts`.
  - **Settings Page:** Interface selection / sniffer status / threshold controls.
- [ ] **4.3 End-to-End Smoke Test**
  - Run `docker-compose up --build` (or local backend + frontend).
  - Log in at `http://localhost:3000`, trigger/simulate an attack flow, and verify it appears live on the dashboard and persists in Alerts History.
- **Definition of Done:** Full stack runs cleanly; live alerts stream from Scapy/simulator → XGBoost → FastAPI → PostgreSQL & React UI.

---

## Key Features Checklist
- [x] Real-time packet capture & bi-directional flow aggregation (Scapy)
- [x] ML-based intrusion classification (XGBoost)
- [x] Persistent alert storage (PostgreSQL + SQLAlchemy)
- [x] REST API + JWT authentication (FastAPI)
- [x] Live alert & traffic streaming (WebSockets)
- [x] Interactive monitoring dashboard (React + Vite + Tailwind CSS)
- [x] Containerized deployment (`docker-compose.yml`)
