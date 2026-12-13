# Cybershield IDS Dashboard

Real-time Intrusion Detection System Dashboard with FastAPI backend, React frontend, Three.js 3D visualization, and attack simulation capabilities.

## Architecture

```
dashboard/
├── backend/                 # FastAPI backend
│   ├── app/
│   │   ├── api/            # API routes (predictions, WebSocket, attack simulator)
│   │   ├── core/           # Configuration
│   │   ├── schemas/        # Pydantic models
│   │   ├── services/       # IDS service (wraps existing XGBoost interface)
│   │   └── main.py         # FastAPI app entry point
│   └── requirements.txt
└── frontend/               # React + Vite + TypeScript
    ├── src/
    │   ├── components/     # React components
    │   │   ├── NetworkVisualization.tsx  # Three.js 3D network graph
    │   │   ├── AttackSimulator.tsx       # Attack simulation panel
    │   │   ├── StatsDashboard.tsx        # Real-time charts
    │   │   ├── ModelInfoPanel.tsx        # Model information
    │   │   └── Layout.tsx                # Main layout with sidebar
    │   ├── pages/
    │   │   └── Dashboard.tsx             # Main dashboard page
    │   ├── hooks/
    │   │   └── useWebSocket.ts           # WebSocket connection hook
    │   ├── utils/
    │   │   ├── api.ts                    # API client
    │   │   └── cn.ts                     # Class name utility
    │   ├── App.tsx
    │   ├── main.tsx
    │   └── index.css                     # Tailwind + custom styles
    ├── package.json
    ├── vite.config.ts
    ├── tailwind.config.js
    └── tsconfig.json
```

## Features

### Backend (FastAPI)
- **REST API** for predictions, model info, feature importance
- **WebSocket** for real-time alerts and statistics
- **Attack Simulation API** to replay labeled CIC-IDS2017 test flows through XGBoost
- **IDS Service** wrapping the existing XGBoost interface
- **CORS** configured for React frontend

### Frontend (React + TypeScript)
- **Dark cybersecurity theme** with Tailwind CSS
- **3D Network Visualization** using Three.js + React Three Fiber
  - Animated nodes with pulse effects
  - Suspicious connection highlighting
  - Attack traffic particle effects
  - Orbit controls for exploration
- **Attack Simulator Panel**
  - 14 attack types from CIC-IDS2017
  - Replays labeled flows from `data/test.csv` through the trained XGBoost model
  - Shows expected class, predicted class, detection rate, and confidence
  - Configurable sample count and auto-mode
  - Real-time simulation progress
  - Results with detection rates
- **Real-time Stats Dashboard** with Recharts
  - Attacks by type (bar chart)
  - Attacks by severity (pie chart)
  - Attacks by category (bar chart)
  - Traffic overview (area chart)
  - Attack breakdown table
- **Model Info Panel** with collapsible sections
  - Overview, feature importance, classes, performance
- **Responsive Layout** with collapsible sidebar
- **Framer Motion** animations throughout

## Quick Start

### Prerequisites
- Python 3.12+
- Node.js 18+
- Trained XGBoost model in `../models/xgboost.json`
- Preprocessors in `../data/` (scaler.pkl, label_encoder.pkl, feature_columns.pkl)

### Backend Setup

```bash
cd dashboard/backend

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run server
python -m app.main
```

Server runs at `http://localhost:8000`
- API docs: `http://localhost:8000/docs`
- WebSocket: `ws://localhost:8000/api/v1/ws`

### Frontend Setup

```bash
cd dashboard/frontend

# Install dependencies
npm install

# Run dev server
npm run dev
```

Frontend runs at `http://localhost:3000` (proxies API to backend)

## API Endpoints

### Predictions
- `POST /api/v1/predict` - Batch prediction
- `POST /api/v1/predict/single` - Single sample prediction

`/predict` accepts 63 raw CICFlowMeter features per row in the model's feature
order and applies the project's scaler before XGBoost inference. It also accepts
optional `flow_metadata` entries (`source_ip`, `destination_ip`, `protocol`) so
alerts can carry the real flow endpoints. Set `already_scaled: true` only for
flows that have already used this project's scaler, such as rows from `data/test.csv`.

### Test-Set Simulation
- `GET /api/v1/simulation/types` - Attack classes present in `data/test.csv`
- `POST /api/v1/simulation/run` - Replay labeled test flows through XGBoost

### Model Info
- `GET /api/v1/model/info` - Model metadata
- `GET /api/v1/model/features` - Feature column names
- `GET /api/v1/model/importance` - Feature importance

### Synthetic Sample Generator
- `POST /api/v1/attack-simulator/generate` - Generate synthetic samples
- `GET /api/v1/attack-simulator/types` - Available attack types

### Monitoring
- `GET /api/v1/stats` - Current statistics
- `GET /api/v1/alerts` - Recent alerts
- `WS /api/v1/ws` - WebSocket for real-time updates

## WebSocket Messages

### Client → Server
```json
{ "type": "ping" }
{ "type": "subscribe", "events": ["alerts", "stats"] }
```

### Server → Client
```json
{ "type": "alert", "payload": { ...AlertEvent } }
{ "type": "stats", "payload": { ...StatsData } }
{ "type": "alerts_history", "payload": { "alerts": [...] } }
{ "type": "pong", "timestamp": "..." }
```

## Attack Types Supported

The dashboard's attack simulator reads labeled examples from `../data/test.csv`.
Place the local test file at the project root's `data/test.csv`; it must contain
the 63 model features already scaled with this project's scaler and a `Label`
column. The simulator replays examples through XGBoost and does not generate
network packets.

| Attack | Severity | Category |
|--------|----------|----------|
| DDoS | Critical | DDoS |
| DoS Hulk | High | DoS |
| DoS GoldenEye | High | DoS |
| DoS Slowhttptest | High | DoS |
| DoS slowloris | High | DoS |
| PortScan | Medium | Reconnaissance |
| FTP-Patator | Medium | Brute Force |
| SSH-Patator | Medium | Brute Force |
| Web Attack - Brute Force | High | Web Attack |
| Web Attack - Sql Injection | Critical | Web Attack |
| Web Attack - XSS | High | Web Attack |
| Bot | Critical | Botnet |
| Infiltration | Critical | APT |
| Heartbleed | Critical | Exploit |

## Environment Variables

### Backend (.env)
```env
HOST=0.0.0.0
PORT=8000
RELOAD=true
```

### Frontend (.env)
```env
VITE_API_URL=http://localhost:8000/api/v1
VITE_WS_HOST=localhost:8000
```

## Production Build

```bash
# Frontend
cd dashboard/frontend
npm run build

# Backend (use gunicorn/uvicorn with workers)
cd dashboard/backend
gunicorn app.main:app -w 4 -k uvicorn.workers.UvicornWorker --bind 0.0.0.0:8000
```

## Tech Stack

- **Backend**: FastAPI, WebSockets, XGBoost, scikit-learn, pandas, numpy
- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS
- **3D**: Three.js, React Three Fiber, React Three Drei
- **Charts**: Recharts
- **Animations**: Framer Motion
- **State**: React hooks, WebSocket
- **Icons**: Lucide React

## License

Part of the AI IDS Project.
