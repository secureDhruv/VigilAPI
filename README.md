\# VigilAPI



VigilAPI is a shadow API discovery and heuristic vulnerability scanner you run locally against your own APIs. It compares an OpenAPI/Swagger spec against endpoints you've actually observed, flags anything undocumented, and scores each known endpoint against the OWASP API Security Top 10.



This is a defensive, self-hosted developer tool for testing systems you own or are explicitly authorized to test. There is no hosted version and no automatic internet scanning — you run it on your own machine, against your own target.



\## What this is (and isn't)



\*\*It helps with:\*\*

\- Catching drift between your documented API spec and what you've actually shipped (an endpoint that exists but was never added to the spec).

\- A fast heuristic pass over known endpoints — missing auth enforcement, permissive CORS, missing security headers, missing rate-limit headers, verbose error responses — before you do deeper manual testing.



\*\*It does not:\*\*

\- Discover endpoints on its own. There's no traffic capture, crawling, or fuzzing — you tell it about an endpoint you've already observed, and it checks whether that endpoint is documented and how it behaves.

\- Prove exploitability. The risk score is a weighted heuristic based on response shape and headers, not confirmed vulnerabilities.

\- Replace manual testing or a real penetration test. Treat it as an early-warning pass, not a methodology.



\## Architecture



```

&#x20;                        ┌─────────────────────────────┐

&#x20;                        │          Browser             │

&#x20;                        └───────────────┬──────────────┘

&#x20;                                        │ HTTP

&#x20;                                        ▼

&#x20;                        ┌─────────────────────────────┐

&#x20;                        │   Frontend (React + Vite)    │

&#x20;                        │   served on :5173             │

&#x20;                        └───────────────┬──────────────┘

&#x20;                                        │ REST / JWT

&#x20;                                        ▼

&#x20;                        ┌─────────────────────────────┐

&#x20;                        │   Backend (FastAPI) :8000     │

&#x20;                        │                               │

&#x20;                        │  ┌─────────────────────────┐  │

&#x20;                        │  │ Auth (JWT, bcrypt)      │  │

&#x20;                        │  ├─────────────────────────┤  │

&#x20;                        │  │ Discovery (spec import, │  │

&#x20;                        │  │ shadow endpoint compare)│  │

&#x20;                        │  ├─────────────────────────┤  │

&#x20;                        │  │ Scanner (OWASP heuristic│  │

&#x20;                        │  │ checks, risk scoring)   │  │

&#x20;                        │  ├─────────────────────────┤  │

&#x20;                        │  │ SSRF guard / rate limit │  │

&#x20;                        │  │ / CORS allow-list        │  │

&#x20;                        │  └───────────┬─────────────┘  │

&#x20;                        │              │                │

&#x20;                        │              ▼                │

&#x20;                        │   ┌───────────────────┐       │

&#x20;                        │   │  SQLite (per-user  │       │

&#x20;                        │   │  scoped data)       │       │

&#x20;                        │   └───────────────────┘       │

&#x20;                        └───────────────┬──────────────┘

&#x20;                                        │ outbound scan request

&#x20;                                        │ (blocked if target is

&#x20;                                        │  private/internal unless

&#x20;                                        │  explicitly allowed)

&#x20;                                        ▼

&#x20;                        ┌─────────────────────────────┐

&#x20;                        │  Your target API              │

&#x20;                        │  (e.g. the included lab target │

&#x20;                        │   on :9000, or your own project)│

&#x20;                        └─────────────────────────────┘

```



\## Security measures built into the backend



\- \*\*SSRF guard\*\*: resolves and blocks requests to private, loopback, link-local, multicast, and cloud-metadata IP ranges before any scan request goes out, unless explicitly allowed.

\- \*\*Sliding-window rate limiting\*\* on auth, discovery, and scan endpoints.

\- \*\*Strict CORS allow-list\*\* — wildcard origins are rejected at startup, not just at runtime.

\- \*\*Password and email validation\*\* with bcrypt hashing.

\- \*\*Per-user data isolation\*\* — every query is scoped by authenticated user ID; one account can never see another's endpoints or scans.



\## Stack



\- \*\*Backend\*\*: FastAPI (Python), SQLite via SQLAlchemy, JWT auth

\- \*\*Frontend\*\*: React + Vite

\- \*\*Included lab\*\*: a small intentionally-vulnerable FastAPI target for safe local testing

\- \*\*Packaging\*\*: Docker Compose (backend, frontend, lab — 3 services)



\## Screenshots



\*\*Login\*\*



!\[Login](docs/screenshots/login.png)



\*\*Endpoint inventory, with a shadow (undocumented) endpoint flagged\*\*



!\[Inventory](docs/screenshots/inventory.png)



\*\*Scan results — heuristic risk scoring against the OWASP API Top 10\*\*



!\[Scan results part 1](docs/screenshots/scan-results1.png)

!\[Scan results part 2](docs/screenshots/scan-results2.png)



\*\*Interactive API documentation\*\*



!\[Swagger docs](docs/screenshots/swagger-docs.png)



\*\*Running via Docker Compose\*\*



!\[Docker running](docs/screenshots/docker-running.png)



\## Setup



\### Option A — Docker (recommended, no local Python/Node needed)



```bash

git clone https://github.com/secureDhruv/VigilAPI.git

cd VigilAPI

cp backend/.env.example backend/.env

```



Edit `backend/.env` and set `SECRET\_KEY` to the output of:



```bash

python -c "import secrets; print(secrets.token\_hex(32))"

```



Then:



```bash

docker compose up --build

```



\- Frontend: http://localhost:5173

\- Backend API docs: http://localhost:8000/docs

\- Included lab target (reachable from inside the Docker network as `http://lab:9000`)



Stop everything with `docker compose down` when you're done.



\### Option B — Running locally (no Docker)



\*\*Backend:\*\*

```bash

cd backend

python -m venv venv

venv\\Scripts\\activate        # Windows; use `source venv/bin/activate` on macOS/Linux

pip install -r requirements.txt

cp .env.example .env         # then edit SECRET\_KEY as shown above

uvicorn main:app --reload

```



\*\*Frontend\*\* (in a separate terminal):

```bash

cd frontend

npm install

npm run dev

```



\*\*Lab target\*\* (optional, in a separate terminal, for safe local testing):

```bash

cd lab

pip install fastapi uvicorn

python -m uvicorn lab\_target:app --port 9000

```



> Don't run the same service (e.g. backend) in both Docker and locally at the same time on the same port — see Troubleshooting below.



\## Using it



1\. Register an account and log in.

2\. Under \*\*Import spec\*\*, paste an OpenAPI/Swagger spec URL (a public demo spec is pre-filled) and import it.

3\. If you know of an endpoint that exists but isn't in the spec, enter its path and method under \*\*Report observed endpoint\*\* — it will be flagged as a shadow endpoint in the inventory.

4\. Under \*\*Run scan\*\*, enter your target's base URL and run the scan. Review the risk scores, severities, and issues per endpoint.



\## Troubleshooting



\*\*`uvicorn` not recognized / command not found\*\*

Your virtual environment isn't activated in that terminal, or `uvicorn` isn't on PATH. Activate the venv first (`venv\\Scripts\\activate` on Windows), or run it as a module instead: `python -m uvicorn main:app --reload`.



\*\*"Failed to fetch" on register/login\*\*

The backend isn't running, or it's running on a different port/host than the frontend expects. Confirm the backend terminal shows `Application startup complete`, and that `API\_BASE` in `frontend/src/App.jsx` matches where it's actually listening.



\*\*CORS error in the browser console\*\*

Your frontend's origin (check the actual port in the address bar — Vite may bump to 5174, 5175, etc. if 5173 is taken) isn't in the backend's `CORS\_ORIGINS` list. Add it to `backend/.env`, e.g.: CORS\_ORIGINS=http://localhost:5173,http://127.0.0.1:5173,http://localhost:5174,http://127.0.0.1:5174

Then restart the backend — environment variables are only read at process startup.



\*\*Don't run the same service in both Docker and locally on the same port.\*\* On Windows in particular, a Docker container's port mapping can silently take priority over a locally bound process on the same port, so your edits to a local `.env` may appear to have no effect when a stale Docker container is actually answering the requests. Check with `docker ps` if behavior doesn't match a config change you just made, and `docker compose down` if an old container is still up.



\*\*Port already allocated\*\*

If `docker compose up` fails with "port is already allocated" for 8000, 9000, or 5173, stop whatever else is using that port, or remap the host-side port in `docker-compose.yml` (e.g. `"8001:8000"`) and update the frontend accordingly.



\*\*Scanning your own locally-running project\*\*

The SSRF guard blocks requests to private/loopback IPs by default (`ALLOW\_PRIVATE\_TARGETS=false`), which includes most local development servers. To scan something running on your own machine, set `ALLOW\_PRIVATE\_TARGETS=true` in `backend/.env` and restart the backend. If the backend itself is running inside Docker and your target is running directly on your host machine (not in another container), use `http://host.docker.internal:<port>` instead of `127.0.0.1:<port>` as the scan target — inside a container, `127.0.0.1` refers to the container itself, not your host.





