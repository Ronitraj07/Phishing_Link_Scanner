# SecScan engine

FastAPI service that runs the passive scanners. Routes:

- `GET /health`
- `POST /v1/scan/phishing`
- `POST /v1/scan/headers`
- `POST /v1/scan/dns`

Each scan route takes `{ "url": "...", "turnstile_token": "..." }`.

## Run locally

```bash
cd engine
pip install -r requirements.txt -r requirements-dev.txt
cp .env.example .env
uvicorn app:app --reload --port 8000
pytest
```

## Deploy

- Render: `render.yaml` (root directory `engine`, start `uvicorn app:app --host 0.0.0.0 --port $PORT`).
- Vercel: set the project's Root Directory to `engine` with the FastAPI preset. The in-memory rate limiter and cache are per instance there.

Set `ENGINE_SHARED_SECRET` to the same value as the web app, and `REQUIRE_TURNSTILE=false` for testing without Turnstile.
