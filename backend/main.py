import os
import logging

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from api_mapping import build_response
from scanner import scan_url

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="PhishGuard API", version="2.0.1")

CORS_ORIGINS = [
    "https://phishing-ronitraj.vercel.app",
    "https://phishing-scanner.vercel.app",
    "http://localhost:3000",
    "http://localhost:8000",
    "http://localhost:5173",
    "http://127.0.0.1:3000",
    "http://127.0.0.1:8000",
    "http://127.0.0.1:5173",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    url: str


def _run_scan(url: str):
    if not url or not url.strip():
        raise HTTPException(status_code=400, detail="url is required")
    logger.info("Scanning URL: %s", url)
    try:
        result = scan_url(url)
    except Exception:
        # Return a real error status so the UI shows an error, never a false "Safe".
        logger.exception("Scan failed")
        raise HTTPException(status_code=502, detail="Scan failed")
    return build_response(url, result)


@app.get("/")
def read_root():
    return {
        "status": "Backend is running!",
        "environment": os.getenv("ENV", "development"),
        "version": "2.0.1",
    }


@app.get("/api/health")
def health_check():
    return {
        "status": "Backend is running!",
        "environment": os.getenv("ENV", "production"),
        "version": "2.0.1",
    }


@app.post("/api/scan")
def api_scan_endpoint(request: ScanRequest):
    return _run_scan(request.url)


@app.get("/api/scan")
def api_scan_get(url: str):
    return _run_scan(url)


@app.get("/api/status")
def api_status():
    return {
        "status": "operational",
        "available_checks": {
            "local_heuristics": "Always enabled",
            "urlhaus": "Always enabled (free, no key required)",
            "google_safe_browsing": "Enabled" if os.getenv("GOOGLE_SAFE_BROWSING_API_KEY") else "Disabled (API key required)",
            "virustotal": "Enabled" if os.getenv("VIRUSTOTAL_API_KEY") else "Disabled (API key required)",
        },
        "score_weights": {
            "local_heuristics": "60%",
            "urlhaus": "20%",
            "google_safe_browsing": "12% (if enabled)",
            "virustotal": "8% (if enabled)",
        },
    }


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
