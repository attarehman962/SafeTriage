"""SafeTriage API (FastAPI)."""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from safetriage import __version__

from .db import init_db
from .routes import findings, model, repos, scans
from .state import STATE

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    if os.environ.get("SKIP_BOOTSTRAP") != "1":
        STATE.start()
    yield


app = FastAPI(title="SafeTriage API", version=__version__, lifespan=lifespan,
              description="Risk-bounded triage of SAST alerts: scan, score, and suppress false positives "
                          "with a conformal bound on hidden real vulnerabilities.")

origins = [o.strip() for o in os.environ.get("CORS_ORIGINS", "http://localhost:3000").split(",") if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=False,
                   allow_methods=["GET", "POST", "DELETE"], allow_headers=["*"])

app.include_router(model.router)
app.include_router(scans.router)
app.include_router(findings.router)
app.include_router(repos.router)


@app.get("/")
def root():
    return {"name": "SafeTriage API", "version": __version__, "docs": "/docs"}
