"""Process-wide model state. The model is trained/loaded in a background thread at startup
so the API (and the dashboard) are reachable while the first training run is in progress."""
from __future__ import annotations

import logging
import threading
import traceback

from fastapi import HTTPException

from safetriage.config import get_settings
from safetriage.pipeline import Bundle, load_bundle
from safetriage.training import bootstrap

log = logging.getLogger(__name__)


class ModelState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.bundle: Bundle | None = None
        self.status = "starting"  # starting | training | ready | error
        self.error: str | None = None
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self.thread = threading.Thread(target=self._run, kwargs={"force": False}, daemon=True)
        self.thread.start()

    def retrain(self) -> None:
        with self.lock:
            if self.status == "training":
                raise HTTPException(409, "training already in progress")
            self.status = "training"
        self.thread = threading.Thread(target=self._run, kwargs={"force": True}, daemon=True)
        self.thread.start()

    def _run(self, force: bool) -> None:
        s = get_settings()
        try:
            with self.lock:
                self.status = "training"
                self.error = None
            bootstrap(s.artifacts_dir, s.data_dir, s.scanners, per_template=s.synth_per_template,
                      seed=s.seed, force=force, timeout=s.scan_timeout_s)
            bundle = load_bundle(s.artifacts_dir)
            with self.lock:
                self.bundle = bundle
                self.status = "ready"
            log.info("model ready: %s", bundle.version)
        except Exception as exc:  # noqa: BLE001
            log.error("model bootstrap failed: %s\n%s", exc, traceback.format_exc())
            with self.lock:
                self.status = "error"
                self.error = str(exc)

    def require(self) -> Bundle:
        with self.lock:
            if self.bundle is None:
                detail = "model is still training, try again in a minute" if self.status in ("starting", "training") \
                    else f"model unavailable: {self.error}"
                raise HTTPException(503, detail)
            return self.bundle


STATE = ModelState()
