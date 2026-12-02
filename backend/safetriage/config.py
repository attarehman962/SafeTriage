"""Runtime configuration, read from environment variables."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_list(name: str, default: str) -> list[str]:
    raw = os.environ.get(name, default)
    return [x.strip() for x in raw.split(",") if x.strip()]


@dataclass(frozen=True)
class Settings:
    artifacts_dir: Path = field(default_factory=lambda: Path(os.environ.get("ARTIFACTS_DIR", "./artifacts")))
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("DATA_DIR", "./data")))
    work_dir: Path = field(default_factory=lambda: Path(os.environ.get("WORK_DIR", "./work")))
    # Scanners used for training AND inference (must match). Unavailable ones are skipped.
    scanners: list[str] = field(default_factory=lambda: _env_list("SCANNERS", "bandit,semgrep,builtin"))
    semgrep_bin: str = os.environ.get("SEMGREP_BIN", "")
    semgrep_config: str = os.environ.get("SEMGREP_CONFIG", "")  # empty -> bundled local rules
    default_alpha: float = float(os.environ.get("DEFAULT_ALPHA", "0.05"))
    synth_per_template: int = int(os.environ.get("SYNTH_PER_TEMPLATE", "12"))
    seed: int = int(os.environ.get("SEED", "13"))
    max_upload_mb: int = int(os.environ.get("MAX_UPLOAD_MB", "25"))
    scan_timeout_s: int = int(os.environ.get("SCAN_TIMEOUT_S", "900"))

    @property
    def model_path(self) -> Path:
        return self.artifacts_dir / "model.joblib"

    @property
    def card_path(self) -> Path:
        return self.artifacts_dir / "model_card.json"


def get_settings() -> Settings:
    return Settings()
