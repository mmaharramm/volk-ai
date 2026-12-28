"""Runtime configuration for Volk.

Everything is local-first. Data lives under ``VOLK_DATA_DIR`` (default
``./data``), secrets are encrypted at rest with a key stored beside the DB, and
the server binds to localhost unless explicitly configured otherwise.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

# Load .env from the current working directory before evaluating defaults.
load_dotenv(override=False)


def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    app_name: str = "Volk"
    version: str = "0.1.0"
    data_dir: Path = Path(os.getenv("VOLK_DATA_DIR", "./data")).expanduser().resolve()
    bind_host: str = os.getenv("VOLK_BIND", "127.0.0.1")
    port: int = int(os.getenv("VOLK_PORT", "8765"))
    password: str | None = os.getenv("VOLK_PASSWORD") or None
    secret_key: str | None = os.getenv("VOLK_SECRET_KEY") or None
    # Only "read_only" exists. Any other value stops the start, see below.
    execution_mode: str = os.getenv("VOLK_EXECUTION_MODE", "").strip().lower() or "read_only"
    max_query_rows: int = int(os.getenv("VOLK_MAX_QUERY_ROWS", "200"))
    max_evidence_rows_sent: int = int(os.getenv("VOLK_MAX_EVIDENCE_ROWS_SENT", "40"))
    max_model_evidence_chars: int = int(os.getenv("VOLK_MAX_MODEL_EVIDENCE_CHARS", "60000"))
    max_tokens_per_run: int = int(os.getenv("VOLK_MAX_TOKENS_PER_RUN", "200000"))
    max_tokens_per_day: int = int(os.getenv("VOLK_MAX_TOKENS_PER_DAY", "0"))  # 0 = no daily cap
    max_concurrent_runs: int = int(os.getenv("VOLK_MAX_CONCURRENT_RUNS", "3"))
    default_budget: dict = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        object.__setattr__(self, "default_budget", {
            "max_model_calls": int(os.getenv("VOLK_MAX_MODEL_CALLS", "12")),
            "max_queries": int(os.getenv("VOLK_MAX_QUERIES", "8")),
            # The planned queries are the first round; the model may ask for more in later rounds.
            "max_query_rounds": int(os.getenv("VOLK_MAX_QUERY_ROUNDS", "3")),
            "max_mcp_calls": int(os.getenv("VOLK_MAX_MCP_CALLS", "6")),
            "max_intel_lookups": int(os.getenv("VOLK_MAX_INTEL_LOOKUPS", "6")),
            "max_rows": self.max_query_rows,
            "max_seconds": int(os.getenv("VOLK_MAX_RUN_SECONDS", "900")),
        })

    @property
    def db_path(self) -> Path:
        return self.data_dir / "volk.db"

    @property
    def key_path(self) -> Path:
        return self.data_dir / "secret.key"

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"


settings = Settings()

# v0.1 deliberately refuses any non-read-only execution mode. There is no code
# path that calls a containment API. See app/action_guard.py and docs/SECURITY.md.
if settings.execution_mode != "read_only":
    raise RuntimeError(
        "Volk v0.1 is read-only. VOLK_EXECUTION_MODE must be 'read_only'; "
        "response actions are recommendations only and are not implemented."
    )

DATA_DIR = settings.data_dir
DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
try:
    DATA_DIR.chmod(0o700)  # it holds the encryption key and all evidence
except PermissionError:
    pass  # owned by someone else, such as a mounted volume; the files themselves are still private
