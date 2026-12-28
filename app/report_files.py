"""Read PDF and .docx threat reports in a separate, bounded process.

Volk keeps the extracted text and the checksum of the uploaded file, never the file itself.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

MAX_BYTES = 10 * 1024 * 1024
MAX_PAGES = 200
TIMEOUT_SECONDS = 30
ALLOWED_EXTENSIONS = {".pdf": "pdf", ".docx": "docx"}
WORKER = Path(__file__).with_name("report_file_worker.py")


class ReportFileError(ValueError):
    pass


def kind_for_filename(filename: str | None) -> str | None:
    name = Path(str(filename or "")).name
    return ALLOWED_EXTENSIONS.get(Path(name).suffix.lower())


def safe_source_name(filename: str | None) -> str:
    name = Path(str(filename or "")).name.replace("\x00", "").strip()
    return (name or "uploaded report")[:180]


def read_report_file(filename: str | None, data: bytes) -> dict[str, Any]:
    """Return extracted text, kind, safe file name, checksum and page warnings."""
    kind = kind_for_filename(filename)
    if not kind:
        raise ReportFileError("Choose a PDF or .docx file, or paste the text.")
    if len(data) > MAX_BYTES:
        raise ReportFileError("The file is larger than 10 MB.")
    if not data:
        raise ReportFileError("The file is empty.")
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    try:
        proc = subprocess.run(
            [sys.executable, "-I", str(WORKER), kind],
            input=data, capture_output=True, timeout=TIMEOUT_SECONDS, env=env,
            cwd=str(WORKER.parent),
        )
    except subprocess.TimeoutExpired as exc:
        raise ReportFileError(f"Reading the file took longer than {TIMEOUT_SECONDS} seconds.") from exc
    except OSError as exc:
        raise ReportFileError("The separate file reader could not be started.") from exc
    try:
        result = json.loads(proc.stdout.decode("utf-8", errors="replace").strip() or "{}")
    except ValueError as exc:
        raise ReportFileError("The file reader returned no usable answer.") from exc
    if not isinstance(result, dict) or not result.get("ok"):
        raise ReportFileError(str(result.get("error") if isinstance(result, dict) else "The file could not be read.")[:500])
    text = str(result.get("text") or "")
    if not text.strip():
        raise ReportFileError("This PDF contains only pictures. Paste the text instead." if kind == "pdf"
                              else "This Word file contains no text. Paste the text instead.")
    pages = int(result.get("pages") or 1)
    if pages > MAX_PAGES:
        raise ReportFileError(f"The document has more than {MAX_PAGES} pages.")
    empty_pages = [int(x) for x in (result.get("empty_pages") or []) if isinstance(x, int) or str(x).isdigit()][:MAX_PAGES]
    warnings: list[str] = []
    if empty_pages:
        shown = ", ".join(str(x) for x in empty_pages[:20])
        more = f" and {len(empty_pages) - 20} more" if len(empty_pages) > 20 else ""
        warnings.append(f"Pages without text: {shown}{more}. Paste their text to check them.")
    return {
        "kind": kind,
        "filename": safe_source_name(filename),
        "sha256": hashlib.sha256(data).hexdigest(),
        "text": text,
        "pages": pages,
        "empty_pages": empty_pages,
        "warnings": warnings,
    }
