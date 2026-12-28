"""Optional local voice dictation through a local whisper.cpp-compatible CLI.

Audio is recorded in the browser, converted to 16 kHz mono 16-bit WAV, sent to
Volk's own server, transcribed by the locally configured program and deleted
immediately. No audio is stored and no cloud speech service is called by Volk.
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any

CLI_ENV = "VOLK_VOICE_WHISPER_CLI"
MODEL_ENV = "VOLK_VOICE_WHISPER_MODEL"
LANGUAGE_ENV = "VOLK_VOICE_LANGUAGE"
MAX_SECONDS_ENV = "VOLK_VOICE_MAX_SECONDS"
TIMEOUT_ENV = "VOLK_VOICE_TIMEOUT_SECONDS"
MAX_AUDIO_BYTES = 9 * 1024 * 1024


class VoiceError(RuntimeError):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def _int_env(name: str, default: int, lo: int, hi: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(lo, min(value, hi))


def _language() -> str:
    raw = re.sub(r"[^A-Za-z0-9_-]", "", (os.getenv(LANGUAGE_ENV) or "en").strip())
    return raw[:20] or "en"


def _program() -> tuple[str | None, str | None]:
    """The local transcript command and model path, only when both are usable."""
    raw_cli = (os.getenv(CLI_ENV) or "").strip()
    raw_model = (os.getenv(MODEL_ENV) or "").strip()
    cli: str | None = None
    if raw_cli:
        candidate = Path(raw_cli).expanduser()
        if os.sep in raw_cli or (os.altsep and os.altsep in raw_cli):
            cli = str(candidate) if candidate.is_file() and os.access(candidate, os.X_OK) else None
        else:
            cli = shutil.which(raw_cli)
    model: str | None = None
    if raw_model:
        candidate = Path(raw_model).expanduser()
        model = str(candidate) if candidate.is_file() else None
    return cli, model


def status() -> dict[str, Any]:
    cli, model = _program()
    configured = bool(cli and model)
    result: dict[str, Any] = {
        "configured": configured,
        "engine": "local whisper.cpp CLI" if configured else "not configured",
        "language": _language(),
        "max_seconds": _int_env(MAX_SECONDS_ENV, 120, 5, 600),
    }
    if configured:
        result["hint"] = "Recording stays on this server and is deleted after transcription."
    else:
        result["hint"] = (
            f"Set {CLI_ENV} to a local whisper.cpp-compatible executable and {MODEL_ENV} to its model file. "
            "You can also use an operating-system dictation tool such as Superwhisper; it types into any focused field."
        )
    return result


def _validate_wav(data: bytes) -> int:
    """Validate the small WAV format the browser records. Returns duration in seconds."""
    if len(data) > MAX_AUDIO_BYTES:
        raise VoiceError("The recording is too large.")
    if len(data) < 44:
        raise VoiceError("The recording is not a supported WAV file. Record again.")
    if data[:4] != b"RIFF" or data[8:12] != b"WAVE" or data[12:16] != b"fmt " or data[36:40] != b"data":
        raise VoiceError("The recording is not a supported WAV file. Record again.")
    try:
        audio_format, channels, sample_rate, byte_rate, _block_align, bits = struct.unpack_from("<HHIIHH", data, 20)
        data_size = struct.unpack_from("<I", data, 40)[0]
    except struct.error as exc:
        raise VoiceError("The recording header is damaged. Record again.") from exc
    if audio_format != 1 or channels != 1 or bits != 16 or sample_rate != 16000:
        raise VoiceError("The recording must be 16 kHz mono 16-bit WAV. Record again.")
    if byte_rate != 32000 or data_size == 0 or data_size > len(data) - 44:
        raise VoiceError("The recording is incomplete. Record again.")
    seconds = data_size / byte_rate
    maximum = _int_env(MAX_SECONDS_ENV, 120, 5, 600)
    if seconds < 0.15:
        raise VoiceError("The recording is too short. Speak for at least a moment, then stop.")
    if seconds > maximum:
        raise VoiceError(f"The recording is longer than {maximum} seconds. Record a shorter note.")
    return int(seconds)


def transcribe_wav(data: bytes) -> str:
    """Transcribe WAV bytes with the configured local program. The caller deletes nothing in the database because nothing is stored."""
    cli, model = _program()
    if not cli or not model:
        raise VoiceError("Local voice input is not configured. " + status()["hint"], 503)
    _validate_wav(data)
    timeout = _int_env(TIMEOUT_ENV, 180, 10, 600)
    language = _language()
    with tempfile.TemporaryDirectory(prefix="volk-voice-") as tmp:
        folder = Path(tmp)
        wav = folder / "audio.wav"
        wav.write_bytes(data)
        try:
            os.chmod(wav, 0o600)
        except OSError:
            pass
        prefix = folder / "transcript"
        args = [cli, "-m", model, "-f", str(wav), "-otxt", "-of", str(prefix), "-nt"]
        if language.lower() != "auto":
            args.extend(["-l", language])
        try:
            proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, shell=False, cwd=tmp)
        except FileNotFoundError as exc:
            raise VoiceError("The local voice program could not be started. Check the configured path.", 503) from exc
        except subprocess.TimeoutExpired as exc:
            raise VoiceError(f"The local voice program did not finish within {timeout} seconds.", 504) from exc
        except OSError as exc:
            raise VoiceError("The local voice program could not be started: " + str(exc)[:200], 503) from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()[-1:] or ["unknown error"]
            raise VoiceError("Local transcription failed: " + detail[0][:300], 502)
        output = prefix.with_suffix(".txt")
        text = output.read_text(encoding="utf-8", errors="replace") if output.exists() else (proc.stdout or "")
    lines = []
    for line in text.splitlines():
        line = re.sub(r"^\s*\[[0-9:.,\s\->]+\]\s*", "", line).strip()
        if line:
            lines.append(line)
    cleaned = " ".join(" ".join(lines).split())[:8000]
    if not cleaned:
        raise VoiceError("No speech was recognised. Try again closer to the microphone.", 422)
    return cleaned
