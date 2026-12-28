"""Local voice dictation: optional local Whisper adapter, upload validation, no audio storage."""
from __future__ import annotations

import os
import struct
from pathlib import Path

import pytest

from app import voice
from app.voice import VoiceError


def wav_bytes(seconds: float = 0.5, rate: int = 16000) -> bytes:
    samples = int(rate * seconds)
    data = b"\x00\x00" * samples
    header = b"RIFF" + struct.pack("<I", 36 + len(data)) + b"WAVE"
    header += b"fmt " + struct.pack("<IHHIIHH", 16, 1, 1, rate, rate * 2, 2, 16)
    header += b"data" + struct.pack("<I", len(data))
    return header + data


def fake_whisper(tmp_path: Path, text: str = "hello from local whisper\n", fail: bool = False) -> tuple[Path, Path]:
    script = tmp_path / "whisper-cli"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import sys, pathlib\n"
        "args = sys.argv[1:]\n"
        f"fail = {fail!r}\n"
        "if fail:\n"
        "    sys.stderr.write('model failed\\n'); sys.exit(2)\n"
        "prefix = args[args.index('-of') + 1]\n"
        "assert '-m' in args and '-f' in args and '-otxt' in args and '-nt' in args\n"
        f"pathlib.Path(prefix + '.txt').write_text({text!r}, encoding='utf-8')\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    model = tmp_path / "ggml-test.bin"
    model.write_bytes(b"model")
    return script, model


def test_voice_status_unconfigured_and_configured(tmp_path, monkeypatch):
    monkeypatch.delenv(voice.CLI_ENV, raising=False)
    monkeypatch.delenv(voice.MODEL_ENV, raising=False)
    assert voice.status()["configured"] is False
    assert "Superwhisper" in voice.status()["hint"]
    with pytest.raises(VoiceError) as err:
        voice.transcribe_wav(wav_bytes())
    assert err.value.status == 503 and "not configured" in str(err.value)

    script, model = fake_whisper(tmp_path)
    monkeypatch.setenv(voice.CLI_ENV, str(script))
    monkeypatch.setenv(voice.MODEL_ENV, str(model))
    monkeypatch.setenv(voice.LANGUAGE_ENV, "en")
    assert voice.status()["configured"] is True
    text = voice.transcribe_wav(wav_bytes())
    assert text == "hello from local whisper"


def test_voice_validates_wav_and_limits(tmp_path, monkeypatch):
    script, model = fake_whisper(tmp_path)
    monkeypatch.setenv(voice.CLI_ENV, str(script))
    monkeypatch.setenv(voice.MODEL_ENV, str(model))
    monkeypatch.setenv(voice.MAX_SECONDS_ENV, "5")
    with pytest.raises(VoiceError, match="WAV"):
        voice.transcribe_wav(b"not audio")
    with pytest.raises(VoiceError, match="too short"):
        voice.transcribe_wav(wav_bytes(0.05))
    with pytest.raises(VoiceError, match="longer than 5"):
        voice.transcribe_wav(wav_bytes(6))
    bad_rate = wav_bytes(0.5, rate=48000)
    with pytest.raises(VoiceError, match="16 kHz"):
        voice.transcribe_wav(bad_rate)
    with pytest.raises(VoiceError, match="too large"):
        voice.transcribe_wav(wav_bytes(1) + b"\x00" * voice.MAX_AUDIO_BYTES)


def test_voice_program_failure_and_empty_transcript(tmp_path, monkeypatch):
    script, model = fake_whisper(tmp_path, fail=True)
    monkeypatch.setenv(voice.CLI_ENV, str(script))
    monkeypatch.setenv(voice.MODEL_ENV, str(model))
    with pytest.raises(VoiceError) as err:
        voice.transcribe_wav(wav_bytes())
    assert err.value.status == 502 and "model failed" in str(err.value)

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    script, model = fake_whisper(empty_dir, text="[00:00:00.000 --> 00:00:01.000]\n")
    monkeypatch.setenv(voice.CLI_ENV, str(script))
    monkeypatch.setenv(voice.MODEL_ENV, str(model))
    with pytest.raises(VoiceError) as err:
        voice.transcribe_wav(wav_bytes())
    assert err.value.status == 422 and "No speech" in str(err.value)


def test_voice_endpoint_status_and_transcribe(csrf_client, demo_app, tmp_path, monkeypatch):
    store = demo_app.state.store
    monkeypatch.delenv(voice.CLI_ENV, raising=False)
    monkeypatch.delenv(voice.MODEL_ENV, raising=False)
    r = csrf_client.get("/api/voice/status")
    assert r.status_code == 200 and r.json()["configured"] is False
    r = csrf_client.post("/api/voice/transcribe", files={"audio": ("voice.wav", wav_bytes(), "audio/wav")})
    assert r.status_code == 503 and "not configured" in r.json()["error"]

    script, model = fake_whisper(tmp_path, text="suspicious email from a named executive")
    monkeypatch.setenv(voice.CLI_ENV, str(script))
    monkeypatch.setenv(voice.MODEL_ENV, str(model))
    r = csrf_client.get("/api/voice/status")
    assert r.status_code == 200 and r.json()["configured"] is True
    r = csrf_client.post("/api/voice/transcribe", files={"audio": ("voice.wav", wav_bytes(), "audio/wav")})
    assert r.status_code == 200, r.text
    assert r.json() == {"ok": True, "text": "suspicious email from a named executive"}
    event = next(e for e in store.list_audit(limit=20) if e["action"] == "voice.transcribed")
    assert event["detail"]["chars"] == len("suspicious email from a named executive")
    assert "suspicious" not in str(event["detail"])
    # Wrong content type, missing file and malformed WAV are clear client errors.
    assert csrf_client.post("/api/voice/transcribe", json={}).status_code == 415
    assert csrf_client.post("/api/voice/transcribe", files={"other": ("x.txt", b"x", "text/plain")}).status_code == 400
    r = csrf_client.post("/api/voice/transcribe", files={"audio": ("voice.wav", b"broken", "audio/wav")})
    assert r.status_code == 400 and "WAV" in r.json()["error"]
    assert os.path.exists(script) and os.path.exists(model)
