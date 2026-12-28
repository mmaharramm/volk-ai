# Local voice input

Volk can turn speech into text in the fields where people describe an observation, question, query or report. It is optional and works with local Whisper only by default.

## What happens to the audio

1. Click **Dictate** under a supported field (Tell something, a case question, Query Lab, a new report check or the run-focus field). The browser asks for microphone permission.
2. The browser records while you speak and converts the audio to **16 kHz mono 16-bit WAV** in memory.
3. Click **Stop**. The WAV is sent over your existing authenticated, CSRF-protected Volk session to `POST /api/voice/transcribe`.
4. Volk writes it to a short-lived temporary folder with mode `0600`, runs the configured local Whisper executable, and deletes the recording when the request finishes.
5. The recognised text is inserted into the field so you can edit it before using it. Volk stores no audio and keeps only a character count in the audit log (`voice.transcribed`).

No cloud speech service is called. The browser needs **localhost or HTTPS** for microphone access. If transcription is not configured, Volk says so in the field and stores nothing.

## Using Superwhisper or another OS dictation tool

If you already use Superwhisper, macOS/Windows dictation or another operating-system dictation tool, it types into whichever Volk field has focus. It needs no Volk configuration and does not require microphone access for Volk's server.

## Configure local Whisper

Install or build [whisper.cpp](https://github.com/ggerganov/whisper.cpp) (or a compatible local CLI) and download a model file. Then set the two required environment variables for the Volk process:

```dotenv
VOLK_VOICE_WHISPER_CLI=/usr/local/bin/whisper-cli
VOLK_VOICE_WHISPER_MODEL=/var/lib/volk/models/ggml-base.en.bin
VOLK_VOICE_LANGUAGE=en
# Optional limits (defaults shown):
# VOLK_VOICE_MAX_SECONDS=120
# VOLK_VOICE_TIMEOUT_SECONDS=180
```

`VOLK_VOICE_WHISPER_CLI` may be an absolute path or a command found on `PATH`. `VOLK_VOICE_WHISPER_MODEL` must be a readable file. Set `VOLK_VOICE_LANGUAGE=auto` to let Whisper detect the language. Restart Volk after changing the environment; `GET /api/voice/status` reports whether dictation is configured.

Volk invokes the local program with arguments equivalent to:

```text
whisper-cli -m MODEL -f audio.wav -otxt -of transcript -nt -l en
```

The temporary folder is deleted after the request, including failures. Audio is never added to a case, evidence store, database or backup.

## Privacy and limits

- Audio and transcripts are sensitive. Use a local model and an approved microphone; do not dictate passwords, API keys or secrets.
- Audio maximum size is 9 MB and defaults to 120 seconds. Longer recordings are refused.
- Voice input only fills a text field; it does not submit a form, start a run or perform an action. The person reviews and sends the text.
- Access follows the same sign-in, roles and CSRF protections as the rest of Volk.
