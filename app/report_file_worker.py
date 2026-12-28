#!/usr/bin/env python3
"""Read one text-bearing file from stdin in an isolated process.

Uses the standard library only. Network audit events are refused, memory and CPU are
bounded, and the parent process also enforces the wall-clock timeout and file size.
The input bytes are never written to disk.
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
import zlib

MAX_BYTES = 10 * 1024 * 1024
MAX_UNPACKED = 50 * 1024 * 1024
MAX_ENTRIES = 2000
MAX_PAGES = 200
MAX_TEXT = 1_000_000


def _limits() -> None:
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (25, 25))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    except Exception:  # noqa: BLE001 - the parent timeout remains
        pass


def _no_network() -> None:
    def hook(event: str, args: tuple) -> None:
        if event in ("socket.connect", "socket.bind", "socket.sendto", "socket.getaddrinfo", "socket.gethostbyname",
                     "http.client.connect", "urllib.Request"):
            raise RuntimeError("network access is disabled while reading a report file")
    sys.addaudithook(hook)


def _unescape_pdf_string(raw: bytes) -> str:
    out = bytearray()
    i = 0
    while i < len(raw):
        b = raw[i]
        if b == 0x5C and i + 1 < len(raw):  # backslash
            nxt = raw[i + 1]
            mapping = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12,
                       ord("("): 40, ord(")"): 41, ord("\\"): 92}
            if nxt in mapping:
                out.append(mapping[nxt]); i += 2; continue
            if 48 <= nxt <= 55:  # octal, up to 3 digits
                j = i + 1
                digits = b""
                while j < len(raw) and len(digits) < 3 and 48 <= raw[j] <= 55:
                    digits += bytes([raw[j]]); j += 1
                out.append(int(digits, 8) & 0xFF); i = j; continue
            if nxt in (10, 13):
                i += 2
                if nxt == 13 and i < len(raw) and raw[i] == 10:
                    i += 1
                continue
            out.append(nxt); i += 2; continue
        out.append(b); i += 1
    return out.decode("latin-1", errors="replace")


def _fallback_pdf_text(data: bytes) -> tuple[str, int]:
    """Simple text extraction for uncompressed/Flate PDFs when pdftotext is not installed."""
    if re.search(rb"/Encrypt\b", data):
        raise ValueError("The PDF is protected and cannot be read.")
    pages = len(re.findall(rb"/Type\s*/Page\b", data)) or 1
    if pages > MAX_PAGES:
        raise ValueError(f"The PDF has more than {MAX_PAGES} pages.")
    chunks: list[str] = []
    streams = re.findall(rb"stream\r?\n(.*?)\r?\nendstream", data, flags=re.S)
    for raw in streams:
        if b"FlateDecode" in data[max(0, data.find(raw) - 500):data.find(raw) + len(raw)]:
            try:
                raw = zlib.decompress(raw)
            except zlib.error:
                continue
        if not (b"BT" in raw and (b"Tj" in raw or b"TJ" in raw)):
            continue
        for m in re.finditer(rb"\((?:[^()\\]|\\.)*\)", raw, flags=re.S):
            text = _unescape_pdf_string(m.group(0)[1:-1])
            if text:
                chunks.append(text)
        # Hex strings used directly as text in simple PDFs.
        for m in re.finditer(rb"<([0-9A-Fa-f\s]+)>\s*Tj", raw):
            try:
                hexs = re.sub(rb"\s+", b"", m.group(1))
                text = bytes.fromhex(hexs.decode()).decode("latin-1", errors="replace")
                if text:
                    chunks.append(text)
            except (ValueError, UnicodeError):
                pass
    text = " ".join(chunks)
    return text, pages


def _pdf(data: bytes) -> tuple[str, int, list[int]]:
    if not data.lstrip().startswith(b"%PDF-"):
        raise ValueError("This is not a valid PDF file.")
    if re.search(rb"/Encrypt\b", data):
        raise ValueError("The PDF is protected and cannot be read.")
    if (tool := shutil.which("pdftotext")):
        try:
            proc = subprocess.run([tool, "-layout", "-enc", "UTF-8", "-", "-"], input=data,
                                  capture_output=True, timeout=20, check=False)
        except subprocess.TimeoutExpired as exc:
            raise ValueError("Reading the PDF took too long.") from exc
        if proc.returncode == 0:
            text = proc.stdout.decode("utf-8", errors="replace")
            raw_pages = text.split("\f")
            if raw_pages and raw_pages[-1].strip() == "":
                raw_pages = raw_pages[:-1]
            if len(raw_pages) > MAX_PAGES:
                raise ValueError(f"The PDF has more than {MAX_PAGES} pages.")
            pages = max(1, len(raw_pages))
            empty = [i + 1 for i, p in enumerate(raw_pages) if not p.strip()]
            joined = "\n".join(p.rstrip("\n") for p in raw_pages).strip()
            if not joined:
                raise ValueError("This PDF contains only pictures. Paste the text instead.")
            return joined, pages, empty
    text, pages = _fallback_pdf_text(data)
    if pages > MAX_PAGES:
        raise ValueError(f"The PDF has more than {MAX_PAGES} pages.")
    if not text.strip():
        raise ValueError("This PDF contains only pictures. Paste the text instead.")
    return text.strip(), pages, []


def _docx(data: bytes) -> tuple[str, int, list[int]]:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError("This is not a valid .docx file.") from exc
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            raise ValueError("The Word file contains too many internal parts.")
        total = 0
        for info in infos:
            name = info.filename
            if name.startswith("/") or ".." in name.replace("\\", "/").split("/") or "\\" in name:
                raise ValueError("The Word file contains an unsafe internal path.")
            total += info.file_size
            if total > MAX_UNPACKED:
                raise ValueError("The unpacked Word file is too large to read safely.")
            low = name.lower()
            if low.endswith("vbaproject.bin") or "activex" in low or low.startswith("word/embeddings/"):
                raise ValueError("This Word file contains macros or embedded objects. Remove them and save it as .docx.")
        if "word/document.xml" not in zf.namelist():
            raise ValueError("This Word file has no document text.")
        pages = 1
        if "docProps/app.xml" in zf.namelist():
            meta = zf.read("docProps/app.xml")[:100_000].decode("utf-8", errors="replace")
            if m := re.search(r"<Pages>\s*(\d+)\s*</Pages>", meta):
                pages = int(m.group(1))
                if pages > MAX_PAGES:
                    raise ValueError(f"The Word file has more than {MAX_PAGES} pages.")
        xml = zf.read("word/document.xml")
        if b"<!DOCTYPE" in xml.upper() or b"<!ENTITY" in xml.upper():
            raise ValueError("The Word file contains a document type declaration, which is not allowed.")
        import xml.etree.ElementTree as ET
        try:
            root = ET.fromstring(xml)
        except ET.ParseError as exc:
            raise ValueError("This Word file is damaged and cannot be read.") from exc
        ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
        paragraphs: list[str] = []
        for p in root.iter(f"{ns}p"):
            parts: list[str] = []
            for node in p.iter():
                if node.tag == f"{ns}t" and node.text:
                    parts.append(node.text)
                elif node.tag == f"{ns}tab":
                    parts.append("\t")
                elif node.tag in (f"{ns}br", f"{ns}cr"):
                    parts.append("\n")
            if parts:
                paragraphs.append("".join(parts))
        text = "\n".join(paragraphs).strip()
        if not text:
            raise ValueError("This Word file contains no text. Paste the text instead.")
        return text, pages, []


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in ("pdf", "docx"):
        print(json.dumps({"ok": False, "error": "Unsupported report file kind."}))
        return 0
    _limits()
    _no_network()
    try:
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("The file is larger than 10 MB.")
        if not data:
            raise ValueError("The file is empty.")
        text, pages, empty_pages = (_pdf if argv[1] == "pdf" else _docx)(data)
        if len(text) > MAX_TEXT:
            raise ValueError("The document text is longer than 1,000,000 characters.")
        print(json.dumps({"ok": True, "text": text, "pages": pages, "empty_pages": empty_pages}, ensure_ascii=False))
    except MemoryError:
        print(json.dumps({"ok": False, "error": "The file used too much memory to read."}))
    except Exception as exc:  # noqa: BLE001 - report a clear message, never a traceback with file content
        print(json.dumps({"ok": False, "error": str(exc)[:500]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
