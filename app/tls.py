"""Internal CA certificate handling for outbound HTTPS connections.

Organizations can give one connector, model provider or tool server its own CA
certificate (.cer/.crt/.pem). The certificate is validated, normalised to PEM,
stored encrypted like other credentials and turned into an SSLContext for HTTPX.
Without a per-integration certificate, HTTPX keeps its normal trust behaviour
(including SSL_CERT_FILE / SSL_CERT_DIR).
"""
from __future__ import annotations

import base64
import binascii
import os
import re
import ssl
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterator

import certifi
from cryptography import x509
from cryptography.hazmat.primitives import serialization

MAX_CA_BYTES = 256 * 1024
MAX_CA_CERTS = 20
_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----\s+.*?-----END CERTIFICATE-----", re.DOTALL)


class CACertError(ValueError):
    """The provided CA certificate cannot be used."""


def _normalise_pem(text: str) -> str:
    if "PRIVATE KEY" in text.upper():
        raise CACertError("Upload a CA certificate, not a private key.")
    blocks = _PEM_CERT.findall(text)
    if not blocks:
        raise CACertError("The file does not contain a PEM X.509 certificate.")
    if text.count("-----BEGIN CERTIFICATE-----") != len(blocks) or text.count("-----END CERTIFICATE-----") != len(blocks):
        raise CACertError("The PEM file contains an incomplete or malformed certificate block.")
    if len(blocks) > MAX_CA_CERTS:
        raise CACertError(f"The CA bundle contains more than {MAX_CA_CERTS} certificates. Split it and upload only the internal CAs needed here.")
    out: list[str] = []
    for block in blocks:
        try:
            cert = x509.load_pem_x509_certificate(block.encode("ascii"))
        except Exception as exc:  # noqa: BLE001 - invalid user input becomes a clear error
            raise CACertError("One certificate in the uploaded file is not a valid X.509 certificate.") from exc
        out.append(cert.public_bytes(serialization.Encoding.PEM).decode("ascii").strip())
    return "\n".join(out) + "\n"


def normalise_ca_cert(raw: Any) -> str:
    """Accept PEM text or base64-encoded PEM/DER (.cer) bytes and return canonical PEM."""
    if not isinstance(raw, str):
        raise CACertError("Upload a .cer, .crt or .pem CA certificate.")
    text = raw.strip()
    if not text:
        raise CACertError("The CA certificate is empty.")
    if text.startswith("data:"):
        header, sep, body = text.partition(",")
        if not sep or ";base64" not in header.lower():
            raise CACertError("The uploaded certificate is not valid base64 data.")
        text = body.strip()
    if "-----BEGIN" in text:
        if len(text.encode("utf-8", "ignore")) > MAX_CA_BYTES:
            raise CACertError("The CA certificate file is too large.")
        return _normalise_pem(text)
    compact = re.sub(r"\s+", "", text)
    if len(compact) > MAX_CA_BYTES * 2:
        raise CACertError("The CA certificate file is too large.")
    try:
        data = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CACertError("The CA certificate is not valid PEM or base64-encoded DER (.cer).") from exc
    if len(data) > MAX_CA_BYTES:
        raise CACertError("The CA certificate file is too large.")
    if b"-----BEGIN" in data:
        try:
            decoded = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CACertError("The CA certificate text is not valid UTF-8 PEM.") from exc
        return _normalise_pem(decoded)
    try:
        cert = x509.load_der_x509_certificate(data)
    except Exception as exc:  # noqa: BLE001
        raise CACertError("The uploaded file is not a valid X.509 certificate.") from exc
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii").strip() + "\n"


def ca_warnings(ca_pem: str) -> list[str]:
    """Non-blocking warnings for a validated CA bundle (leaf certificate, expired or not yet valid)."""
    warnings: list[str] = []
    now = datetime.now(timezone.utc)
    try:
        certs = x509.load_pem_x509_certificates(ca_pem.encode("ascii"))
    except Exception:  # noqa: BLE001 - invalid bundles are rejected by normalise_ca_cert first
        return ["The CA certificate could not be inspected."]
    for cert in certs:
        subject = cert.subject.rfc4514_string()
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            if bc.ca is False:
                warnings.append(f"Certificate {subject} is not marked as a CA certificate (leaf certificate).")
        except x509.ExtensionNotFound:
            pass
        try:
            not_before = cert.not_valid_before_utc
            not_after = cert.not_valid_after_utc
        except AttributeError:  # older cryptography releases
            not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
            not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
        if not_after < now:
            warnings.append(f"Certificate {subject} expired on {not_after.strftime('%Y-%m-%d')}.")
        elif not_before > now:
            warnings.append(f"Certificate {subject} is not valid until {not_before.strftime('%Y-%m-%d')}.")
    return warnings


def _base_cafile() -> str:
    env_file = os.environ.get("SSL_CERT_FILE")
    if env_file and Path(env_file).is_file():
        return env_file
    return certifi.where()


def _base_capath() -> str | None:
    env_dir = os.environ.get("SSL_CERT_DIR")
    if env_dir and Path(env_dir).is_dir():
        return env_dir
    return None


@lru_cache(maxsize=64)
def _context_for(ca_pem: str) -> ssl.SSLContext:
    if os.environ.get("SSL_CERT_FILE") and Path(os.environ["SSL_CERT_FILE"]).is_file():
        ctx = ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])
    elif capath := _base_capath():
        ctx = ssl.create_default_context(capath=capath)
    else:
        ctx = ssl.create_default_context(cafile=certifi.where())
    ctx.load_verify_locations(cadata=ca_pem)
    return ctx


def verify_for(ca_pem: str | None, *, verify_tls: bool = True) -> bool | ssl.SSLContext:
    """Value for an HTTPX ``verify=`` argument for one integration."""
    if not verify_tls:
        return False
    ca = str(ca_pem or "").strip()
    if not ca:
        return True
    return _context_for(ca + ("" if ca.endswith("\n") else "\n"))


def combined_bundle_pem(ca_pem: str, extra_ca_pem: str = "") -> str:
    """Public/process roots plus this integration's CA and any inherited Node-only CA."""
    parts: list[str] = []
    base = _base_cafile()
    try:
        parts.append(Path(base).read_text(encoding="ascii", errors="ignore"))
    except OSError:
        pass
    if extra_ca_pem.strip():
        parts.append(extra_ca_pem.strip() + "\n")
    parts.append(ca_pem.strip() + "\n")
    return "\n".join(p for p in parts if p.strip()) + "\n"


@contextmanager
def plugin_ca_env(ca_pem: str | None, *, extra_ca_pem: str = "") -> Iterator[dict[str, str]]:
    """Temporary CA files for Claude Code / OpenCode subprocesses, removed afterwards.

    ``extra_ca_pem`` is an inherited NODE_EXTRA_CA_CERTS root bundle. It is combined with
    the per-provider CA so both remain trusted in the child instead of replacing one.
    """
    ca = str(ca_pem or "").strip()
    extra = str(extra_ca_pem or "").strip()
    if not ca:
        yield {}
        return
    node_bundle = "\n".join(p for p in (extra + "\n" if extra else "", ca + "\n") if p.strip()) + "\n"
    with tempfile.TemporaryDirectory(prefix="volk-ca-") as folder:
        custom = Path(folder) / "internal-ca.pem"
        combined = Path(folder) / "ca-bundle.pem"
        custom.write_text(node_bundle, encoding="ascii")
        combined.write_text(combined_bundle_pem(ca, extra), encoding="ascii")
        for path in (custom, combined):
            try:
                path.chmod(0o600)
            except OSError:
                pass
        yield {"NODE_EXTRA_CA_CERTS": str(custom), "SSL_CERT_FILE": str(combined)}
