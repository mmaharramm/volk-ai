#!/usr/bin/env python3
"""Browser smoke check for a freshly installed Volk wheel.

Starts an isolated server from the `volk` on PATH, creates the first account through
the setup page, submits an offline report via Tell something, opens the resulting hunt,
and checks the main pages for console/page errors. Run from outside the checkout in CI.
Requires the optional browser extra: python -m pip install -c constraints.txt playwright
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Browser smoke test for a fresh Volk install.")
    parser.add_argument("--browser", default="chromium", choices=["chromium", "firefox", "webkit"])
    parser.add_argument("--screenshot-dir", default="")
    args = parser.parse_args(argv)
    volk = shutil.which("volk")
    if not volk:
        print("volk executable not found on PATH; install the wheel in this environment first.", file=sys.stderr)
        return 2
    try:
        from playwright.sync_api import Error as PlaywrightError, sync_playwright
    except Exception as exc:  # noqa: BLE001
        print(f"playwright is not installed: {exc}. Install with: python -m pip install -c constraints.txt playwright", file=sys.stderr)
        return 2

    port = free_port()
    base = f"http://127.0.0.1:{port}"
    data_dir = Path(tempfile.mkdtemp(prefix="volk-browser-smoke-"))
    log_path = data_dir / "server.log"
    env = os.environ.copy()
    for key in ("VOLK_SECRET_KEY", "VOLK_PASSWORD"):
        env.pop(key, None)
    env.update({"VOLK_DATA_DIR": str(data_dir), "VOLK_EXECUTION_MODE": "read_only", "PYTHONDONTWRITEBYTECODE": "1"})
    log = log_path.open("w")
    proc = subprocess.Popen([volk, "serve", "--host", "127.0.0.1", "--port", str(port)], env=env, stdout=log, stderr=subprocess.STDOUT, text=True)
    checks: list[dict] = []
    page_errors: list[str] = []
    console_errors: list[str] = []
    try:
        deadline = time.time() + 30
        healthy = False
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"server exited early ({proc.returncode}); see {log_path}")
            try:
                with urllib.request.urlopen(base + "/healthz", timeout=1) as resp:
                    if resp.status == 200:
                        healthy = True
                        break
            except Exception:
                time.sleep(0.15)
        if not healthy:
            raise RuntimeError(f"server did not become healthy; see {log_path}")

        def check(name: str, ok: bool, detail: object = "") -> None:
            checks.append({"check": name, "ok": bool(ok), "detail": str(detail)[:300]})

        with sync_playwright() as pw:
            browser_type = getattr(pw, args.browser)
            browser = browser_type.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"] if args.browser == "chromium" else [])
            context = browser.new_context(viewport={"width": 1280, "height": 900})
            page = context.new_page()
            page.on("pageerror", lambda exc: page_errors.append(str(exc)))
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.set_default_timeout(15000)
            page.goto(base + "/setup", wait_until="domcontentloaded")
            page.locator('input[name="name"]').fill("smoke-admin")
            page.locator('input[name="password"]').fill("correct horse battery")
            page.locator('input[name="password_again"]').fill("correct horse battery")
            page.locator('button[type="submit"]').click()
            page.wait_for_url(lambda u: u.rstrip("/") == base, timeout=15000)
            page.wait_for_selector("h1")
            check("fresh_setup_dashboard", page.locator("h1").inner_text().strip() == "Overview")

            for path, needle in (("/connectors", "Data sources"), ("/providers", "Models"), ("/intel", "Threat intelligence"), ("/mcp", "MCP servers")):
                page.goto(base + path, wait_until="domcontentloaded")
                check(f"page_{path.strip('/')}", page.locator("h1").first.inner_text().strip() != "" and needle.lower() in page.locator("body").inner_text().lower())

            page.goto(base + "/tell", wait_until="domcontentloaded")
            page.wait_for_selector("#tellText")
            marker = "Synthetic browser smoke observation SMOKE-48213 on a training workstation."
            page.locator("#tellText").fill(marker)
            page.locator("#tellSave").click()
            page.wait_for_selector(".tell-msg.user")
            page.wait_for_timeout(250)
            page.locator("#tellSubmit").click()
            page.wait_for_url(lambda u: "/hunts/HUNT-" in u, timeout=15000)
            page.wait_for_load_state("domcontentloaded")
            check("offline_tell_report_creates_hunt", "/hunts/HUNT-" in page.url and "SMOKE-48213" in page.locator("body").inner_text())
            if args.screenshot_dir:
                shots = Path(args.screenshot_dir)
                shots.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(shots / f"smoke-{args.browser}-hunt.png"), full_page=False)
            check("no_page_errors", not page_errors, page_errors[:5])
            check("no_console_errors", not console_errors, console_errors[:5])
            browser.close()
    except PlaywrightError as exc:
        print(f"Browser check failed: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"Smoke check failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        log.close()
        if log_path.exists():
            try:
                log_path.unlink()
            except OSError:
                pass
        if data_dir.exists():
            shutil.rmtree(data_dir, ignore_errors=True)
    result = {"ok": all(c["ok"] for c in checks), "passed": sum(1 for c in checks if c["ok"]), "failed": sum(1 for c in checks if not c["ok"]), "checks": checks, "browser": args.browser}
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
