"""Headless-browser version probe — runs as its OWN process, ASYNC API.

The JS Investigator runs on a Qt worker thread, and Playwright's SYNC API is
fragile there (AttributeError, GIL deadlock freezing the UI). This runs in a
separate process so the browser gets a clean main thread.

It uses the ASYNC Playwright API via asyncio.run(), deliberately NOT the sync
API. The sync context manager masks its own start-up failures — it raised
"'PlaywrightContextManager' object has no attribute '_playwright'" inside its
error handler and hid the true cause even when called via .start(). The async
API has no such masking, so the REAL error (e.g. "Executable doesn't exist …
run `playwright install chromium`", or a driver/connection failure) surfaces
and is reported, with a short traceback tail, to the caller.

Contract: argv[1] is a JSON file with {url, headers, cookies, exprs,
timeout_ms}. Prints ONE JSON object to stdout — {library: version, …} on
success, or {"__error__": "<message>", "trace": [..]} on failure. Standalone:
imports only the stdlib and Playwright, never command_bridge.
"""

import asyncio
import json
import sys
import traceback
from urllib.parse import urlparse


def _emit(obj):
    print(json.dumps(obj))


async def _run(cfg):
    from playwright.async_api import async_playwright

    url = cfg.get("url") or ""
    headers = cfg.get("headers") or {}
    cookies = cfg.get("cookies") or {}
    exprs = cfg.get("exprs") or {}
    timeout_ms = int(cfg.get("timeout_ms") or 25000)
    host = urlparse(url).hostname or ""
    found = {}

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(args=["--no-sandbox"])
        try:
            context = await browser.new_context(
                ignore_https_errors=True,
                extra_http_headers={str(k): str(v)
                                    for k, v in headers.items()}
                if headers else None)
            if cookies:
                try:
                    await context.add_cookies(
                        [{"name": str(n), "value": str(v),
                          "domain": host, "path": "/"}
                         for n, v in cookies.items()])
                except Exception:                          # noqa: BLE001
                    pass
            page = await context.new_page()
            await page.goto(url, wait_until="networkidle", timeout=timeout_ms)
            try:
                await page.wait_for_timeout(600)
            except Exception:                              # noqa: BLE001
                pass
            for lib, expr in exprs.items():
                try:
                    val = await page.evaluate(
                        "(() => { try { return (" + expr
                        + "); } catch (e) { return null; } })()")
                except Exception:                          # noqa: BLE001
                    val = None
                if val:
                    s = str(val).strip()
                    if s and s.lower() not in ("true", "false"):
                        found[lib] = s
        finally:
            try:
                await browser.close()
            except Exception:                              # noqa: BLE001
                pass
    return found


def main():
    try:
        with open(sys.argv[1], encoding="utf-8") as fh:
            cfg = json.load(fh)
    except Exception as exc:                               # noqa: BLE001
        _emit({"__error__": f"config: {exc}"})
        return

    try:
        from playwright.async_api import async_playwright  # noqa: F401
    except Exception as exc:                               # noqa: BLE001
        _emit({"__error__": f"playwright is not importable ({exc})"})
        return

    try:
        found = asyncio.run(_run(cfg))
    except Exception as exc:                               # noqa: BLE001
        tb = traceback.format_exc().strip().splitlines()
        msg = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
        low = (str(exc) + " " + " ".join(tb[-6:])).lower()
        hint = ""
        if "executable doesn't exist" in low or "playwright install" in low:
            hint = (" — the Chromium browser is not installed for THIS "
                    "Playwright/Python; run: python3 -m playwright install "
                    "chromium")
        elif "connection" in low and "closed" in low:
            hint = " — the Playwright driver could not start"
        _emit({"__error__": f"{type(exc).__name__}: {msg}{hint}",
               "trace": tb[-6:]})
        return

    _emit(found)


if __name__ == "__main__":
    main()
