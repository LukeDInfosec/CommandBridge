"""Headless-browser version probe — runs as its OWN process.

The JS Investigator runs on a Qt worker thread, and Playwright's sync API is
fragile off the main thread on some installs (it raised AttributeError and even
deadlocked the GIL, freezing the whole UI). Running the browser in a separate
process gives it a clean main thread and its own event loop, which avoids every
threading / greenlet / signal-handler quirk.

It deliberately does NOT use `with sync_playwright() as pw:`. That context
manager masks startup failures — when the driver or the browser binary cannot
start, its __exit__ raises "'PlaywrightContextManager' object has no attribute
'_playwright'" and hides the real cause. Using .start()/.stop() and wrapping
each step surfaces the true error (e.g. "Executable doesn't exist … run
`playwright install chromium`").

Contract: argv[1] is a JSON file with {url, headers, cookies, exprs,
timeout_ms}. It prints ONE JSON object to stdout — {library: version, …} on
success, or {"__error__": "<message>"} on failure — and nothing else that
matters (the parent reads the last JSON line). It is standalone: it imports
only the stdlib and Playwright, never command_bridge.
"""

import json
import sys
from urllib.parse import urlparse


def _emit(obj):
    print(json.dumps(obj))


def main():
    try:
        with open(sys.argv[1], encoding="utf-8") as fh:
            cfg = json.load(fh)
    except Exception as exc:                               # noqa: BLE001
        _emit({"__error__": f"config: {exc}"})
        return

    url = cfg.get("url") or ""
    headers = cfg.get("headers") or {}
    cookies = cfg.get("cookies") or {}
    exprs = cfg.get("exprs") or {}
    timeout_ms = int(cfg.get("timeout_ms") or 25000)
    host = urlparse(url).hostname or ""
    found = {}

    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:                               # noqa: BLE001
        _emit({"__error__": f"playwright is not importable ({exc})"})
        return

    # .start() (not `with`) so a startup failure surfaces its real message.
    try:
        pw = sync_playwright().start()
    except Exception as exc:                               # noqa: BLE001
        _emit({"__error__": f"could not start Playwright "
                            f"({type(exc).__name__}: {exc})"})
        return

    try:
        try:
            browser = pw.chromium.launch(args=["--no-sandbox"])
        except Exception as exc:                           # noqa: BLE001
            msg = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
            low = str(exc).lower()
            hint = ""
            if "executable doesn't exist" in low or "playwright install" in low:
                hint = (" — the Chromium browser is not installed for "
                        "Playwright; run: playwright install chromium")
            _emit({"__error__": f"could not launch Chromium: {msg}{hint}"})
            return
        try:
            context = browser.new_context(
                ignore_https_errors=True,
                extra_http_headers={str(k): str(v)
                                    for k, v in headers.items()}
                if headers else None)
            if cookies:
                try:
                    context.add_cookies(
                        [{"name": str(n), "value": str(v),
                          "domain": host, "path": "/"}
                         for n, v in cookies.items()])
                except Exception:                          # noqa: BLE001
                    pass
            page = context.new_page()
            page.goto(url, wait_until="networkidle", timeout=timeout_ms)
            try:
                page.wait_for_timeout(600)
            except Exception:                              # noqa: BLE001
                pass
            for lib, expr in exprs.items():
                try:
                    val = page.evaluate(
                        "(() => { try { return (" + expr
                        + "); } catch (e) { return null; } })()")
                except Exception:                          # noqa: BLE001
                    val = None
                if val:
                    s = str(val).strip()
                    if s and s.lower() not in ("true", "false"):
                        found[lib] = s
        except Exception as exc:                           # noqa: BLE001
            msg = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
            _emit({"__error__": f"page error: {msg}"})
            return
        finally:
            try:
                browser.close()
            except Exception:                              # noqa: BLE001
                pass
    finally:
        try:
            pw.stop()
        except Exception:                                  # noqa: BLE001
            pass

    _emit(found)


if __name__ == "__main__":
    main()
