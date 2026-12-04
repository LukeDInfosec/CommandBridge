"""Read JavaScript-library versions from the RUNNING page.

A static fetch cannot see a version that only exists after the page's JS has
executed — ``window.next.version`` is the example that started this. This loads
the target in a real headless browser (Playwright/Chromium, the same engine the
Active Scanner already uses) and evaluates the per-library accessor expressions
in ``js_vuln_db.RUNTIME_PROBES`` — exactly what a tester types into the console,
automated.

It is a FALLBACK and a corroboration step: when the crawl cannot determine a
version, or to confirm one, this provides the ground truth.

Authentication matters. A web app can serve different libraries, and expose
different functionality, once logged in. So the browser context is given the
operator's cookies and headers (harvested by the scanner's own authenticated
session when configured), which means the probe runs as the authenticated user
and sees the post-login bundles.

Everything here degrades safely: if Playwright is not installed, or the browser
cannot be launched or reach the target, it returns an empty result and the
caller keeps whatever the static pass found. It never raises into the caller.
"""

from __future__ import annotations

from urllib.parse import urlparse

from command_bridge.modules import js_vuln_db as db


def available():
    """True when the headless browser engine can be imported."""
    try:
        import playwright.sync_api  # noqa: F401
        return True
    except Exception:               # noqa: BLE001
        return False


def probe_versions(url, headers=None, cookies=None, library_ids=None,
                   timeout_ms=25000, report=None):
    """Return {library_id: version} read from the running page, or {}.

    The browser runs in a SEPARATE PROCESS (see _js_runtime_child.py). Playwright's
    sync API is unreliable off the main thread on some installs — it was raising
    AttributeError, and worse, deadlocking the GIL so the whole UI froze. A child
    process gives it a clean main thread, and here the worker only waits on it
    with a hard timeout (releasing the GIL), so the UI never freezes and the probe
    can never hang forever.

    url         : the page to load (the authenticated landing page is ideal).
    headers     : extra HTTP headers (Authorization, custom) for every request.
    cookies     : {name: value} session cookies to carry into the browser.
    library_ids : only probe these libraries; None probes every known accessor.
    report      : optional progress callback(str).
    """
    say = report or (lambda _l: None)
    exprs = db.runtime_probe_expressions(library_ids)
    if not exprs:
        return {}
    if not available():
        say("    [i] Headless browser (Playwright) not available — skipping "
            "the runtime version check. Install it (pip install playwright && "
            "playwright install chromium) to read window.<lib>.version from "
            "the live page.\n")
        return {}

    import json
    import os
    import subprocess
    import sys
    import tempfile

    child = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "_js_runtime_child.py")
    cfg = {"url": url, "headers": headers or {}, "cookies": cookies or {},
           "exprs": exprs, "timeout_ms": int(timeout_ms)}
    tmp_path = ""
    try:
        fd, tmp_path = tempfile.mkstemp(suffix=".json", prefix="cb_jsrt_")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        # Overall ceiling: the page timeout plus headroom for launch/teardown.
        deadline = timeout_ms / 1000.0 + 25
        proc = subprocess.run(
            [sys.executable, child, tmp_path],
            capture_output=True, text=True, timeout=deadline)
    except subprocess.TimeoutExpired:
        say("    [i] Runtime version check timed out; keeping the static "
            "result.\n")
        return {}
    except Exception as exc:                            # noqa: BLE001
        say(f"    [i] Runtime version check could not start "
            f"({type(exc).__name__}: {exc}); keeping the static result.\n")
        return {}
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except Exception:                           # noqa: BLE001
                pass

    # The child prints one JSON object on the last line.
    data = None
    for line in reversed((proc.stdout or "").splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                data = json.loads(line)
                break
            except Exception:                           # noqa: BLE001
                continue
    if data is None:
        tail = (proc.stderr or "").strip()[-200:]
        say(f"    [i] Runtime version check returned nothing"
            f"{(' (' + tail + ')') if tail else ''}; keeping the static "
            f"result.\n")
        return {}
    if "__error__" in data:
        say(f"    [i] Runtime version check could not run: {data['__error__']}"
            f"; keeping the static result.\n")
        for frame in (data.get("trace") or [])[-4:]:
            say(f"        {frame}\n")
        return {}
    return {k: v for k, v in data.items() if v}
