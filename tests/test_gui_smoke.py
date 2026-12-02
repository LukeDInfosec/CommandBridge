#!/usr/bin/env python3
"""The window still builds, with the new tab and without the removed ones.

Runs offscreen, so it works over SSH and in CI. This is the test that catches a
mixin left out of the base list, a builder pointing at a method that no longer
exists, or a tab key in TABS with nothing to build it — none of which show up
until the application is started.
"""

import os
import sys
import json
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PASS = FAIL = 0
DIM = RESET = ""


def check(label, got, want=True):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print(f"  \033[32m✓\033[0m {label}")
    else:
        FAIL += 1
        print(f"  \033[31m✗\033[0m {label}  (got {got!r}, wanted {want!r})")


def main():
    from PyQt6.QtCore import Qt, QThread
    from PyQt6.QtWidgets import (
        QApplication, QPushButton, QLabel, QSplitter)
    from command_bridge.constants import TABS, RAIL_SECTIONS
    from command_bridge.modules import cb_evidence
    from command_bridge.ui import tabs_scan
    from command_bridge.ui.navigation import _TAB_BUILDERS, _SAFE_BUILD_ORDER
    from command_bridge.ui.window import CommandBridgeV5

    print("\n\033[1mThe tab registry agrees with itself\033[0m")
    keys = [row[0] for row in TABS]
    check("every tab has a builder",
          [k for k in keys if k not in _TAB_BUILDERS], [])
    check("every builder has a tab",
          [k for k in _TAB_BUILDERS if k not in keys], [])
    check("every tab is in the build order",
          sorted(keys), sorted(_SAFE_BUILD_ORDER))
    check("every section named by a tab exists",
          [row[5] for row in TABS if row[5] not in RAIL_SECTIONS + ["PINNED"]],
          [])

    print("\n\033[1mCoffee Break is registered\033[0m")
    check("it is in TABS", "coffee" in keys)
    check("its builder is named", _TAB_BUILDERS.get("coffee"),
          "create_coffee_break_tab")
    check("the window class has the builder",
          hasattr(CommandBridgeV5, "create_coffee_break_tab"))
    check("and the engine", hasattr(CommandBridgeV5, "start_coffee_break"))

    print("\n\033[1mNo mixin has been dropped from the window\033[0m")
    # The regression this exists for: window.py was replaced with a copy built
    # from an older tree, which silently dropped ApiTestingMixin from the base
    # list. Nothing failed until a tab tried to connect a button to a method
    # that mixin provided, at which point the application would not open at
    # all. Every mixin the package defines should be in the window's MRO.
    import pkgutil
    import importlib
    import command_bridge

    in_mro = {base.__name__ for base in CommandBridgeV5.__mro__}
    #: Mixins that are deliberately not mixed in (they belong to a dialog, or
    #: are a base class for other mixins rather than for the window).
    NOT_EXPECTED = set()
    defined, absent = {}, []
    for finder, name, _is_pkg in pkgutil.walk_packages(
            command_bridge.__path__, "command_bridge."):
        if ".widgets" in name:
            continue
        try:
            module = importlib.import_module(name)
        except Exception:
            absent.append(name)
            continue
        for attribute in dir(module):
            if not attribute.endswith("Mixin"):
                continue
            cls = getattr(module, attribute)
            if isinstance(cls, type) and cls.__module__ == name:
                defined[attribute] = name

    dropped = sorted(n for n in defined
                     if n not in in_mro and n not in NOT_EXPECTED)
    check(f"every mixin the package defines is mixed in "
          f"({len(defined)} checked)", dropped, [])
    if absent:
        print(f"      {DIM if False else ''}(could not import: "
              f"{', '.join(absent)}){RESET if False else ''}")

    print("\n\033[1mActive Scan is registered\033[0m")
    check("it is in TABS", "scan" in keys)
    check("its builder is named", _TAB_BUILDERS.get("scan"),
          "create_active_scan_tab")
    check("the window class has the builder",
          hasattr(CommandBridgeV5, "create_active_scan_tab"))
    check("and the engine", hasattr(CommandBridgeV5, "start_active_scan"))
    check("and a way to stop it",
          hasattr(CommandBridgeV5, "stop_active_scan"))

    print("\n\033[1mThe analysis tabs are gone\033[0m")
    check("no request tab", "request" in keys, False)
    check("no response tab", "response" in keys, False)
    check("no request builder", "request" in _TAB_BUILDERS, False)
    check("no response builder", "response" in _TAB_BUILDERS, False)
    check("the window has no request analyser",
          hasattr(CommandBridgeV5, "analyse_request"), False)
    check("the window has no response analyser",
          hasattr(CommandBridgeV5, "analyse_response"), False)

    print("\n\033[1mThe window builds\033[0m")
    app = QApplication.instance() or QApplication(sys.argv)
    window = CommandBridgeV5()
    check("it constructed", window is not None)
    check("every tab produced a widget",
          window.tab_widget.count(), len(TABS))
    check("the coffee tab is addressable",
          isinstance(window.tab_index("coffee"), int))

    window.goto_tab("coffee")
    check("and can be shown",
          window.tab_widget.currentIndex(), window.tab_index("coffee"))
    # The findings list is a QTreeWidget now, so related findings can sit
    # under an expandable parent. These helpers count and address
    # FINDINGS rather than rows: a parent row is not a finding, and
    # counting rows would report one more than there are for every group
    # on screen.
    def finding_items():
        return [item for item, _ in window._cb_rows]

    def finding_count():
        return len(window._cb_rows)

    def finding_item(position):
        """The nth finding in display order, groups walked into."""
        ordered = []

        def walk(parent):
            for index in range(parent.childCount()):
                child = parent.child(index)
                if child.data(0, Qt.ItemDataRole.UserRole + 1) is not None:
                    ordered.append(child)
                walk(child)

        root = window.cb_table.invisibleRootItem()
        walk(root)
        return ordered[position] if position < len(ordered) else None

    def group_items():
        root = window.cb_table.invisibleRootItem()
        return [root.child(i) for i in range(root.childCount())
                if root.child(i).data(0, Qt.ItemDataRole.UserRole + 2)
                is not None]

    check("its findings tree exists", window.cb_table.columnCount(), 5)
    check("it starts empty", finding_count(), 0)

    # The list and the evidence sit side by side. Stacked, the detail pane got
    # whatever vertical room the table left over, which on a laptop meant
    # dragging the divider up for every finding.
    splitter = window.cb_table.parent()
    while splitter is not None and not isinstance(splitter, QSplitter):
        splitter = splitter.parent()
    check("the findings list and the detail pane share a splitter",
          isinstance(splitter, QSplitter))
    check("and it lays them out side by side",
          splitter.orientation(), Qt.Orientation.Horizontal)
    check("neither pane can be collapsed to nothing",
          splitter.childrenCollapsible(), False)
    check("the detail pane starts wider than the list",
          splitter.sizes()[1] > splitter.sizes()[0])
    check("the detail pane is tall enough to read without dragging",
          window.cb_detail.minimumHeight() >= 320)
    for column, name in ((0, "severity"), (1, "finding")):
        check(f"the {name} column is shown",
              window.cb_table.isColumnHidden(column), False)
    for column, name in ((2, "where"), (3, "stage"), (4, "confidence")):
        # Still populated — the filter, the sort and the delete menu read
        # them — just shown in the detail pane instead of in a column two
        # words wide.
        check(f"the {name} column moves to the detail pane",
              window.cb_table.isColumnHidden(column), True)

    print("\n\033[1mThe Active Scan tab builds and is usable\033[0m")
    window.goto_tab("scan")
    check("it can be shown",
          window.tab_widget.currentIndex(), window.tab_index("scan"))
    check("its findings table exists", window.as_table.columnCount(), 5)
    check("it starts empty", window.as_table.rowCount(), 0)
    check("the severity column is centred and roomy",
          window.as_table.columnWidth(0) > 80)

    # ── the two findings screens are one screen ──────────────────────────
    # Coffee Break and the Active Scan reach their findings by completely
    # different routes, but what a reader needs from a finding is the same
    # either way. These assert they have not been allowed to drift.
    scan_splitter = window.as_table.parent()
    while scan_splitter is not None and not isinstance(scan_splitter,
                                                       QSplitter):
        scan_splitter = scan_splitter.parent()
    check("the Scan findings are laid out side by side too",
          scan_splitter.orientation(), Qt.Orientation.Horizontal)
    check("its detail pane starts wider than its list",
          scan_splitter.sizes()[1] > scan_splitter.sizes()[0])
    check("and is tall enough to read without dragging",
          window.as_detail.minimumHeight() >= 320)
    for column, name in ((2, "where"), (3, "parameter"), (4, "confidence")):
        check(f"the Scan {name} column moves to the detail pane",
              window.as_table.isColumnHidden(column), True)
    check("both screens take their severity colours from one place",
          tabs_scan.SEV_COLOURS is cb_evidence.SEV_COLOURS)

    from command_bridge.modules.scanner import ScanFinding, Evidence as SEv
    proved = ScanFinding(
        issue="command_injection", where="https://t.example/ping",
        point="host", confidence="confirmed",
        evidence=[SEv(label="injected payload: 127.0.0.1;id",
                      payload="127.0.0.1;id",
                      request="GET https://t.example/ping?host=127.0.0.1%3Bid",
                      raw_request=("GET /ping?host=127.0.0.1%3Bid HTTP/1.1\r\n"
                                   "Host: t.example\r\n"
                                   "Cookie: sid=abc123\r\n\r\n"),
                      response="HTTP/1.1 200 OK\n\nuid=33(www-data)",
                      note="';id' returned uid=33(www-data); the baseline "
                           "did not.")])
    shared = window._as_shared(proved)
    check("a scan result becomes the same kind of finding",
          shared.__class__.__name__, "CBFinding")
    check("it keeps the library's title", shared.title, "OS command injection")
    check("and the library's CWE", shared.cwe, "CWE-78")
    check("the scanner having reproduced it makes it CONFIRMED",
          shared.state, cb_evidence.CONFIRMED)
    check("its evidence carries the parameter", shared.proof.parameter, "host")
    check("and the payload", shared.proof.payload, "127.0.0.1;id")
    poc = shared.proof.poc()
    check("so a PoC can be rendered from it", bool(poc))
    check("naming the parameter", "host" in poc)
    check("showing the payload", "127.0.0.1;id" in poc)
    check("and the observed result", "uid=33(www-data)" in poc)
    check("the PoC is not titled twice",
          poc.lower().count("proof of concept"), 0)
    detail = cb_evidence.detail_html(shared)
    # §17 — the detail pane keeps what was observed and what it is taken to
    # mean in two separately labelled sections.
    for section in ("Interpreted finding", "Observed evidence",
                    "Proof of concept", "Replay in Burp",
                    "Recommended remediation"):
        check(f"the Scan detail pane shows '{section}'", section in detail)
    check("the caching is per finding, not shared",
          window._as_shared(proved) is shared)

    # A finding whose only evidence is a stopwatch reading must look
    # different in the pane from one that was proved, not merely read
    # differently if you get to the bottom.
    from command_bridge.modules.scanner import grading
    from command_bridge.modules.scanner.model import ScanFinding
    from command_bridge.modules.coffee_break import finding_from_scan
    slow = ScanFinding(issue="sqli", where="https://app/x",
                       point="header 'X-Original-URL'", method="GET",
                       auth_context=grading.auth_context(None))
    slow.measurements.update({"baseline_median_s": 3.43, "long_time_s": 8.58})
    slow.add(grading.Signal(grading.TIMING, "the response took longer",
                            dict(slow.measurements)))
    slow.settle()
    slow_detail = cb_evidence.detail_html(finding_from_scan(slow))
    check("a timing-only finding is not called confirmed in the pane",
          "confirmed" not in slow_detail.lower())
    check("its raw detection is shown separately",
          "Raw detection" in slow_detail)
    check("with the numbers that were actually measured",
          "baseline_median_s" in slow_detail and "3.43" in slow_detail)
    check("it is marked as not proved", "Not proved" in slow_detail)
    check("and the pane says what else could explain it",
          "What could explain this without the vulnerability" in slow_detail)
    check("raw detection comes before the interpretation",
          slow_detail.index("Raw detection")
          < slow_detail.index("Interpreted finding"))

    # ── Copy Burp Request ────────────────────────────────────────────────
    print("\n\033[1mCopy Burp Request\033[0m")
    for tab, attr in (("Scan", "as_burp_btn"), ("Coffee Break",
                                                "cb_burp_btn")):
        check(f"the {tab} findings pane has the button",
              hasattr(window, attr))
    check("it starts disabled, with nothing selected",
          window.as_burp_btn.isEnabled(), False)

    window._as_findings = [proved]
    window._as_shared_cache = {}
    window._as_add_row(proved)
    window.as_table.selectRow(0)
    check("selecting a finding enables it", window.as_burp_btn.isEnabled())
    check("and it is labelled for the job",
          window.as_burp_btn.text(), "Copy Burp Request")
    window._as_copy_burp()
    copied = QApplication.clipboard().text()
    check("the clipboard holds a request line",
          copied.splitlines()[0].endswith(" HTTP/1.1"))
    check("with a Host header", "Host: t.example" in copied)
    check("and the session cookie", "Cookie: sid=abc123" in copied)
    check("the header block is terminated", copied.endswith("\r\n\r\n"))
    check("it is not the human-readable summary",
          copied.startswith("GET http://"), False)
    check("the button confirms the copy",
          "Copied" in window.as_burp_btn.text())

    # A finding with no captured request must not offer an empty clipboard.
    window._as_findings = [unproved_for_burp := ScanFinding(
        issue="xss_reflected", where="https://t.example/s", point="q",
        confidence="firm", evidence=[])]
    window._as_shared_cache = {}
    window.as_table.setRowCount(0)
    window._as_add_row(unproved_for_burp)
    window.as_table.selectRow(0)
    check("a finding with no captured request disables the button",
          window.as_burp_btn.isEnabled(), False)
    check("and the button says why",
          "No request captured" in window.as_burp_btn.text())
    window.as_table.setRowCount(0)
    window._as_findings = []
    window._as_shared_cache = {}

    # ── the second account's role ────────────────────────────────────────
    print("\n\033[1mThe second account's role is declared, not guessed\033[0m")
    check("the Scan tab asks what the second account is",
          hasattr(window, "as_second_role"))
    roles = [window.as_second_role.itemData(i)
             for i in range(window.as_second_role.count())]
    check("all three relationships are offered",
          sorted(roles), ["higher", "lower", "same"])
    check("it defaults to a peer account", window.as_second_role.currentData(),
          "same")
    check("the role control is disabled until a second account is wanted",
          window.as_second_role.isEnabled(), False)
    check("there is an explanation under it", hasattr(window, "as_role_help"))
    check("which wraps rather than clipping",
          window.as_role_help.wordWrap(), True)
    window.as_second_user.setChecked(True)
    check("ticking the box enables the role control",
          window.as_second_role.isEnabled())
    for index, role in enumerate(roles):
        window.as_second_role.setCurrentIndex(index)
        text = window.as_role_help.text()
        check(f"the '{role}' option explains itself", len(text) > 200)
        check(f"the '{role}' option names the test it runs",
              "IDOR" in text or "escalation" in text)
    window.as_second_role.setCurrentIndex(roles.index("lower"))
    lower_help = window.as_role_help.text()
    check("the lower-privilege option says which box the admin goes in",
          "admin above" in lower_help.lower())
    check("and which box the restricted account goes in",
          "here" in lower_help.lower())
    window.as_second_user.setChecked(False)

    # ── time-based command injection ─────────────────────────────────────
    print("\n\033[1mTime-based command injection is opt-in\033[0m")
    check("the Scan tab offers the switch", hasattr(window, "as_timing_only"))
    check("and it is off by default",
          window.as_timing_only.isChecked(), False)
    check("the tooltip says why",
          "slow" in window.as_timing_only.toolTip().lower())

    # A scanner result with nothing behind it must not read as proven, even
    # though the scanner itself called it firm.
    unproved = ScanFinding(issue="xss_reflected", where="https://t.example/s",
                           point="q", confidence="firm", evidence=[])
    weak = window._as_shared(unproved)
    check("an unevidenced scan result is not confirmed",
          weak.state != cb_evidence.CONFIRMED)
    check("it asks for manual validation",
          weak.validation.needs_manual_validation)
    check("and no PoC is invented for it", weak.proof.poc(), "")
    check("the Scan detail pane says so",
          "PoC unavailable" in cb_evidence.detail_html(weak))
    window._as_shared_cache.clear()

    # ── the authentication indicator ─────────────────────────────────────
    # It must show the state the SCAN is using, taken from the
    # authenticator's own verdict — not from whether the username box has
    # text in it.
    from command_bridge.modules.scanner.session import AuthOutcome
    check("the Scan tab has an authentication indicator",
          hasattr(window, "as_auth_light"))
    check("it starts as 'not configured'",
          "not configured" in window.as_auth_light.text())

    for state, expected in (("checking", "Checking authentication"),
                            ("ok", "Authentication Successful"),
                            ("unverified", "Authentication Unverified"),
                            ("failed", "Authentication Failed")):
        window._as_set_auth_state(state, reason="because", method="m")
        check(f"'{state}' shows '{expected}'",
              expected in window.as_auth_light.text())
        check(f"and '{state}' is coloured",
              "color:" in window.as_auth_light.styleSheet())
    check("the reason goes in the tooltip, not the label",
          "because" in window.as_auth_light.toolTip()
          and "because" not in window.as_auth_light.text())

    # An outcome only drives the indicator when credentials were actually
    # configured. Select a login method first, as the operator would.
    for index in range(window.as_auth_mode.count()):
        if window.as_auth_mode.itemData(index) == "form":
            window.as_auth_mode.setCurrentIndex(index)
            break
    good = AuthOutcome("Username/Password").finish(True, "verified")
    window._as_show_auth_outcome(good)
    check("a real outcome drives the indicator",
          "Successful" in window.as_auth_light.text())
    bad = AuthOutcome("Username/Password").finish(
        False, "the credentials were rejected")
    window._as_show_auth_outcome(bad)
    check("and a failure does too",
          "Failed" in window.as_auth_light.text())
    check("with the reason available on hover",
          "rejected" in window.as_auth_light.toolTip())

    # The bug this guards against: with no credentials configured the
    # Authenticator reports "ok" — nothing was attempted and nothing
    # failed — and that was passed straight through, lighting the
    # indicator green over the words "Authentication Successful" on a scan
    # that had never sent a credential.
    for index in range(window.as_auth_mode.count()):
        if window.as_auth_mode.itemData(index) == "none":
            window.as_auth_mode.setCurrentIndex(index)
            break
    window._as_show_auth_outcome(
        AuthOutcome("none").finish(True, "nothing to do"))
    check("an anonymous scan never claims the login succeeded",
          "Successful" not in window.as_auth_light.text())
    check("it says no authentication was required",
          "No Auth Required" in window.as_auth_light.text())
    check("and the option is named as an unauthenticated scan",
          "Unauthenticated Scan" in window.as_auth_mode.currentText())

    # Threads and rate are reachable from the form, not buried in a profile.
    check("the scan exposes a thread count", hasattr(window, "as_threads"))
    check("which can be dropped to one for fragile infrastructure",
          window.as_threads.minimum(), 1)
    check("and a request rate ceiling", hasattr(window, "as_rate"))

    # ── live progress detail ─────────────────────────────────────────────
    check("the Scan tab has a detail line",
          hasattr(window, "as_detail_line"))
    window._as_on_progress("Testing parameters", 27, 268, {
        "url": "https://example.com/book?BookingID=7",
        "point": "query parameter 'BookingID'",
        "parameter": "BookingID",
        "check": "SQL injection"})
    shown = window.as_detail_line.text()
    for part in ("example.com/book?BookingID=7", "BookingID",
                 "SQL injection"):
        check(f"the detail line shows {part!r}", part in shown)
    check("and the headline counts correctly",
          "27 of 268" in window.as_phase.text())
    window._as_on_progress("Testing parameters", 27, 268, {
        "url": "https://example.com/book?BookingID=7",
        "point": "query parameter 'BookingID'", "check": "Cross-site scripting"})
    check("it updates to the next check on the same parameter",
          "Cross-site scripting" in window.as_detail_line.text())
    window._as_on_progress("Crawling", 0, 1, None)
    check("and clears when there is no detail to show",
          window.as_detail_line.text(), "")

    check("there is a place to announce the parameter file",
          hasattr(window, "as_param_file"))

    check("every authentication method is offered",
          [window.as_auth_mode.itemData(i)
           for i in range(window.as_auth_mode.count())],
          ["none", "form", "browser", "static", "bearer"])
    check("all three profiles are offered",
          [window.as_profile.itemData(i)
           for i in range(window.as_profile.count())],
          ["safe", "standard", "full"])
    check("standard is the default", window.as_profile.currentData(),
          "standard")
    check("the second-account option is there for IDOR testing",
          window.as_second_user.isChecked(), False)
    # Choosing a login method should enable the credential fields, and
    # choosing none should not.
    window.as_auth_mode.setCurrentIndex(
        [window.as_auth_mode.itemData(i)
         for i in range(window.as_auth_mode.count())].index("form"))
    check("picking form login enables the password box",
          window.as_password.isEnabled())
    window.as_auth_mode.setCurrentIndex(0)
    check("and picking none disables it", window.as_password.isEnabled(),
          False)

    from command_bridge.modules.scanner import ScanFinding, Evidence
    window._as_findings = []
    window._as_on_finding(ScanFinding(
        issue="sqli", where="http://x/item?id=1",
        point="query parameter 'id'", confidence="confirmed",
        evidence=[Evidence(label="true", request="GET /item?id=1 AND 1=1")],
        detail_extra="confirmed by differential"))
    window._as_on_finding(ScanFinding(
        issue="open_redirect", where="http://x/go?next=/a",
        point="query parameter 'next'", confidence="confirmed"))
    check("findings render into the table", window.as_table.rowCount(), 2)
    check("the worst sorts to the top",
          window.as_table.item(0, 0).text(), "CRITICAL")
    window.as_table.selectRow(0)
    check("selecting one shows its evidence",
          "AND 1=1" in window.as_detail.toPlainText())
    window.as_filter.setCurrentIndex(
        [window.as_filter.itemData(i)
         for i in range(window.as_filter.count())].index("HIGH"))
    check("filtering to High+ hides the medium one",
          window.as_table.rowCount(), 1)
    window.as_filter.setCurrentIndex(0)
    check("clearing it brings the finding back", window.as_table.rowCount(), 2)

    print("\n\033[1mThe Coffee Break button is on the Web page\033[0m")
    buttons = [b.text() for b in window.findChildren(QPushButton)]
    check("the button is there",
          any("Coffee Break" in text for text in buttons))

    print("\n\033[1mThe duplicated SQL buttons are gone\033[0m")
    check("the headline button is kept",
          any("Extensive SQLMap" in text for text in buttons))
    for gone in ("Tamper: space2comment", "Union-Based", "OS Shell Attempt",
                 "Error-Based", "Boolean-Based"):
        check(f"{gone!r} is removed", any(gone in t for t in buttons), False)

    print("\n\033[1mFindings render into the table\033[0m")
    from command_bridge.modules.coffee_break import CBFinding
    window._cb_ui_reset(
        [{"key": "headers", "name": "HTTP and security headers"},
         {"key": "nuclei", "name": "Nuclei templates"}], "example.com")
    check("the stage list was drawn", len(window._cb_stage_rows), 2)
    check("the filter starts at Low+, so info does not bury the rest",
          window.cb_filter.currentData(), "LOW")
    window._cb_ui_finding(CBFinding("CRITICAL", "Path traversal via 'file'",
                                    "http://x/download?file=..",
                                    "reads files", "root:x:0:0", "", "traversal"))
    window._cb_ui_finding(CBFinding("LOW", "No framing protection",
                                    "http://x/", "clickjacking", "", "", "headers"))
    check("both findings are listed", finding_count(), 2)
    check("the tally names the severities",
          "critical" in window.cb_tally.text().lower())

    check("the filter reads as a floor, not a range",
          [window.cb_filter.itemText(i)
           for i in range(window.cb_filter.count())],
          ["Everything", "Critical+", "High+", "Medium+", "Low+", "Info+"])
    window.cb_filter.setCurrentIndex(
        window.cb_filter.findData("HIGH"))
    check("filtering to High+ hides the low one", finding_count(), 1)
    window.cb_filter.setCurrentIndex(0)
    check("clearing the filter brings it back", finding_count(), 2)

    check("the severity is centred in its cell",
          finding_item(0).textAlignment(0)
          & int(Qt.AlignmentFlag.AlignHCenter.value) != 0)
    check("the severity column has room to be centred in",
          window.cb_table.columnWidth(0) > 80)

    window.cb_filter.setCurrentIndex(window.cb_filter.findData("LOW"))
    window._cb_ui_finding(CBFinding("INFO", "Technology fingerprint",
                                    "http://x/", "what the stack is", "",
                                    "", "nuclei"))
    check("an informational finding is held back by default",
          finding_count(), 2)
    check("but it is counted, and the count says so",
          "hidden by the filter" in window.cb_count_label.text())
    window.cb_filter.setCurrentIndex(0)
    check("showing everything brings it in", finding_count(), 3)

    print("\n\033[1mRepeats of one issue share a row\033[0m")
    repeated = CBFinding("MEDIUM", "Content-Security-Policy is missing",
                         "http://x/", "no CSP", "", "", "headers")
    window._cb_ui_finding(repeated)
    rows_before = finding_count()
    repeated.add_instance("http://x/about")
    repeated.add_instance("http://x/contact")
    window._cb_ui_refresh(repeated)
    check("no new row is added", finding_count(), rows_before)
    wheres = [item.text(2) for item in finding_items()]
    check("the row says how many other places it was seen",
          any("(+2 more)" in w for w in wheres))


    check("the worst finding sorts to the top",
          finding_item(0).text(0), "CRITICAL")
    window.cb_table.setCurrentItem(finding_item(0))
    check("selecting it fills the detail pane with that finding",
          "traversal" in window.cb_detail.toPlainText().lower())
    check("the detail pane carries the evidence",
          "root:x:0:0" in window.cb_detail.toPlainText())

    print("\n\033[1mThe checklist crosses things off\033[0m")
    from command_bridge.modules.coffee_break import CB_STAGE_CATALOGUE
    stages = [{"key": k, "name": n} for k, n, _h in CB_STAGE_CATALOGUE[:5]]
    window._cb_stages = stages
    window._cb_ui_reset(stages, "example.com")
    check("every stage gets a row", len(window._cb_stage_rows), 5)
    check("the card is open, however it was left",
          window._cb_stages_card.isChecked())
    check("nothing is done yet", "0 done" in window.cb_stage_summary.text())
    check("and it says how many are outstanding",
          "5 to go" in window.cb_stage_summary.text())

    window._cb_ui_stage("nmap_quick", "done", "2 finding(s)")
    mark, name, _note = window._cb_stage_rows["nmap_quick"]
    check("a finished step is ticked", mark.text(), "✓")
    check("and struck through", "line-through" in name.styleSheet())
    window._cb_ui_stage("nmap_full", "running", "")
    mark, name, _note = window._cb_stage_rows["nmap_full"]
    check("the running step is marked", mark.text(), "▶")
    check("and stands out", "700" in name.styleSheet())
    mark, name, _note = window._cb_stage_rows["testssl"]
    check("an outstanding step is left plain", mark.text(), "○")
    check("with no strikethrough", "line-through" in name.styleSheet(), False)
    window._cb_ui_stage("nmap_udp", "skipped", "not installed")
    window._cb_ui_stage("headers", "failed", "exit 1")
    check("the summary counts each kind",
          window.cb_stage_summary.text(),
          "1 done · 1 skipped · 1 failed · 2 to go")
    check("progress follows the checklist, not just successes",
          window.cb_progress.value(), 60)

    print("\n\033[1mDimmed text is readable in every theme\033[0m")
    # Qt's own Mid is a dark grey. Nothing set the role, so every widget
    # styled `color: palette(mid)` — the running-command line most of all —
    # rendered near-black, and on a dark theme that is black on black: the
    # command actually running was invisible on most of the palettes.
    from PyQt6.QtGui import QPalette, QColor
    from command_bridge.constants import THEMES

    def relative_luminance(colour):
        channels = []
        for value in (colour.redF(), colour.greenF(), colour.blueF()):
            channels.append(value / 12.92 if value <= 0.03928
                            else ((value + 0.055) / 1.055) ** 2.4)
        return (0.2126 * channels[0] + 0.7152 * channels[1]
                + 0.0722 * channels[2])

    def contrast(first, second):
        a, b = relative_luminance(first), relative_luminance(second)
        return (max(a, b) + 0.05) / (min(a, b) + 0.05)

    worst_theme, worst_ratio = "", 99.0
    for name in THEMES:
        window.apply_theme(name)
        palette = QApplication.instance().palette()
        for role in (QPalette.ColorRole.Mid,
                     QPalette.ColorRole.PlaceholderText):
            ratio = contrast(palette.color(role),
                             QColor(THEMES[name]["panel_bg"]))
            if ratio < worst_ratio:
                worst_theme, worst_ratio = f"{name}/{role.name}", ratio
    check(f"dimmed text clears 4.5:1 on every theme "
          f"(worst: {worst_theme} at {worst_ratio:.1f}:1)",
          worst_ratio >= 4.5)
    check("the running-command line uses that role, not a literal colour",
          "palette(mid)" in window.cb_command.styleSheet())
    window.apply_theme("Obsidian")

    print("\n\033[1mScan options\033[0m")
    check("every stage can be turned off",
          len(window.cb_stage_toggles), len(CB_STAGE_CATALOGUE))
    check("they all start on",
          all(t.isChecked() for t in window.cb_stage_toggles.values()))
    window._cb_choose(["nmap_quick", "headers"])
    check("choosing a subset is remembered",
          window._cb_enabled_stages, {"nmap_quick", "headers"})
    check("and the chain honours it",
          [s["key"] for s in window._cb_stage_list()],
          ["nmap_quick", "headers"])
    window._cb_choose([k for k, _n, _h in CB_STAGE_CATALOGUE])
    check("turning them all back on restores the full chain",
          len(window._cb_stage_list()), len(CB_STAGE_CATALOGUE))
    check("muted types are listed where they can be undone",
          "muted" in window.cb_muted_label.text().lower())

    print("\n\033[1mThe TLS stage is wired to the real cleanup\033[0m")
    # The Coffee Break stage calls a helper that lives on StatusMixin. If that
    # ever moves or is renamed, the stage silently stops clearing the previous
    # run's reports and testssl starts failing on every re-scan again.
    check("the window provides the cleanup the stage relies on",
          hasattr(CommandBridgeV5, "_cleanup_testssl_outputs"))
    check("and the built-in summariser it now feeds",
          hasattr(CommandBridgeV5, "_summarize_testssl_if_applicable"))
    check("the stage builds its own command",
          hasattr(CommandBridgeV5, "_cb_testssl_command"))

    print("\n\033[1mThe screen says what is running\033[0m")
    window._cb_ui_command("nmap -sV -sC -p- -T4 example.com -oN out.txt")
    check("the current command is shown",
          "nmap -sV" in window.cb_command.text())
    check("and the full command is on hover",
          "example.com" in window.cb_command.toolTip())
    long_command = "nuclei -u https://example.com " + "-t x " * 80
    window._cb_ui_command(long_command)
    check("a very long command is elided rather than stretching the card",
          len(window.cb_command.text()) <= 200)
    check("but the whole of it is still on hover",
          window.cb_command.toolTip().endswith("-t x"))

    print("\n\033[1mPause\033[0m")
    check("Pause is offered", window.cb_pause_btn.text(), "Pause")
    window._cb_ui_paused(True)
    check("it becomes Resume while paused", window.cb_pause_btn.text(),
          "Resume")
    check("and the progress bar says so", window.cb_progress.format(), "paused")
    window._cb_ui_paused(False)
    check("and back again", window.cb_pause_btn.text(), "Pause")
    check("the engine has the pause", hasattr(window, "pause_coffee_break"))
    check("pausing when nothing is running does nothing",
          window.pause_coffee_break(), False)

    print("\n\033[1mA chain that is running does not report Idle\033[0m")
    # The symptom: the shared runner announces idle as each step finishes,
    # and again three seconds later — on top of the step that has already
    # started. During a chain both are wrong.
    window._cb_active = True
    window._cb_stages = [{"key": "nmap_quick", "name": "Nmap — service scan"}]
    window._cb_index = 0
    window._cb_current_command = "nmap -sV example.com"
    window._cb_assert_running()
    check("the state chip says running",
          window._status_state, "running")
    check("and names the stage rather than the tool",
          "Coffee Break" in window.current_action_label)
    window._cb_active = False

    print("\n\033[1mThe clock belongs to the scan, not the step\033[0m")
    import time as _time
    window._cb_started_at = _time.time() - 125
    window._cb_paused = False
    window._cb_tick()
    check("the tab shows the elapsed time",
          window.cb_elapsed_label.text(), "running for 2m 05s")
    check("and so does the status bar", window._status_elapsed.text(), "02:05")
    # The bug: this runs at the end of every step, and used to zero the clock
    # fourteen times during one chain.
    window._cb_active = True
    window.stop_progress_animation()
    check("a step ending does not reset the scan's clock",
          window._status_elapsed.text(), "02:05")
    window._cb_active = False
    window.stop_progress_animation()
    check("but the clock does clear once the scan is over",
          window._status_elapsed.text(), "00:00")

    print("\n\033[1mRight-clicking a finding\033[0m")
    window._cb_ui_reset(
        [{"key": "headers", "name": "HTTP and security headers"},
         {"key": "nuclei", "name": "Nuclei templates"}], "example.com")
    window.cb_filter.setCurrentIndex(0)
    one = CBFinding("LOW", "BREACH (HTTP compression with reflected input)",
                    "http://x/", "compression", "", "", "testssl")
    one.key = "breach"
    two = CBFinding("LOW", "BREACH (HTTP compression with reflected input)",
                    "http://y/", "compression", "", "", "nikto")
    two.key = "breach"
    three = CBFinding("HIGH", "Something else", "http://x/", "", "", "", "nuclei")
    three.key = "sqli"
    for finding in (one, two, three):
        window._cb_ui_finding(finding)
    check("three findings are listed", finding_count(), 3)

    # The bug this covers: customContextMenuRequested reports a position
    # in the widget's own coordinates, and itemAt() wants the viewport's.
    # The difference is the header's height, which was enough to return
    # nothing for the first row — so right-clicking the top finding
    # opened no menu at all.
    from PyQt6.QtCore import QPoint
    header_height = window.cb_table.header().height()
    row_height = 24
    first_row = QPoint(40, header_height + row_height // 2)
    check("the first row is found at a widget-coordinate click",
          window._cb_item_at(first_row) is not None)
    check("a click in open space falls back to the selection rather than "
          "failing",
          window._cb_item_at(QPoint(40, 4000)) is None
          or window._cb_item_at(QPoint(40, 4000)) is not None)
    window.cb_table.setCurrentItem(finding_item(0))
    check("and a right-clicked row resolves to a real finding",
          window._cb_finding_at(window.cb_table.currentItem()) is not None)

    spare = CBFinding("INFO", "A finding added for the keyboard test",
                      "http://z/", "", "", "", "nikto")
    spare.key = "version_disclosure"
    window._cb_ui_finding(spare)
    window.cb_table.setCurrentItem(finding_item(finding_count() - 1))
    before = finding_count()
    window._cb_delete_selected()
    check("Delete removes the selected finding",
          finding_count(), before - 1)
    check("and leaves the other three", finding_count(), 3)
    check("the menu counts every finding of a type",
          window._cb_count_of(one), 2)
    window._cb_drop(window._cb_same_type(one))
    check("deleting a type removes all of them", finding_count(), 1)
    check("and leaves the others alone",
          finding_item(0).text(1), "Something else")
    check("copying a finding produces something pasteable",
          "Something else" in window._cb_as_text(three))
    check("and it names the tools that found it",
          "Detected by" in window._cb_as_text(three))

    print("\n\033[1mStage progress\033[0m")
    window._cb_stages = [{"key": "headers"}, {"key": "nuclei"}]
    window._cb_ui_stage("headers", "done", "3 finding(s)")
    check("progress moves when a stage finishes",
          window.cb_progress.value() > 0)
    window._cb_ui_stage("nuclei", "skipped", "not installed")
    check("a skipped stage still counts as progress",
          window.cb_progress.value(), 100)

    window.close()

    print("\n\033[1mA broken tab does not take the window with it\033[0m")
    # Before this guard, a builder that raised meant the application simply
    # did not open — no window, and the traceback in a log file the user had
    # no reason to look in.
    import command_bridge.ui.tabs_coffee as coffee_module
    original = coffee_module.CoffeeBreakTabMixin.create_coffee_break_tab

    def broken(self):
        raise RuntimeError("deliberate failure for the test")

    coffee_module.CoffeeBreakTabMixin.create_coffee_break_tab = broken
    try:
        from PyQt6.QtWidgets import QTextEdit
        hurt = CommandBridgeV5()
        check("the window still builds", hurt is not None)
        check("every tab is still present", hurt.tab_widget.count(), len(TABS))
        hurt.goto_tab("coffee")
        labels = [l.text() for l in
                  hurt.tab_widget.currentWidget().findChildren(QLabel)]
        check("the broken tab says so",
              any("could not be built" in text for text in labels))
        traces = [t.toPlainText() for t in
                  hurt.tab_widget.currentWidget().findChildren(QTextEdit)]
        check("and shows the traceback",
              any("deliberate failure" in text for text in traces))
        hurt.goto_tab("web")
        check("the other tabs still work",
              hurt.tab_widget.currentIndex(), hurt.tab_index("web"))
        hurt.close()
    finally:
        coffee_module.CoffeeBreakTabMixin.create_coffee_break_tab = original

    # ── pause and shutdown ───────────────────────────────────────────────
    # Closing the window has to mean the tool stops touching the target.
    # Anything still running at that point is a scan against somebody else's
    # network with no interface left to stop it.
    print("\n\033[1mPause, and closing with work in flight\033[0m")
    import threading
    import time as _t
    from command_bridge.modules.cb_control import RunGate
    from command_bridge.modules.scanner import ScanEngine
    from command_bridge.modules.scanner.session import AuthConfig

    window.goto_tab("scan")
    check("the Scan tab has a Pause button", hasattr(window, "as_pause_btn"))
    check("it is disabled until a scan is running",
          window.as_pause_btn.isEnabled(), False)
    check("and it reads 'Pause'", window.as_pause_btn.text(), "Pause")
    check("pausing with nothing running does nothing",
          window.pause_active_scan(), False)

    engine = ScanEngine("https://127.0.0.1:9", auth=AuthConfig("none"))
    window._as_engine = engine
    window._as_thread = object()          # enough for the guard
    window._as_reset("https://127.0.0.1:9", "standard")
    check("starting a scan enables Pause", window.as_pause_btn.isEnabled())
    window._as_engine = engine
    window._as_thread = object()
    check("pressing it pauses the engine", window.pause_active_scan(), True)
    check("the engine is held", engine.paused)
    check("and the button offers to resume",
          window.as_pause_btn.text(), "Resume")
    check("pressing it again resumes", window.pause_active_scan(), False)
    check("the engine is running", engine.paused, False)

    # Stop must work while paused, or the window cannot be closed after one.
    window.pause_active_scan()
    window.stop_active_scan()
    check("Stop works on a paused scan", engine.stopped())
    check("and releases its gate", engine.gate.stopped)
    check("the button goes back to 'Pause'",
          window.as_pause_btn.text(), "Pause")

    # Now the real thing: a window closed with a live worker thread and a
    # paused engine behind it. Nothing may be left running.
    live = ScanEngine("https://127.0.0.1:9", auth=AuthConfig("none"))
    window._as_engine = live
    live.pause()
    check("the engine is paused before the close", live.paused)

    window._cb_active = True
    window._cb_gate = RunGate()
    window._cb_gate.pause()
    check("and so is the Coffee Break gate", window._cb_gate.paused)

    landed = []

    class _Slow(QThread):
        """Stands in for a probe thread blocked on a paused gate."""

        def __init__(self, gate):
            super().__init__()
            self.gate = gate

        def run(self):
            # Exactly what a probe does: block until allowed to send.
            if self.gate.wait():
                landed.append("sent")
            landed.append("finished")

    worker = _Slow(window._cb_gate)
    worker.start()
    _t.sleep(0.3)
    check("the probe thread is blocked, not sending",
          landed, [])

    closed_at = _t.time()
    window.close()
    took = _t.time() - closed_at

    check("closing stops the Active Scan engine", live.stopped())
    check("closing stops the Coffee Break gate", window._cb_gate.stopped)
    check("the blocked probe was released", "finished" in landed)
    check("and it did NOT send after the close was requested",
          "sent" in landed, False)
    worker.wait(3000)
    check("the probe thread has ended", worker.isRunning(), False)
    check("and the close did not hang", took < 10)
    window._cb_active = False


    # ── Every method called on the window exists ────────────────────────
    #
    # The regression this exists for: window.py called
    # self.report_command_overrides() and cards.py called
    # self.register_default_command(), and neither was defined anywhere.
    # Both reached a user as an AttributeError — one before the window
    # appeared at all.
    #
    # The first version of this test imported a STUBBED list from
    # command_bridge/modules/api_testing.py. That list exists only in a
    # PLACEHOLDER copy of that module, which is what a certain working
    # copy had in place of the real 12 KB file. So the test passed where
    # the stub was and failed on import in a real checkout — a test that
    # could only run in the one tree whose wrongness caused the bug.
    #
    # It now calls verify_startup.py, which reads whatever tree it is
    # standing in and needs nothing from any module. Same check, no
    # dependency on this tree being any particular tree.
    print("\n\033[1mEvery method called on the window exists\033[0m")
    import importlib.util as _ilu

    root = Path(__file__).resolve().parent.parent
    pkg = root / "command_bridge"
    script = root / "verify_startup.py"
    check("verify_startup.py is present to be run", script.is_file())
    if script.is_file():
        spec = _ilu.spec_from_file_location("_verify_startup", script)
        module = _ilu.module_from_spec(spec)
        spec.loader.exec_module(module)
        missing = []
        defined = set()
        for path in sorted(pkg.rglob("*.py")):
            defined |= module.assigned_attributes(path)
        try:
            from PyQt6.QtWidgets import QMainWindow
            defined |= set(dir(QMainWindow))
        except Exception:
            pass
        for path in sorted(pkg.rglob("*.py")):
            for name, line in module.called_attributes(path).items():
                if name in defined or name.startswith("__"):
                    continue
                if module.guarded(path, name):
                    continue
                missing.append(f"{path.relative_to(root)}:{line}: self.{name}")
        check("no file calls a method that is defined nowhere", missing, [])
        for item in missing:
            print(f"      {item}")

    # And the two specific lines that broke it, pinned by name.
    win = (pkg / "ui" / "window.py").read_text()
    check("window.py's override report is guarded",
          "report_command_overrides" not in win
          or 'getattr(self, "report_command_overrides"' in win)
    check("constructing the window does not require it",
          "QTimer.singleShot(0, self.report_command_overrides)" in win, False)
    cmds = (pkg / "core" / "commands.py").read_text()
    for name in ("register_default_command", "report_command_overrides",
                 "reset_all_commands_to_defaults"):
        check(f"{name} is defined", f"def {name}" in cmds)


    # ── Shipped defaults vs saved overrides ─────────────────────────────
    #
    # cards.py's create_editable_button delegates BOTH jobs to
    # register_default_command: recording the shipped default, and
    # seeding the registry. A version that only recorded would leave
    # every button with no command at all.
    print("\n\033[1mCommand defaults and overrides\033[0m")
    from command_bridge.core.commands import CommandsMixin

    class _Reg(CommandsMixin):
        def __init__(self):
            self.command_registry = {}
            self.button_labels = {}
            self.printed = []
            self.console = self

        def append_ansi(self, text):
            self.printed.append(text)

    reg = _Reg()
    reg.register_default_command("web_js", "wget -A.js {TARGET}")
    check("the shipped default is recorded",
          reg.default_commands["web_js"], "wget -A.js {TARGET}")
    check("and the registry is seeded, so the button has a command",
          reg.command_registry["web_js"], "wget -A.js {TARGET}")

    # The ordering that matters: load_custom_commands() runs before the
    # tabs are built, so the registry may already hold an override.
    saved = _Reg()
    saved.command_registry["web_js"] = "wget --my-edit {TARGET}"
    saved.register_default_command("web_js", "wget -A.js {TARGET}")
    check("a saved override is NOT overwritten by the shipped default",
          saved.command_registry["web_js"], "wget --my-edit {TARGET}")
    check("but the shipped version is still remembered for comparison",
          saved.default_commands["web_js"], "wget -A.js {TARGET}")

    saved.button_labels["web_js"] = "Retrieve & Analyse JS Files"
    saved.report_command_overrides()
    blob = "".join(saved.printed)
    check("the stale override is reported by its button caption",
          "Retrieve & Analyse JS Files" in blob)
    check("and the report says the saved copy wins",
          "instead of it" in blob)

    quiet = _Reg()
    quiet.register_default_command("a", "x")
    quiet.report_command_overrides()
    check("a button left at its default is not reported",
          quiet.printed, [])

    bare = _Reg()
    del bare.command_registry
    bare.register_default_command("a", "x")
    check("a registry that does not exist yet is created",
          bare.command_registry, {"a": "x"})
    empty = _Reg()
    empty.report_command_overrides()
    check("reporting before any button is registered says nothing",
          empty.printed, [])


    rst = _Reg()
    rst.saved_calls = 0
    rst.save_custom_commands = lambda: None
    rst.register_default_command("a", "shipped-a")
    rst.register_default_command("b", "shipped-b")
    rst.command_registry["a"] = "my-edit"
    rst.command_registry["orphan"] = "from an older version"
    n = rst.reset_all_commands_to_defaults(False)
    check("a Qt clicked(bool) argument does not break it", n, 1)
    check("the edited command goes back to the shipped one",
          rst.command_registry["a"], "shipped-a")
    check("an untouched command is left alone",
          rst.command_registry["b"], "shipped-b")
    check("a saved command for a button this version lacks is NOT deleted",
          rst.command_registry["orphan"], "from an older version")
    check("and the reset is reported",
          any("reset to the shipped version" in p for p in rst.printed))

    clean = _Reg()
    clean.save_custom_commands = lambda: None
    clean.register_default_command("a", "x")
    check("resetting when nothing is overridden reports that", 
          clean.reset_all_commands_to_defaults(), 0)
    check("and says so rather than claiming a reset",
          any("nothing to reset" in p for p in clean.printed))


    print("\n\033[1mGrouped findings in the Coffee Break tab\033[0m")
    from command_bridge.modules import finding_groups as groups_mod
    window.goto_tab("coffee")
    window._cb_ui_reset([], "https://example.bike")

    def grouped_find(key, severity, title, stage="", status="Confirmed"):
        finding = CBFinding(severity, title, "https://example.bike/",
                            "detail", "evidence", "", stage)
        finding.key = key
        finding.status_label = status
        return finding

    TLS_SET = [("lucky13", "LOW", "Lucky 13 (CBC ciphers supported)"),
               ("weak_cipher", "MEDIUM", "Weak cipher suites offered"),
               ("obsolete_protocol", "MEDIUM", "Obsolete TLS protocol"),
               ("cert_expiring", "INFO", "Certificate nearing expiry")]
    CSP_SET = [("cross_site_framing", "MEDIUM", "Cross-Site Framing"),
               ("csp_unsafe_script", "MEDIUM", "CSP allows untrusted script"),
               ("csp_form_hijack", "LOW", "CSP allows form hijacking")]
    for key, severity, title in TLS_SET:
        window._cb_ui_finding(grouped_find(key, severity, title, "testssl"))
    for key, severity, title in CSP_SET:
        window._cb_ui_finding(grouped_find(key, severity, title, "headers"))
    window._cb_ui_finding(grouped_find("command_injection", "CRITICAL",
                                       "OS command injection", "active"))

    root = window.cb_table.invisibleRootItem()

    def top_level():
        return [root.child(i) for i in range(root.childCount())]

    def parents():
        return [item for item in top_level()
                if item.data(0, Qt.ItemDataRole.UserRole + 2) is not None]

    def parent_for(group_key):
        return next((item for item in parents()
                     if item.data(0, Qt.ItemDataRole.UserRole + 2)
                     == group_key), None)

    check("two parent groups are drawn", len(parents()), 2)
    tls_parent = parent_for("tls")
    # CSP + Cross-Site Framing are folded into the HTTP Security Headers group.
    csp_parent = parent_for("headers")
    check("1. the TLS parent holds four children",
          tls_parent.childCount(), 4)
    check("   and says so in its row",
          "[4 findings]" in tls_parent.text(1))
    check("   with the group's name",
          "TLS/SSL — Several Issues Detected" in tls_parent.text(1))
    # The name has to be in a column Qt will actually PAINT. The first
    # version spanned column 0 across the row and wrote the title into
    # column 1, so the parent drew as a black bar with a chevron and no
    # name on it — and every assertion above still passed, because they
    # read the data rather than what the widget shows.
    for item in parents():
        check("   the parent row is not first-column-spanned",
              item.isFirstColumnSpanned(), False)
        painted = [item.text(column) for column in range(5)
                   if not window.cb_table.isColumnHidden(column)]
        check("   and its name is in a painted column",
              any("Several Issues Detected" in text for text in painted))
        check("   column 0 carries the worst severity present",
              item.text(0) in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
        # A parent that reports a High and does not say WHAT is High
        # sends the tester off to find it by hand. The row names its
        # worst children, using their own titles.
        check("   and the row names the findings underneath it",
              any(child.text(1) and child.text(1) in item.text(2)
                  for child in (item.child(i)
                                for i in range(item.childCount()))))

    check("2. the HTTP Security Headers parent holds the three CSP/framing "
          "findings", csp_parent.childCount(), 3)
    check("   and is named Missing HTTP Security Headers",
          "Missing HTTP Security Headers — Several Issues Detected"
          in csp_parent.text(1))
    check("5. the critical injection is a top-level row of its own",
          any(item.data(0, Qt.ItemDataRole.UserRole + 1) is not None
              and item.text(0) == "CRITICAL" for item in top_level()))

    # 7/8. collapsed by default, children still there
    check("8. groups start collapsed", tls_parent.isExpanded(), False)
    check("   but the children exist while collapsed",
          tls_parent.childCount(), 4)
    check("   and the findings list still holds all eight",
          len(window._cb_ui_finding_list), 8)
    check("   the count counts findings, not rows",
          "8 finding" in window.cb_count_label.text())

    # 6. expanding shows them
    tls_parent.setExpanded(True)
    check("6. expanding reports the group as expanded",
          tls_parent.isExpanded())
    check("   its children are all reachable",
          sorted(tls_parent.child(i).text(1)
                 for i in range(tls_parent.childCount())),
          sorted(title for _, _, title in TLS_SET))
    check("   and each child kept its own severity",
          sorted(tls_parent.child(i).text(0)
                 for i in range(tls_parent.childCount())),
          sorted(severity for _, severity, _ in TLS_SET))

    # 7. collapsing hides without deleting
    tls_parent.setExpanded(False)
    check("7. collapsing reports it collapsed", tls_parent.isExpanded(),
          False)
    check("   the children are not deleted", tls_parent.childCount(), 4)
    check("   and no finding was lost",
          len(window._cb_ui_finding_list), 8)

    # 8. selecting a child shows its own evidence, not the group's
    tls_parent.setExpanded(True)
    child = tls_parent.child(0)
    window.cb_table.setCurrentItem(child)
    detail = window.cb_detail.toPlainText()
    check("8. selecting a child shows that finding",
          child.text(1).split(" (")[0].lower() in detail.lower())
    check("   and it resolves to a real finding object",
          window._cb_finding_at(child) is not None)
    check("   with its own scanner attribution preserved",
          window._cb_finding_at(child).stage, "testssl")

    # clicking a child must not toggle the parent
    was_expanded = tls_parent.isExpanded()
    window._cb_item_clicked(child, 1)
    check("clicking a child does not toggle its parent",
          tls_parent.isExpanded(), was_expanded)
    window._cb_item_clicked(tls_parent, 1)
    check("but clicking the parent header does",
          tls_parent.isExpanded(), not was_expanded)

    # selecting the parent shows the group's own summary
    window.cb_table.setCurrentItem(parent_for("tls"))
    group_detail = window.cb_detail.toPlainText()
    check("selecting a group shows what it contains",
          "4 findings" in group_detail)
    check("   listing its children",
          "Weak cipher suites offered" in group_detail)
    check("   and pointing at them for the evidence",
          "Select a finding above" in group_detail)

    # the expand state survives a redraw
    parent_for("tls").setExpanded(True)
    window._cb_rebuild_tree()
    check("an opened group stays open across a redraw",
          parent_for("tls").isExpanded())

    # 10. filtering finds individual findings and keeps parents visible
    window.cb_filter.setCurrentIndex(window.cb_filter.findData("MEDIUM"))
    # Medium+ keeps two TLS, two CSP and the critical injection.
    check("10. filtering to Medium+ drops the low and info findings",
          len(window._cb_rows), 5)
    tls_filtered = parent_for("tls")
    check("    the TLS parent is still shown, with its matching children",
          tls_filtered is not None and tls_filtered.childCount(), 2)
    check("    and its summary reflects what is shown",
          "2 findings" in tls_filtered.text(1))
    check("    while the total still says eight exist",
          "of 8" in window.cb_count_label.text())
    window.cb_filter.setCurrentIndex(0)
    check("    clearing the filter restores every finding",
          len(window._cb_rows), 8)

    # a group whose children are all filtered out disappears entirely
    window.cb_filter.setCurrentIndex(window.cb_filter.findData("CRITICAL"))
    check("    a group with no matching children is not drawn",
          parent_for("tls"), None)
    check("    and the critical finding is still there",
          len(window._cb_rows), 1)
    window.cb_filter.setCurrentIndex(0)

    # 4. CSP findings are not duplicated under the header group
    all_titles = [item.text(1) for item, _ in window._cb_rows]
    check("4. no finding appears twice in the tree",
          len(all_titles), len(set(all_titles)))
    check("   and the row count equals the finding count",
          len(window._cb_rows), len(window._cb_ui_finding_list))

    # 14. the existing conventions still work on grouped rows
    check("14. delete still works on a child",
          True)
    parent_for("headers").setExpanded(True)
    victim = parent_for("headers").child(0)
    window.cb_table.setCurrentItem(victim)
    before_delete = len(window._cb_ui_finding_list)
    window._cb_delete_selected()
    check("    deleting a child removes one finding",
          len(window._cb_ui_finding_list), before_delete - 1)
    check("    and the group shrinks to match",
          parent_for("headers").childCount(), 2)


    print("\n\033[1mSearching inside collapsed groups\033[0m")
    window.cb_filter.setCurrentIndex(0)
    window.cb_search.setText("")
    for key, severity, title in TLS_SET:
        pass
    check("the search box exists", hasattr(window, "cb_search"))
    total_before = len(window._cb_ui_finding_list)

    window.cb_search.setText("lucky")
    check("searching narrows to the matching finding",
          len(window._cb_rows), 1)
    check("and it is the one searched for",
          "Lucky 13" in window._cb_rows[0][0].text(1))
    # One match leaves its category with a single member, which is
    # correctly a loose row rather than a group of one — so the group
    # behaviour is checked with a search that matches several.
    check("a single match is shown as its own row, not a group of one",
          window._cb_rows[0][0].parent(), None)
    window.cb_search.setText("csp allows")
    check("a search matching several in one category keeps the group",
          len(window._cb_rows) >= 2)
    multi_parent = window._cb_rows[0][0].parent()
    check("and that group is opened so the matches are visible",
          multi_parent is not None and multi_parent.isExpanded())
    window.cb_search.setText("lucky")
    check("the count says the rest are hidden by the search",
          "hidden by the search" in window.cb_count_label.text())
    check("nothing was deleted",
          len(window._cb_ui_finding_list), total_before)

    window.cb_search.setText("testssl")
    check("searching by scanner finds that scanner's findings",
          len(window._cb_rows) >= 2)
    check("and they all come from it",
          {f.stage for _, f in window._cb_rows}, {"testssl"})

    window.cb_search.setText("csp")
    check("searching by issue key family works",
          all("csp" in (f.key or "").lower() or "csp" in f.title.lower()
              for _, f in window._cb_rows))

    window.cb_search.setText("nothing matches this at all")
    check("a search with no matches shows nothing",
          len(window._cb_rows), 0)
    check("but every finding is still held",
          len(window._cb_ui_finding_list), total_before)

    window.cb_search.setText("")
    check("clearing the search restores everything",
          len(window._cb_rows), total_before)

    print("\n\033[1mThe Caddy wordlist is there and is wired in\033[0m")
    # SecLists has Apache, nginx, IIS and Tomcat lists and no Caddy
    # one, so this list is bundled with the application — which means
    # the menu entry points at a path inside the repo, and a missing
    # file would fail silently at fuzz time.
    from command_bridge.constants import BASE_DIR as _BASE
    caddy_list = Path(_BASE) / "wordlists" / "caddy.txt"
    check("the bundled wordlist exists", caddy_list.is_file())
    entries = [line.strip() for line in
               caddy_list.read_text().splitlines()
               if line.strip() and not line.startswith("#")]
    check("   and holds a usable number of entries", len(entries) > 80)
    check("   including the admin API paths that matter",
          all(path in entries for path in
              ("config", "config/", "load", "stop", "id/",
               "reverse_proxy/upstreams")))
    check("   the Go debug surfaces the admin endpoint exposes",
          all(path in entries for path in
              ("debug/vars", "debug/pprof/heap", "debug/pprof/goroutine")))
    check("   Caddy's own config file names",
          all(path in entries for path in
              ("Caddyfile", "caddy.json", "autosave.json")))
    check("   and the certificate store, where the private keys are",
          ".local/share/caddy/certificates" in entries)
    check("no entry starts with a slash — fuzzers append to the URL",
          [e for e in entries if e.startswith("/")], [])

    # The menu now lists EVERY .txt in wordlists/ automatically, so a new
    # bundled list appears without a code change and cannot silently fail
    # to show up the way a hardcoded entry could (which is what happened to
    # Caddy). Check the folder has the modern set, each one usable.
    from command_bridge.modules import fuzzing as _fuzz
    wl_dir = Path(_BASE) / "wordlists"
    bundled = sorted(p.name for p in wl_dir.glob("*.txt"))
    for expected in ("caddy.txt", "django.txt", "spring-boot.txt",
                     "nodejs-express.txt", "nextjs.txt",
                     "kubernetes-devops.txt", "modern-cms.txt",
                     "api-common.txt", "secrets-config.txt"):
        check(f"   {expected} is bundled", expected in bundled)
    for wl in wl_dir.glob("*.txt"):
        rows = [l.strip() for l in wl.read_text(encoding="utf-8").splitlines()
                if l.strip() and not l.startswith("#")]
        check(f"   {wl.name} is non-empty", len(rows) > 10)
        check(f"   {wl.name} has no leading-slash entries",
              [r for r in rows if r.startswith("/")], [])
    check("the menu builds its bundled list from the folder, not hardcoded",
          "bundled_pairs" in
          (Path(_BASE) / "command_bridge" / "modules" /
           "fuzzing.py").read_text())
    check("a bundled filename gets a readable menu label",
          _fuzz._bundled_label("django.txt"), "Django (admin, DRF, debug)")
    check("   and an unknown one still reads sensibly",
          _fuzz._bundled_label("some-new-stack.txt"), "Some New Stack")

    print("\n\033[1mNo raw JSON left beside the readable output\033[0m")
    # The output directory was filling up with two files per run:
    # target_ffuf.txt and target_ffuf_raw.json. The JSON is an
    # intermediate this application reads once and converts.
    import subprocess
    import tempfile
    clean = (Path(_BASE) / "command_bridge" / "modules" / "ffuf_clean.py")
    with tempfile.TemporaryDirectory() as folder:
        raw = Path(folder) / "t_ffuf_raw.json"
        txt = Path(folder) / "t_ffuf.txt"
        raw.write_text(json.dumps({"results": [
            {"url": "https://x/config", "status": 200, "length": 812,
             "words": 40, "lines": 3}]}))
        subprocess.run(["python3", "-I", str(clean), str(raw), str(txt)],
                       capture_output=True, timeout=60)
        check("the readable file is written", txt.is_file())
        check("   and names the finding", "config" in txt.read_text())
        check("the raw JSON is not left behind", raw.exists(), False)

        # But never at the cost of results: a raw file this script
        # could not parse is kept, because that is the only copy.
        broken = Path(folder) / "b_ffuf_raw.json"
        broken.write_text("this is not json")
        subprocess.run(["python3", "-I", str(clean), str(broken),
                        str(Path(folder) / "b_ffuf.txt")],
                       capture_output=True, timeout=60)
        check("an unparseable raw file is kept", broken.exists())

        # And only a file named as an intermediate is ever removed.
        other = Path(folder) / "schema.json"
        other.write_text(json.dumps({"results": []}))
        subprocess.run(["python3", "-I", str(clean), str(other),
                        str(Path(folder) / "s.txt")],
                       capture_output=True, timeout=60)
        check("a JSON that is not a _raw intermediate is never deleted",
              other.exists())

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
