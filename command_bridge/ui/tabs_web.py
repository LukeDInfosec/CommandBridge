"""
Web Testing tab creator (includes Access Control, CORS, headers, etc.).
"""
import os
import re
import sys
import json
import subprocess
from pathlib import Path

from PyQt6 import QtCore, QtGui, QtWidgets
from PyQt6.QtCore import QProcess, Qt, QTimer
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLabel, QLineEdit, QTextEdit, QTabWidget, QGridLayout,
    QGroupBox, QSplitter, QScrollArea, QFileDialog, QMessageBox,
    QComboBox, QFrame, QPlainTextEdit, QProgressBar, QToolButton,
)
from command_bridge.constants import APP_TITLE, APP_VERSION, THEMES, BASE_DIR



class WebTabMixin:
    """Mixin providing web testing tab creator (includes access control, cors, ssrf, etc.)."""

    def create_web_testing_tab(self):
        """Create web application testing tab"""
        widget = QWidget()
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(widget)
        
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(20)

        # ── Coffee Break ────────────────────────────────────────────────
        # The headline action of the whole tab: every active check below,
        # run in an order where each step feeds the next, reporting into
        # its own screen. Sits above the cards because it is the thing you
        # press when you do not yet know what you are looking for.
        coffee_btn = QPushButton("☕  Coffee Break  —  run every active check")
        coffee_btn.setObjectName("primaryButton")
        coffee_btn.setMinimumHeight(52)
        coffee_btn.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
        coffee_btn.setToolTip(
            "Nmap (service, full port, UDP) → TLS → headers → Nikto → nuclei "
            "→ JavaScript → redirects → WordPress → SmartFuzz → parameters "
            "→ path traversal → 403 bypass.\n\n"
            "Each stage starts when the last one finishes. Findings appear on "
            "the Coffee Break tab as they land, with evidence and a fix."
        )
        coffee_btn.clicked.connect(self.start_coffee_break)
        layout.addWidget(coffee_btn)

        # Web Scraping Card (collapsible)
        scraping_card = self.create_card("🕸️ Web Scraping")
        self._init_collapsible_groupbox(scraping_card, "web_scraping_card")
        scraping_layout = QGridLayout()
        scraping_layout.setSpacing(12)
        
        # Analyse Security Headers (Python-based, from v2 implementation)
        sec_btn = QPushButton("Analyse Security Headers")
        sec_btn.setObjectName("secondaryButton")
        sec_btn.setMinimumHeight(42)
        sec_btn.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
        sec_btn.clicked.connect(self.analyze_security_headers)
        scraping_layout.addWidget(sec_btn, 0, 0)

        # JWT Decode - prompt for a JWT, decode it using built-in logic,
        # print to the console, and save to the current output directory.
        jwt_btn = QPushButton("JWT Decode")
        jwt_btn.setObjectName("secondaryButton")
        jwt_btn.setMinimumHeight(40)
        jwt_btn.clicked.connect(self.jwt_decode_prompt)
        scraping_layout.addWidget(jwt_btn, 0, 1)
        
        # Search for known vulnerabilities in discovered JavaScript libraries.
        js_issue_btn = QPushButton("Search JavaScript Library Issues")
        js_issue_btn.setObjectName("secondaryButton")
        js_issue_btn.setMinimumHeight(40)
        js_issue_btn.clicked.connect(self.search_js_library_issues)
        scraping_layout.addWidget(js_issue_btn, 1, 0)

        # CMS scanning (Drupal / WordPress) – lightweight buttons in the
        # Web Scraping section for quick platform checks.
        drupal_btn = self.create_editable_button(
            "Drupal Scan (Droopescan)",
            "web_droopescan",
            # Default Droopescan command: single thread (-t 1) and the current
            # target URL. --hide-progressbar suppresses the noisy per-item
            # progress output so only findings/summary reach the console.
            #
            # `command -v droopescan` only proves the shim FILE exists — a
            # pipx-installed tool whose venv points at a since-removed Python
            # (e.g. after a Kali system Python upgrade) still "exists" but
            # fails every run. The exact wording bash uses for that varies by
            # system ("bad interpreter: No such file or directory" is the
            # classic glibc-bash message; some bash builds instead say
            # "cannot execute: required file not found" for the same root
            # cause) so we match both. We run it, tee the output so it still
            # streams live, then grep the captured copy for either failure
            # signature so a broken install gets a clear fix pointer instead
            # of a raw bash error.
            "if command -v droopescan >/dev/null 2>&1; then "
            "LOG=$(mktemp); "
            "droopescan scan drupal -u {TARGET} -t 1 --hide-progressbar 2>&1 | tee \"$LOG\"; "
            "if grep -qE 'bad interpreter|cannot execute|required file not found' \"$LOG\"; then "
            "echo; echo '[!] droopescan is installed but broken: its pipx virtual environment "
            "points at a Python interpreter that no longer exists (typically after a system "
            "Python upgrade). Fix it from the Target Setup tab -> \"Install / Repair Missing "
            "Tools\", or manually: pipx install --force droopescan'; fi; "
            "rm -f \"$LOG\"; "
            "else echo '[!] droopescan is not installed (command not found). Fix it from the "
            "Target Setup tab -> \"Install / Repair Missing Tools\", or manually: "
            "pipx install droopescan'; fi",
        )
        scraping_layout.addWidget(drupal_btn, 2, 0)

        wpscan_btn = self.create_editable_button(
            "WordPress Scan (WPScan)",
            "web_wpscan_full",
            "echo 'Starting WPScan against {TARGET} - this can take some time, please wait...'; "
            "wpscan --url {TARGET} --enumerate vp,vt,tt,cb,dbe,u,m "
            "--plugins-detection mixed --random-user-agent "
            "-o {SAFE_TARGET}_wpscan.txt; "
            "echo; echo '=== WPScan results (from {SAFE_TARGET}_wpscan.txt) ==='; "
            "cat {SAFE_TARGET}_wpscan.txt",
        )
        scraping_layout.addWidget(wpscan_btn, 2, 1)

        # Insecure Redirect testing – quick open redirect probe against the
        # current Target URL using common redirect parameters and payloads.
        insecure_redirect_btn = QPushButton("Insecure Redirect")
        insecure_redirect_btn.setObjectName("secondaryButton")
        insecure_redirect_btn.setMinimumHeight(40)
        insecure_redirect_btn.clicked.connect(self.run_insecure_redirect_scan)
        # Place directly beneath the CMS scan buttons and keep the same
        # column width as the other controls in this area.
        scraping_layout.addWidget(insecure_redirect_btn, 3, 0)

        # JS Recon & Analysis — spider the target, list every JS file, and run
        # static analysis (secrets, endpoints, source maps, DOM-XSS sinks, …).
        js_analysis_btn = QPushButton("JS Recon & Analysis")
        js_analysis_btn.setObjectName("secondaryButton")
        js_analysis_btn.setMinimumHeight(40)
        js_analysis_btn.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
        js_analysis_btn.setToolTip(
            "Spider the target, save every JS file URL to identified_js.txt, then\n"
            "statically analyse them for secrets, credentials, endpoints, source maps,\n"
            "DOM-XSS sinks, cloud storage, JWT/GraphQL/WebSocket usage and more.\n"
            "Detailed findings are written to js_analysis_results.txt."
        )
        js_analysis_btn.clicked.connect(self.run_js_analysis)
        scraping_layout.addWidget(js_analysis_btn, 1, 1)

        # Wildcard SSL Cert — red if the target uses a wildcard cert, green if not.
        wildcard_btn = QPushButton("Wildcard SSL Cert")
        wildcard_btn.setObjectName("secondaryButton")
        wildcard_btn.setMinimumHeight(40)
        wildcard_btn.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
        wildcard_btn.setToolTip(
            "Check whether the target presents a wildcard TLS certificate (e.g. *.example.com).\n"
            "Highlighted red if a wildcard is in use, green if not."
        )
        wildcard_btn.clicked.connect(self.check_wildcard_cert)
        scraping_layout.addWidget(wildcard_btn, 3, 1)

        # HTTP -> HTTPS Redirect — GET the http:// form of the target without
        # following redirects and report whether a 301 upgrade to https is in
        # place (green), a weaker/temporary or non-upgrading redirect (amber),
        # or no redirect at all (red).
        http_redirect_btn = QPushButton("HTTP → HTTPS Redirect")
        http_redirect_btn.setObjectName("secondaryButton")
        http_redirect_btn.setMinimumHeight(40)
        http_redirect_btn.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
        http_redirect_btn.setToolTip(
            "Send a GET to the target over plain HTTP (port 80) and check whether\n"
            "it is redirected to HTTPS. A permanent 301 → https:// is the healthy\n"
            "result; a temporary (302/307) redirect, a redirect that doesn't\n"
            "upgrade the scheme, or no redirect at all are each flagged."
        )
        http_redirect_btn.clicked.connect(self.check_http_https_redirect)
        scraping_layout.addWidget(http_redirect_btn, 4, 0)

        scraping_card.layout().addLayout(scraping_layout)
        layout.addWidget(scraping_card)

        # JS Investigator — crawl in scope, fingerprint JS libraries, load
        # their CVEs (bundled + live OSV) and check whether the vulnerable
        # usage is actually present in the app's own JavaScript.
        from PyQt6.QtWidgets import QComboBox as _QCombo, QCompleter
        from command_bridge.modules import js_vuln_db as _jsdb
        jsinv_card = self.create_card("🔬 JS Investigator")
        self._init_collapsible_groupbox(jsinv_card, "web_jsinv_card")
        jsinv_layout = QVBoxLayout()
        jsinv_layout.setSpacing(10)

        jsinv_desc = QLabel(
            "Spiders the target in scope, fingerprints the JavaScript "
            "libraries it uses, pulls their CVEs (bundled + live OSV.dev), and "
            "— for known patterns — checks whether the vulnerable code is "
            "actually called in the app, so you don't chase CVEs that can't "
            "apply. Leave the library as 'All libraries' or focus on one.")
        jsinv_desc.setObjectName("autoDesc")
        jsinv_desc.setWordWrap(True)
        jsinv_layout.addWidget(jsinv_desc)

        jsinv_row = QHBoxLayout()
        lib_label = QLabel("Library:")
        lib_label.setObjectName("fieldLabel")
        jsinv_row.addWidget(lib_label)

        self.jsinv_combo = _QCombo()
        self.jsinv_combo.setEditable(True)
        self.jsinv_combo.setMinimumHeight(38)
        self.jsinv_combo.addItem("All libraries")
        for _name in _jsdb.library_names():
            self.jsinv_combo.addItem(_name)
        _completer = QCompleter([self.jsinv_combo.itemText(i)
                                 for i in range(self.jsinv_combo.count())])
        _completer.setCaseSensitivity(QtCore.Qt.CaseSensitivity.CaseInsensitive)
        _completer.setFilterMode(QtCore.Qt.MatchFlag.MatchContains)
        self.jsinv_combo.setCompleter(_completer)
        jsinv_row.addWidget(self.jsinv_combo, 1)

        jsinv_btn = QPushButton("🔬  Investigate")
        jsinv_btn.setObjectName("primaryButton")
        jsinv_btn.setMinimumHeight(38)
        jsinv_btn.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
        jsinv_btn.clicked.connect(self._run_js_investigator_from_ui)
        jsinv_row.addWidget(jsinv_btn)
        jsinv_layout.addLayout(jsinv_row)

        jsinv_card.layout().addLayout(jsinv_layout)
        layout.addWidget(jsinv_card)

        # Network Scanning Card (collapsible)
        net_card = self.create_card("🔌 Network Scanning")
        self._init_collapsible_groupbox(net_card, "web_net_scan_card")
        net_layout = QGridLayout()
        net_layout.setSpacing(12)

        # Centered "All Network Scans" button spanning both columns at the top:
        # runs every scan below sequentially against the target.
        all_net_btn = QPushButton("⚡  All Network Scans")
        all_net_btn.setObjectName("primaryButton")
        all_net_btn.setMinimumHeight(44)
        all_net_btn.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
        all_net_btn.setToolTip(
            "Run every network scan below one at a time (Quick Nmap → Full Port → UDP →\n"
            "SSL/TLS → Nikto → Nuclei). Each starts only when the previous finishes;\n"
            "output files are saved to the target directory."
        )
        all_net_btn.clicked.connect(self.run_all_network_scans)
        net_layout.addWidget(all_net_btn, 0, 0, 1, 2)

        # Network Scanning tools come from a single shared source (modules/
        # network_scan.py) so the buttons and the "All" runner stay in sync.
        for i, (name, btn_id, cmd) in enumerate(self._network_scan_tools()):
            btn = self.create_editable_button(name, btn_id, cmd)
            net_layout.addWidget(btn, 1 + i // 2, i % 2)

        net_card.layout().addLayout(net_layout)
        layout.addWidget(net_card)

        # Fuzzing Card (collapsible)
        fuzz_card = self.create_card("🔍 Fuzzing & Directory Enumeration")
        self._init_collapsible_groupbox(fuzz_card, "web_fuzzing_card")
        fuzz_layout = QGridLayout()
        fuzz_layout.setSpacing(12)

        # Dirsearch/FFUF/Feroxbuster/Gobuster use the full wordlist-picker
        # workflow: right-click to configure, left-click to run once configured.
        for i, (name, btn_id, default_cmd) in enumerate([
            ("Dirsearch", "web_dirsearch",
             # NOTE: no --filter-threshold — that flag does not exist in
             # dirsearch (confirmed against upstream source) and makes every
             # run fail immediately with "no such option: --filter-threshold".
             # dirsearch already does its own automatic soft-404/wildcard
             # calibration by default, so no extra flag is needed.
             "dirsearch -u '{TARGET}' -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt"
             " -t 10 -i 200 -q -o {SAFE_TARGET}_dirsearch.txt"),
            ("FFUF", "web_ffuf",
             # -ac: ffuf's built-in auto-calibration — probes a couple of
             # random/nonexistent paths up front and filters anything that
             # matches their response signature (the classic "every path
             # returns 200 with the same page" problem).
             "ffuf -u '{TARGET}/FUZZ' -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt"
             " -t 10 -mc 200,204,301,302,307,401,403 -fc 404,500 -ac -s -of json -o {SAFE_TARGET}_ffuf_raw.json; "
             "python3 {CB_DIR}/command_bridge/modules/ffuf_clean.py {SAFE_TARGET}_ffuf_raw.json {SAFE_TARGET}_ffuf.txt"),
            ("Feroxbuster", "web_feroxbuster",
             # No extra flag needed for wildcard/soft-404 filtering — feroxbuster
             # auto-filters those responses by default (-D/--dont-filter turns
             # it off, which we never pass). -q/--quiet hides feroxbuster's
             # banner and live-updating progress bar (request count/rate)
             # from flooding the console; discovered results still print.
             "feroxbuster --url {TARGET} -t 10 -q"
             " -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt"
             " -o {SAFE_TARGET}_ferox_results.txt"),
            ("Gobuster", "web_gobuster",
             # No --wildcard: that flag does not exist in `gobuster dir` mode
             # and makes gobuster refuse to start at all ("flag provided but
             # not defined: -wildcard"). -b (status code blacklist) already
             # covers what this was trying to do. gobuster dir also has no
             # ffuf-style auto-calibration, so this probes one guaranteed-
             # nonexistent path with curl first and, if the server answers
             # with content (a catch-all/soft-404 responder), feeds that
             # response's byte size into gobuster's own --exclude-length.
             'PROBE_PATH="cb_probe_$(date +%s%N)_$$_definitely_not_real"; '
             "PROBE_LEN=$(curl -sk -m 10 -o /dev/null -w '%{size_download}' "
             '"{TARGET}/$PROBE_PATH" 2>/dev/null); '
             'GB_EXCL=""; '
             'if echo "$PROBE_LEN" | grep -qE "^[0-9]+$" && [ "$PROBE_LEN" -gt 0 ]; then '
             'echo "[*] Calibration probe got a ${PROBE_LEN}-byte response for a '
             'nonexistent path -- looks like a catch-all/soft-404 responder, '
             'excluding that size via --exclude-length."; '
             'GB_EXCL="--exclude-length $PROBE_LEN"; '
             'fi; '
             "gobuster dir -u {TARGET}"
             " -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt"
             " -t 10 -b 404,500 $GB_EXCL --no-error --expanded -q -o {SAFE_TARGET}_gobuster.txt"),
        ]):
            btn = QPushButton(name)
            btn.setObjectName("secondaryButton")
            btn.setMinimumHeight(42)
            btn.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
            btn.clicked.connect(
                lambda checked, b=btn, bid=btn_id, cmd=default_cmd:
                    self._on_fuzzing_button_clicked(b, bid, cmd)
            )
            btn.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            btn.customContextMenuRequested.connect(
                lambda pos, b=btn, bid=btn_id, cmd=default_cmd:
                    self.show_command_editor(b, bid, cmd)
            )
            fuzz_layout.addWidget(btn, i // 2, i % 2)

        smartfuzz_btn = QPushButton("SmartFuzz")
        smartfuzz_btn.setObjectName("secondaryButton")
        smartfuzz_btn.setMinimumHeight(42)
        smartfuzz_btn.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
        smartfuzz_btn.setToolTip(
            "Adaptive directory enumeration: auto-detects the server architecture and\n"
            "switches to a matching wordlist mid-scan. Right-click to set the thread\n"
            "count, edit the underlying command, or set custom\n"
            "Nginx / Apache / IIS / Tomcat / CMS wordlist paths."
        )
        smartfuzz_btn.clicked.connect(self.run_smartfuzz_with_auth)
        smartfuzz_btn.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        smartfuzz_btn.customContextMenuRequested.connect(self.show_smartfuzz_menu)
        self.smartfuzz_btn = smartfuzz_btn
        fuzz_layout.addWidget(smartfuzz_btn, 2, 0)

        param_dev_btn = QPushButton("Parameter Finder – Dev Sites")
        param_dev_btn.setObjectName("secondaryButton")
        param_dev_btn.setMinimumHeight(42)
        param_dev_btn.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
        param_dev_btn.setToolTip(
            "Historical parameter discovery (param_finder.sh --mode dev): pulls\n"
            "URLs from waybackurls + gau (archived data only, no live requests to\n"
            "the target), filters for ones carrying a query string, then extracts\n"
            "every unique parameter name (e.g. ?id=, ?redirect=, ?debug=) into a\n"
            "report — a starting point for param-based fuzzing/tampering.\n\n"
            "Note: this does NOT auto-detect the server and switch wordlists —\n"
            "that adaptive behaviour is what the SmartFuzz button does."
        )
        param_dev_btn.clicked.connect(lambda: self.run_param_finder('dev'))
        fuzz_layout.addWidget(param_dev_btn, 2, 1)

        param_live_btn = QPushButton("Parameter Finder – Live Sites")
        param_live_btn.setObjectName("secondaryButton")
        param_live_btn.setMinimumHeight(42)
        param_live_btn.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
        param_live_btn.setToolTip(
            "Live parameter discovery (param_finder.sh --mode live): actively\n"
            "crawls the target with katana (depth 3, generates real requests),\n"
            "supplemented with gau, then extracts every unique query-string\n"
            "parameter name from the URLs found into a report — a starting point\n"
            "for param-based fuzzing/tampering.\n\n"
            "Note: this does NOT auto-detect the server and switch wordlists —\n"
            "that adaptive behaviour is what the SmartFuzz button does."
        )
        param_live_btn.clicked.connect(lambda: self.run_param_finder('live'))
        fuzz_layout.addWidget(param_live_btn, 3, 0)

        fuzz_card.layout().addLayout(fuzz_layout)
        layout.addWidget(fuzz_card)

        # XSS Testing Card (collapsible)
        xss_card = self.create_card("⚡ XSS Testing")
        self._init_collapsible_groupbox(xss_card, "web_xss_card")
        xss_layout = QGridLayout()
        xss_layout.setSpacing(12)
        
        xss_tools = [
            # gau expects a bare domain, not a full URL with a scheme — pass
            # {TARGET_HOST} (scheme/path already stripped) rather than
            # {TARGET}, matching how gau is invoked everywhere else in the app.
            ("XSS Pipeline", "web_xss_pipeline", "gau {TARGET_HOST} | gf xss | uro | Gxss | kxss | tee {SAFE_TARGET}_xss.txt"),
            # --no-spinner: without it, dalfox's spinner animation writes
            # carriage-return updates straight to the console, which our
            # console widget renders as a flood of separate lines.
            # --worker 5: dalfox defaults to 100 concurrent workers, which is
            # loud and hard on a target; cap it at 5 by default (right-click to
            # change).
            ("Dalfox Scan", "web_dalfox", "dalfox url {TARGET} --worker 5 --skip-bav --no-spinner -o {SAFE_TARGET}_dalfox.txt"),
            # Paramspider always writes a ./results/<domain>.txt file internally.
            # We normalise the domain via {TARGET_HOST}, auto-create the results
            # folder inside the configured output directory, and capture stdout
            # to {SAFE_TARGET}_params.txt so the user only deals with the file
            # in their chosen Target Setup output path.
            ("Parameter Discovery", "web_paramspider", "if command -v paramspider >/dev/null 2>&1; then paramspider -d {TARGET_HOST} | tee {SAFE_TARGET}_params.txt; else echo 'Error: paramspider is not installed (command not found).'; fi"),
        ]
        
        for i, (name, btn_id, cmd) in enumerate(xss_tools):
            btn = self.create_editable_button(name, btn_id, cmd)
            xss_layout.addWidget(btn, i // 2, i % 2)

        xss_card.layout().addLayout(xss_layout)
        layout.addWidget(xss_card)
        
        # SQL Injection Card - Expanded (collapsible)
        sql_card = self.create_card("🛡️ SQL Injection Testing")
        self._init_collapsible_groupbox(sql_card, "web_sqli_card")
        sql_layout = QVBoxLayout()
        sql_layout.setSpacing(15)
        
        # SQLMap from structured HTTP request (Burp-style) – put this FIRST in the card
        sql_http_label = QLabel("📥 SQLMap from HTTP Request (Burp-style)")
        sql_http_label.setObjectName("sectionDivider")
        sql_layout.addWidget(sql_http_label)

        self.sqlmap_http_btn = QPushButton("Extensive SQLMap (HTTP Request)")
        # Full-width feature action, same treatment as "All Network Scans":
        # centred label and the accent fill, so it reads as the headline
        # control of this card rather than one more item in the grid.
        self.sqlmap_http_btn.setObjectName("primaryButton")
        self.sqlmap_http_btn.setMinimumHeight(44)
        self.sqlmap_http_btn.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
        # Use a small wrapper so any exceptions in the workflow are surfaced
        # to the console / user instead of failing silently.
        self.sqlmap_http_btn.clicked.connect(self.handle_sqlmap_http_click)
        self.sqlmap_http_btn.setToolTip(
            "Left-click: the full extensive run — every technique, every "
            "parameter. Thorough, and slow.\n"
            "Right-click: a fast confirmation scan, or build your own with "
            "the depth, enumeration and target parameter you choose."
        )
        self.sqlmap_http_btn.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.sqlmap_http_btn.customContextMenuRequested.connect(self.show_sqlmap_http_menu)
        sql_layout.addWidget(self.sqlmap_http_btn)

        # Everything that used to sit below this button — the basic
        # scans, the tamper scripts, the advanced techniques — is now a
        # right-click option on the button itself, so the card is the
        # headline action and its menu rather than three grids of the
        # same commands under different names.

        sql_card.layout().addLayout(sql_layout)
        layout.addWidget(sql_card)
        
        # Access Control & Authorization Section
        access_header = QLabel("🔐 ACCESS CONTROL & AUTHORIZATION")
        access_header.setStyleSheet("font-size: 20px; font-weight: bold; margin-top: 20px; margin-bottom: 10px;")
        layout.addWidget(access_header)
        
        # 403 Bypass Card - HIGHLIGHTED (collapsible)
        bypass_card = self.create_card("🚨 403 Forbidden Bypass Testing")
        self._init_collapsible_groupbox(bypass_card, "web_403_bypass_card")
        bypass_layout = QVBoxLayout()
        bypass_layout.setSpacing(15)
        
        bypass_desc = QLabel("Test various techniques to bypass 403 Forbidden responses and access restricted resources.")
        bypass_desc.setObjectName("autoDesc")
        bypass_desc.setWordWrap(True)
        bypass_layout.addWidget(bypass_desc)
        
        # 403 Bypass buttons
        bypass_grid = QGridLayout()
        bypass_grid.setSpacing(12)
        
        # Check if bypass script exists (user can override this path via the
        # right-click "Browse for 403 bypass script…" option on the
        # "403 Bypass Scan" button). We default to a common location under the
        # current user's home directory.
        default_bypass_path = (
            Path.home()
            / "Downloads" / "Pentesting" / "scripts" / "Bypass" / "403Bypass"
            / "bypass-403" / "bypass-403.sh"
        )
        if default_bypass_path.exists():
            bypass_cmd = f"bash {default_bypass_path} {{target}}"
        else:
            bypass_cmd = f"echo 'Error: bypass-403 script not found at {default_bypass_path}'"
        
        bypass_tools = [
            ("403 Bypass Scan", "access_403_bypass", bypass_cmd),
            # -sk: every other curl button in this tab is silent+insecure;
            # this one was missing both, so curl's live transfer progress
            # meter was printing straight to the console.
            ("Header Injection Test", "access_header_inject", "curl -sk -m 10 -H 'X-Forwarded-For: 127.0.0.1' {TARGET} -o {SAFE_TARGET}_header_test.txt"),
        ]
        
        for i, (name, btn_id, cmd) in enumerate(bypass_tools):
            btn = self.create_editable_button(name, btn_id, cmd)
            btn.setMinimumHeight(44)
            bypass_grid.addWidget(btn, i // 2, i % 2)
            
        bypass_layout.addLayout(bypass_grid)
        bypass_card.layout().addLayout(bypass_layout)
        layout.addWidget(bypass_card)
        
        # NOTE: the old "Authentication & Session Testing" card (button:
        # "OAuth Testing", button_id "access_oauth") was removed — its only
        # content ran `oauth-scan {TARGET} -o ...`, which is not a real
        # installed tool on Kali, so the button always failed. Removed
        # rather than fixed since there's no equivalent stock CLI tool to
        # point it at; re-add if/when a real OAuth testing script exists.

        # CORS Testing Card (collapsible)
        cors_card = self.create_card("🌐 CORS Misconfiguration")
        self._init_collapsible_groupbox(cors_card, "web_cors_card")
        cors_layout = QGridLayout()
        cors_layout.setSpacing(12)

        cors_btn = self.create_editable_button(
            "CORS Misconfiguration Scan",
            "access_corsy",
            "corsy -u '{TARGET}' -o {SAFE_TARGET}_corsy.txt",
        )
        cors_layout.addWidget(cors_btn, 0, 0)

        cors_card.layout().addLayout(cors_layout)
        layout.addWidget(cors_card)

        # Removed in 6.10.4: SSRF, SSTI and Path Traversal / File
        # Inclusion.
        #
        # Every button in those three cards guessed a parameter name —
        # ?url=, ?file=, a form field called "name" — and fired a probe
        # at it. On a target without that parameter the request is
        # meaningless, and "[safe]" from a grep that never had anything
        # to match reads as a test that passed. The one tool-driven
        # entry in each (ssrfmap, SSTImap, lfimap, dotdotpwn) needs a
        # captured request or a known injection point to do anything,
        # which is work the operator does by hand anyway.
        #
        # The capability these cards implied — find the parameter, test
        # it, decide what the response proves — is what the Active Scan
        # engine does, with a controlled differential behind it. A row
        # of curl one-liners is not a second implementation of that; it
        # is a way to believe a test ran when it did not.

        # ── File Upload Testing ───────────────────────────────────────────────
        # Generates standard upload-test artifacts locally for manual upload.
        upload_card = self.create_card("📤 File Upload Testing")
        self._init_collapsible_groupbox(upload_card, "web_upload_card")
        upload_desc = QLabel(
            "Generate file-upload test artifacts in <output>/upload_tests/ and get a copy-paste "
            "PoC for each. Files are written locally for you to upload manually against authorised "
            "targets — nothing is sent. EICAR proves AV/scanning gaps; the shells prove RCE with a "
            "benign command (id/whoami)."
        )
        upload_desc.setWordWrap(True)
        upload_desc.setObjectName("autoDesc")
        upload_card.layout().addWidget(upload_desc)

        upload_layout = QGridLayout()
        upload_layout.setSpacing(12)
        upload_tools = [
            ("EICAR AV Test Files", self.upload_eicar),
            ("PHP Web Shell (+variants)", self.upload_php_shell),
            ("Image/PHP Polyglot", self.upload_php_polyglot),
            ("ASP / ASPX / JSP Shells", self.upload_asp_jsp_shells),
            ("SVG / HTML Stored XSS", self.upload_svg_html_xss),
            ("Cookie Stealer (Collaborator)", self.upload_cookie_stealer),
            (".htaccess / web.config Bypass", self.upload_handler_bypass),
            ("Bad-Filename Cheatsheet", self.upload_filename_cheatsheet),
        ]
        for i, (name, handler) in enumerate(upload_tools):
            btn = QPushButton(name)
            btn.setObjectName("secondaryButton")
            btn.setMinimumHeight(42)
            btn.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
            btn.clicked.connect(handler)
            upload_layout.addWidget(btn, i // 2, i % 2)

        upload_card.layout().addLayout(upload_layout)
        layout.addWidget(upload_card)

        layout.addStretch()
        
        return scroll
