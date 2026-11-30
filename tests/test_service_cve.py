#!/usr/bin/env python3
"""Known-vulnerable service/version detection (service_cve).

The regression this guards against, reported from a live scan: nmap found
`8291/tcp open winbox MikroTik WinBox` running RouterOS 6.45.8 — a version
with published unauthenticated RCE — and Command Bridge coloured it green.
Nessus flagged it critical; the scanner should not need Nessus to.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from command_bridge.modules import service_cve as sc   # noqa: E402

PASS = FAIL = 0


def check(label, got, want=True):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print(f"  \033[32m✓\033[0m {label}")
    else:
        FAIL += 1
        print(f"  \033[31m✗\033[0m {label}  (got {got!r}, wanted {want!r})")


def products(text):
    return {(f.product, f.version) for f in sc.scan(text)}


def main():
    print("\n\033[1mThe reported scan: RouterOS 6.45.8 on WinBox is critical\033[0m")
    reported = (
        "PORT     STATE SERVICE VERSION\n"
        "8291/tcp open  winbox  MikroTik WinBox\n"
        "| mikrotik-routeros-version:\n"
        "| roteros.dll  6.45.8\n"
        "Service Info: OS: RouterOS 6.45.8..; CPE: cpe:/o:mikrotik:routeros:6.45.8\n"
    )
    f = sc.scan(reported)
    check("the scan produces a finding", len(f), 1)
    check("   it is MikroTik RouterOS 6.45.8",
          (f[0].product, f[0].version), ("MikroTik RouterOS", "6.45.8"))
    check("   rated CRITICAL", f[0].severity, "CRITICAL")
    check("   and carries the headline CVEs",
          "CVE-2018-14847" in f[0].cves)
    check("   the report mentions the WinBox port line",
          "8291/tcp" in f[0].port_line)
    check("   format_report renders a CRITICAL block",
          "[CRITICAL]" in sc.format_report(f) and
          "RouterOS 6.45.8" in sc.format_report(f))

    print("\n\033[1mVersion comparison is numeric, not lexical\033[0m")
    check("6.45.8 < 6.49.10", sc.lt("6.45.8", "6.49.10"))
    check("6.49.10 is NOT < 6.49.10", sc.lt("6.49.10", "6.49.10"), False)
    check("a patched RouterOS 7.11 is clean",
          products("Service Info: OS: RouterOS 7.11.2"), set())

    print("\n\033[1mOther known-vulnerable versions are caught\033[0m")
    check("the vsftpd 2.3.4 backdoor",
          ("vsftpd", "2.3.4") in products("21/tcp open ftp vsftpd 2.3.4"))
    check("Apache 2.4.49 path traversal (filler word 'httpd')",
          ("Apache httpd", "2.4.49") in
          products("80/tcp open http Apache httpd 2.4.49 ((Ubuntu))"))
    check("Exim < 4.92 RCE (filler word 'smtpd')",
          ("Exim", "4.89") in products("25/tcp open smtp Exim smtpd 4.89"))
    check("Samba 4.3.11 SambaCry (filler word 'smbd')",
          ("Samba", "4.3.11") in
          products("445/tcp open netbios-ssn Samba smbd 4.3.11"))
    check("ProFTPD 1.3.5 mod_copy",
          ("ProFTPD", "1.3.5") in products("21/tcp open ftp ProFTPD 1.3.5"))
    check("IIS 6.0 WebDAV",
          ("Microsoft IIS", "6.0") in products("80/tcp open http Microsoft-IIS/6.0"))
    check("OpenSSH 7.2 username enumeration",
          ("OpenSSH (username enumeration)", "7.2") in
          products("22/tcp open ssh OpenSSH 7.2p2 Ubuntu"))

    print("\n\033[1mBranch-aware and range predicates (no flat '<')\033[0m")
    check("Tomcat 8.5.30 (below its branch fix) is flagged",
          ("Apache Tomcat", "8.5.30") in
          products("8080/tcp open http Apache Tomcat 8.5.30"))
    check("Tomcat 8.5.60 (patched branch) is NOT flagged — a flat '<9.0.31' "
          "would wrongly catch it",
          products("8080/tcp open http Apache Tomcat 8.5.60"), set())
    check("OpenSSH 9.2p1 is in the regreSSHion range",
          any(p == "OpenSSH (regreSSHion)"
              for p, _ in products("22/tcp open ssh OpenSSH 9.2p1")))
    check("OpenSSH 9.8p1 (fixed) is not regreSSHion",
          any(p == "OpenSSH (regreSSHion)"
              for p, _ in products("22/tcp open ssh OpenSSH 9.8p1")), False)
    check("Webmin 1.920 RCE",
          ("Webmin", "1.920") in
          products("10000/tcp open http MiniServ 1.920 (Webmin httpd)"))
    check("Elasticsearch 1.1.1 Groovy RCE",
          ("Elasticsearch", "1.1.1") in
          products("9200/tcp open http Elasticsearch REST API 1.1.1"))
    check("the UnrealIRCd 3.2.8.1 backdoor",
          ("UnrealIRCd", "3.2.8.1") in
          products("6667/tcp open irc UnrealIRCd 3.2.8.1"))
    check("the PHP 8.1.0-dev backdoor build",
          ("PHP (backdoored dev build)", "8.1.0-dev") in
          products("80/tcp open http PHP 8.1.0-dev"))

    print("\n\033[1mNothing with a version silently passes (review fallback)\033[0m")
    # The core complaint: an unflagged version read as green. Now every CPE-
    # pinned service that the table does not confidently flag is surfaced for
    # review with a CVE-search link.
    nmap = ("22/tcp open ssh OpenSSH 9.8p1 Ubuntu\n"
            "80/tcp open http nginx 1.24.0\n"
            "Service Info: CPE: cpe:/a:openbsd:openssh:9.8p1, "
            "cpe:/a:nginx:nginx:1.24.0, cpe:/o:linux:linux_kernel\n")
    findings, reviews = sc.analyze(nmap)
    rev = {(r.product, r.version) for r in reviews}
    check("a modern nginx with no table entry is listed for review",
          ("nginx", "1.24.0") in rev)
    check("   with an NVD CVE-search link",
          any("nvd.nist.gov" in r.link and "nginx" in r.link
              for r in reviews))
    check("   attached to the right port line",
          any(r.product == "nginx" and "80/tcp" in r.port_line
              for r in reviews))
    # A host whose version IS confidently flagged must not ALSO appear as an
    # unresolved review row.
    rep_text = ("8291/tcp open winbox MikroTik WinBox\n"
                "Service Info: OS: RouterOS 6.45.8; "
                "CPE: cpe:/o:mikrotik:routeros:6.45.8\n")
    kf, kr = sc.analyze(rep_text)
    check("a confidently-flagged RouterOS is not double-listed for review",
          any(r.version == "6.45.8" for r in kr), False)

    print("\n\033[1mPatched / modern versions are NOT flagged\033[0m")
    check("Apache 2.4.58 is clean",
          products("80/tcp open http Apache httpd 2.4.58"), set())
    check("OpenSSH 9.6 is clean of the enum bug",
          any(p == "OpenSSH (username enumeration)"
              for p, _ in products("22/tcp open ssh OpenSSH 9.6p1")), False)
    check("vsftpd 3.0.5 is clean",
          products("21/tcp open ftp vsftpd 3.0.5"), set())
    check("empty input is safe", sc.scan(""), [])
    check("no findings and no reviews → no report",
          sc.format_report([], []), "")

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
