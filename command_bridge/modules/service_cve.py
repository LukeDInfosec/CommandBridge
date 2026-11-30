"""Known-vulnerable service/version knowledge base.

`port_risk.py` rates EXPOSURE — "SNMP is cleartext", "RDP should not face the
internet". It deliberately says nothing about whether the *software version*
that answered has a published vulnerability. That is the gap this module fills:
a curated, data-driven table of service versions with known CVEs, and a
scanner that reads nmap `-sV`/`-sC` output and flags them.

The point is that Command Bridge should not need Nessus to notice that
`8291/tcp open winbox MikroTik WinBox  RouterOS 6.45.8` is a critical finding.

Adding an entry is the whole job — drop a VulnEntry in KNOWN_VULNS. Each entry
is deliberately narrow (a product, a version predicate, the CVEs, a one-line
why) so a match is high-signal rather than a guess. Where exact per-CVE version
ranges are impractical, a conservative "<= last known-vulnerable release"
threshold is used and the note says so; a pentester confirms the exact CVE.

Everything here is matched against banners the scan already has. It makes no
network requests of its own.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


# ── version helpers ──────────────────────────────────────────────────────────

def version_tuple(v: str):
    """Leading dotted-numeric part of a version as a tuple of ints.

    "6.45.8" -> (6, 45, 8); "7.2p2" -> (7, 2); "2.4.49" -> (2, 4, 49);
    "8.1.0-dev" -> (8, 1, 0); "1.3.3c" -> (1, 3, 3). Everything from the first
    non-digit/non-dot onward (p2, -dev, c, ~deb) is dropped, so a portable or
    packaging suffix never invents an extra version component.
    """
    m = re.match(r"\d+(?:\.\d+)*", (v or "").strip())
    if not m:
        return ()
    return tuple(int(n) for n in m.group(0).split("."))[:4]


def le(version: str, ceiling: str) -> bool:
    """version <= ceiling, comparing dotted-numeric parts. Unknown → False."""
    a, b = version_tuple(version), version_tuple(ceiling)
    return bool(a) and a <= b


def lt(version: str, ceiling: str) -> bool:
    a, b = version_tuple(version), version_tuple(ceiling)
    return bool(a) and a < b


def between(version: str, low: str, high: str) -> bool:
    """low <= version <= high, inclusive, dotted-numeric."""
    v = version_tuple(version)
    return bool(v) and version_tuple(low) <= v <= version_tuple(high)


# ── a few predicates that need branch awareness (a single '<' is wrong) ──────

def _tomcat_ghostcat(v: str) -> bool:
    """Ghostcat (CVE-2020-1938) was fixed per-branch, so a flat '< 9.0.31'
    would wrongly clear a patched 8.5.x. Judge by the branch."""
    t = version_tuple(v)
    if len(t) < 2:
        return False
    branch, patch = t[:2], (t[2] if len(t) > 2 else 0)
    if branch == (9, 0):
        return patch < 31
    if branch == (8, 5):
        return patch < 51
    if branch == (8, 0):
        return True            # 8.0.x is end-of-life and below the fix line
    if branch == (7, 0):
        return patch < 100
    return t < (7, 0)


def _openssh_regresshion(v: str) -> bool:
    """regreSSHion (CVE-2024-6387): 8.5p1–9.7p1, plus very old < 4.4p1."""
    t = version_tuple(v)
    return bool(t) and ((8, 5) <= t <= (9, 7) or t < (4, 4))


# ── the table ────────────────────────────────────────────────────────────────

@dataclass
class VulnEntry:
    product: str
    #: Regex (case-insensitive, searched across the whole service's text) that
    #: both identifies the product and captures its version in group 1.
    pattern: str
    #: version string -> True when that version is affected.
    affected: "callable"
    severity: str            # CRITICAL / HIGH / MEDIUM
    cves: tuple              # the headline CVE IDs
    why: str                 # one line for the report
    #: Optional: only consider this entry when the service/port looks right.
    service_hint: tuple = field(default_factory=tuple)


#: CRITICAL/HIGH/MEDIUM ordering for sorting the summary.
_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


KNOWN_VULNS = (
    # ── MikroTik RouterOS / WinBox — the reported case ───────────────────────
    VulnEntry(
        "MikroTik RouterOS",
        r"RouterOS[\s:/]+v?(\d+\.\d+(?:\.\d+)?)",
        # 6.x is end-of-line and carries a stack of serious CVEs; the WinBox
        # service (8291) in particular has had unauthenticated RCE and the
        # CVE-2018-14847 path traversal that leaks admin credentials.
        lambda v: lt(v, "6.49.10") or lt(v, "7.6"),
        "CRITICAL",
        ("CVE-2018-14847", "CVE-2019-3943", "CVE-2023-30799"),
        "MikroTik RouterOS of this age has known unauthenticated issues, "
        "including WinBox credential disclosure / RCE paths. Treat an "
        "internet-facing WinBox (8291) as critical.",
        service_hint=("winbox", "routeros", "mikrotik"),
    ),
    # ── vsftpd 2.3.4 backdoor ────────────────────────────────────────────────
    VulnEntry(
        "vsftpd",
        r"vsftpd[\s/]+(\d+\.\d+\.\d+)",
        lambda v: version_tuple(v) == (2, 3, 4),
        "CRITICAL",
        ("CVE-2011-2523",),
        "vsftpd 2.3.4 shipped with a backdoor that opens a root shell on "
        "6200/tcp when a ':)' smiley is sent in the username.",
        service_hint=("ftp",),
    ),
    # ── ProFTPD 1.3.5 mod_copy ───────────────────────────────────────────────
    VulnEntry(
        "ProFTPD",
        r"ProFTPD[\s/]+(\d+\.\d+\.\d+)",
        lambda v: version_tuple(v) == (1, 3, 5),
        "CRITICAL",
        ("CVE-2015-3306",),
        "ProFTPD 1.3.5's mod_copy allows unauthenticated SITE CPFR/CPTO file "
        "copy, which leads to remote code execution.",
        service_hint=("ftp",),
    ),
    # ── OpenSSH ──────────────────────────────────────────────────────────────
    VulnEntry(
        "OpenSSH (username enumeration)",
        r"OpenSSH[_\s]+(\d+\.\d+)",
        lambda v: lt(v, "7.7"),
        "MEDIUM",
        ("CVE-2018-15473",),
        "OpenSSH before 7.7 allows remote username enumeration via timing / "
        "auth response differences.",
        service_hint=("ssh",),
    ),
    # ── Apache httpd path traversal / RCE (2.4.49–2.4.50) ─────────────────────
    VulnEntry(
        "Apache httpd",
        r"Apache(?:[\s/]+httpd)?[\s/]+(\d+\.\d+\.\d+)",
        lambda v: version_tuple(v) in ((2, 4, 49), (2, 4, 50)),
        "CRITICAL",
        ("CVE-2021-41773", "CVE-2021-42013"),
        "Apache httpd 2.4.49/2.4.50 are vulnerable to path traversal and, "
        "with mod_cgi enabled, remote code execution.",
        service_hint=("http", "apache"),
    ),
    # ── Samba (SambaCry) ─────────────────────────────────────────────────────
    VulnEntry(
        "Samba",
        r"Samba(?:[\s/]+smbd)?[\s/]+(\d+\.\d+\.\d+)",
        lambda v: lt(v, "4.6.4") and version_tuple(v) >= (3, 5, 0),
        "CRITICAL",
        ("CVE-2017-7494",),
        "Samba 3.5.0 up to before 4.6.4/4.5.10/4.4.14 (SambaCry) allows a "
        "malicious client to upload and execute a shared library as root.",
        service_hint=("smb", "samba", "netbios", "microsoft-ds"),
    ),
    # ── Exim RCE ─────────────────────────────────────────────────────────────
    VulnEntry(
        "Exim",
        r"Exim(?:[\s/]+smtpd)?[\s/]+(\d+\.\d+)",
        lambda v: lt(v, "4.92"),
        "CRITICAL",
        ("CVE-2019-10149",),
        "Exim before 4.92 allows remote command execution via a crafted "
        "recipient address (The Return of the WIZard).",
        service_hint=("smtp", "exim"),
    ),
    # ── Microsoft IIS 6.0 WebDAV ─────────────────────────────────────────────
    VulnEntry(
        "Microsoft IIS",
        r"(?:Microsoft[\s-]*IIS|IIS)[/\s]+(\d+\.\d+)",
        lambda v: version_tuple(v) == (6, 0),
        "HIGH",
        ("CVE-2017-7269",),
        "IIS 6.0's WebDAV ScStoragePathFromUrl has a buffer overflow allowing "
        "remote code execution on an unpatched host.",
        service_hint=("http", "iis"),
    ),
    # ── PHP CGI argument injection ───────────────────────────────────────────
    VulnEntry(
        "PHP",
        r"PHP[/\s]+(\d+\.\d+\.\d+)",
        lambda v: lt(v, "5.3.12") or version_tuple(v) == (5, 4, 1),
        "CRITICAL",
        ("CVE-2012-1823",),
        "PHP-CGI before 5.3.12 / 5.4.2 allows source disclosure and remote "
        "code execution via query-string argument injection.",
        service_hint=("http", "php"),
    ),
    # ── Heartbleed (banner-based; nmap often needs a script, kept for the
    #    cases where the version is reported) ─────────────────────────────────
    VulnEntry(
        "OpenSSL (Heartbleed)",
        r"OpenSSL[/\s]+(1\.0\.1[a-f]?)",
        lambda v: re.match(r"1\.0\.1[a-f]?$", v) is not None,
        "CRITICAL",
        ("CVE-2014-0160",),
        "OpenSSL 1.0.1 through 1.0.1f is vulnerable to Heartbleed, leaking "
        "server memory (keys, sessions) to any client. Confirm with a TLS "
        "heartbeat probe.",
        service_hint=("ssl", "https", "tls"),
    ),
    # ── Apache Tomcat — Ghostcat (AJP) ───────────────────────────────────────
    VulnEntry(
        "Apache Tomcat",
        r"(?:Apache[\s/]+)?Tomcat[\s/]+(?:JSP engine[\s/]+)?v?(\d+\.\d+\.\d+)",
        _tomcat_ghostcat,
        "HIGH",
        ("CVE-2020-1938",),
        "Apache Tomcat of this version is vulnerable to Ghostcat — the AJP "
        "connector (usually 8009) allows reading or including files under the "
        "web root, which becomes RCE where uploads are possible.",
        service_hint=("http", "ajp", "tomcat", "coyote"),
    ),
    # ── OpenSSH regreSSHion ──────────────────────────────────────────────────
    VulnEntry(
        "OpenSSH (regreSSHion)",
        r"OpenSSH[_\s]+(\d+\.\d+(?:p\d+)?)",
        _openssh_regresshion,
        "HIGH",
        ("CVE-2024-6387",),
        "OpenSSH 8.5p1–9.7p1 is vulnerable to regreSSHion, an unauthenticated "
        "remote code execution race in sshd. NOTE: distributions backport the "
        "fix without changing the banner — confirm the package build before "
        "reporting.",
        service_hint=("ssh",),
    ),
    # ── Webmin RCE ───────────────────────────────────────────────────────────
    VulnEntry(
        "Webmin",
        r"(?:Webmin|MiniServ)[\s/]+(\d+\.\d+)",
        lambda v: le(v, "1.920"),
        "CRITICAL",
        ("CVE-2019-15107",),
        "Webmin up to 1.920 has an unauthenticated remote command execution "
        "in the password-reset feature (when enabled).",
        service_hint=("http", "webmin", "miniserv"),
    ),
    # ── Elasticsearch Groovy sandbox RCE ─────────────────────────────────────
    VulnEntry(
        "Elasticsearch",
        r"Elasticsearch[^\d\n]{0,30}(\d+\.\d+\.\d+)",
        lambda v: lt(v, "1.4.5"),
        "CRITICAL",
        ("CVE-2015-1427",),
        "Elasticsearch before 1.4.5 allows remote code execution through the "
        "Groovy scripting sandbox, typically on an exposed 9200/tcp.",
        service_hint=("http", "elasticsearch"),
    ),
    # ── UnrealIRCd backdoor ──────────────────────────────────────────────────
    VulnEntry(
        "UnrealIRCd",
        r"UnrealIRCd[\s/]*(\d+\.\d+\.\d+(?:\.\d+)?)",
        lambda v: version_tuple(v)[:4] == (3, 2, 8, 1),
        "CRITICAL",
        ("CVE-2010-2075",),
        "This UnrealIRCd 3.2.8.1 build was distributed with a backdoor that "
        "executes commands sent after an 'AB;' token.",
        service_hint=("irc",),
    ),
    # ── PHP 8.1.0-dev backdoor ───────────────────────────────────────────────
    VulnEntry(
        "PHP (backdoored dev build)",
        r"PHP[/\s]+(8\.1\.0-dev)",
        lambda v: True,
        "CRITICAL",
        ("N/A — known backdoor",),
        "This PHP 8.1.0-dev build was briefly backdoored upstream: it runs "
        "commands supplied in a User-Agentt (sic) header.",
        service_hint=("http", "php"),
    ),
    # ── ProFTPD 1.3.3c backdoor ──────────────────────────────────────────────
    VulnEntry(
        "ProFTPD (backdoored source)",
        r"ProFTPD[\s/]+(1\.3\.3c)",
        lambda v: True,
        "CRITICAL",
        ("CVE-2010-3867", "OSVDB-69562"),
        "ProFTPD 1.3.3c was distributed from a compromised mirror with a "
        "backdoor that opens a root shell on the 'HELP ACIDBITCHEZ' command.",
        service_hint=("ftp",),
    ),
)


# ── scanning nmap output ─────────────────────────────────────────────────────

@dataclass
class CveFinding:
    product: str
    version: str
    severity: str
    cves: tuple
    why: str
    port_line: str = ""

    def sort_key(self):
        return (_SEV_RANK.get(self.severity, 9), self.product)


_PORT_LINE_RE = re.compile(
    r"(?m)^\s*(\d{1,5})/(?:tcp|udp)\s+open\s+.*$")


def _port_line_for(text: str, match_pos: int) -> str:
    """The nearest `NNN/tcp open ...` line at or above a match, for context."""
    head = text[:match_pos]
    best = ""
    for m in _PORT_LINE_RE.finditer(head):
        best = m.group(0).strip()
    return best


def _port_line_mentioning(text: str, *needles) -> str:
    """A `NNN/tcp open ...` line whose text contains one of the needles.

    CPE strings are aggregated into a trailing 'Service Info:' line, so a
    position-based lookup maps them all to the last port. Matching on the
    product/vendor name instead attaches each to the right port when nmap put
    the name on the port line (the common case)."""
    low = [n.lower() for n in needles if n]
    for m in _PORT_LINE_RE.finditer(text):
        line = m.group(0)
        ll = line.lower()
        if any(n in ll for n in low):
            return line.strip()
    return ""


def scan(text: str):
    """Return a de-duplicated list of CveFindings for an nmap output blob."""
    text = text or ""
    findings = {}
    for entry in KNOWN_VULNS:
        for m in re.finditer(entry.pattern, text, re.IGNORECASE):
            version = m.group(1)
            try:
                hit = entry.affected(version)
            except Exception:
                hit = False
            if not hit:
                continue
            key = (entry.product, version)
            if key in findings:
                continue
            # Prefer a port line that actually names this service (RouterOS is
            # matched from a trailing 'Service Info:' line, so the position of
            # the match is not near its own port). Fall back to position.
            needles = list(entry.service_hint) + entry.product.split()
            port_line = (_port_line_mentioning(text, *needles)
                         or _port_line_for(text, m.start()))
            findings[key] = CveFinding(
                product=entry.product,
                version=version,
                severity=entry.severity,
                cves=entry.cves,
                why=entry.why,
                port_line=port_line,
            )
    return sorted(findings.values(), key=lambda f: f.sort_key())


# ── generic "this version exists — go check its CVEs" fallback ───────────────
#
# A curated table can never cover every vulnerable version, and the whole point
# of the complaint that started this was that an unflagged version should not
# read as clean. So every service nmap pins to a concrete version — via its CPE
# line, which is the cleanest source — that the table did NOT already flag is
# surfaced for review with a direct CVE-search link. Nothing with a version
# silently passes.

@dataclass
class ReviewItem:
    product: str
    version: str
    link: str
    port_line: str = ""


#: Products with no version, or so generic the link is noise, are not worth a
#: review row — they carry no version to look up.
def _nvd_link(product: str, version: str) -> str:
    from urllib.parse import quote_plus
    q = quote_plus(f"{product.replace('_', ' ')} {version}")
    return (f"https://nvd.nist.gov/vuln/search/results?form_type=Basic"
            f"&results_type=overview&query={q}&search_type=all")


_CPE_RE = re.compile(
    r"cpe:/[aoh]:([a-z0-9_\-]+):([a-z0-9_\-]+):([0-9][0-9a-z.\-_]*)",
    re.IGNORECASE)


def review_services(text: str, known_findings=None):
    """Versioned services (from CPE lines) not already in a confident finding."""
    text = text or ""
    known = known_findings or []
    # Match a review row to a known finding loosely: same version and the
    # product name overlaps, so we don't list RouterOS twice.
    def already_flagged(product, version):
        vt = version_tuple(version)
        for f in known:
            # Compare numerically so a CPE "7.2p2" matches a banner "7.2".
            same_version = (version == f.version
                            or (vt and vt == version_tuple(f.version)))
            if not same_version:
                continue
            fp = f.product.lower()
            if (product.lower() in fp
                    or fp.split()[0] in product.lower()
                    or any(h in product.lower()
                           for h in (fp.replace("(", " ").split()))):
                return True
        return False

    seen, items = set(), []
    for m in _CPE_RE.finditer(text):
        vendor, product, version = m.group(1), m.group(2), m.group(3)
        version = version.rstrip(".")
        if not version or not re.search(r"\d", version):
            continue
        key = (product.lower(), version)
        if key in seen or already_flagged(product, version):
            continue
        seen.add(key)
        items.append(ReviewItem(
            product=product.replace("_", " "),
            version=version,
            link=_nvd_link(product, version),
            port_line=_port_line_mentioning(text, product, vendor,
                                            product.replace("_", " ")),
        ))
    return items


def _catalog_findings(text: str):
    """Findings sourced from the updatable NVD cache (cve_catalog), if present.

    These supplement the built-in table: when the operator has pressed
    'Update CVE Data', a detected version is matched against the cached NVD
    ranges and any hits become findings in their own right.
    """
    try:
        from command_bridge.modules import cve_catalog
    except Exception:                                   # noqa: BLE001
        return []
    try:
        if not cve_catalog.has_data():
            return []
    except Exception:                                   # noqa: BLE001
        return []

    out = {}
    for m in _CPE_RE.finditer(text):
        vendor, product, version = m.group(1), m.group(2), m.group(3).rstrip(".")
        if not re.search(r"\d", version):
            continue
        key = (product.lower(), version)
        if key in out:
            continue
        try:
            hits = cve_catalog.match(vendor, product, version)
        except Exception:                               # noqa: BLE001
            hits = []
        if not hits:
            continue
        top = hits[0]
        score = top.get("score")
        why = (f"{len(hits)} CVE(s) in the updated NVD catalogue affect this "
               f"version")
        why += f" (worst CVSS {score})." if score is not None else "."
        out[key] = CveFinding(
            product=product.replace("_", " "),
            version=version,
            severity=(top.get("severity") or "HIGH"),
            cves=tuple(h["cve"] for h in hits[:8]),
            why=why,
            port_line=_port_line_mentioning(text, product, vendor,
                                            product.replace("_", " ")),
        )
    return list(out.values())


def _same_service(a_product, a_version, b_product, b_version):
    if a_version != b_version and version_tuple(a_version) != version_tuple(b_version):
        return False
    ap, bp = a_product.lower(), b_product.lower()
    return ap in bp or bp in ap or ap.split()[0] == bp.split()[0]


def analyze(text: str):
    """Everything in one call: (confident findings, review items).

    Findings = the built-in table plus any matches from the updatable NVD
    cache; review items = version-pinned services neither of those covered.
    """
    findings = scan(text)
    for cf in _catalog_findings(text):
        if any(_same_service(cf.product, cf.version, f.product, f.version)
               for f in findings):
            continue
        findings.append(cf)
    findings.sort(key=lambda f: f.sort_key())
    return findings, review_services(text, findings)


_SEV_TAG = {"CRITICAL": "[CRITICAL]", "HIGH": "[HIGH]",
            "MEDIUM": "[MEDIUM]", "LOW": "[LOW]"}


def format_report(findings, reviews=None) -> str:
    """A console-ready block for the findings and review items (empty if none)."""
    reviews = reviews or []
    if not findings and not reviews:
        return ""
    lines = []
    if findings:
        lines += ["", "=" * 68,
                  "  KNOWN-VULNERABLE SERVICE VERSIONS (from nmap output)",
                  "=" * 68]
        for f in findings:
            tag = _SEV_TAG.get(f.severity, "[INFO]")
            where = f" — {f.port_line}" if f.port_line else ""
            lines.append(f"{tag}  {f.product} {f.version}{where}")
            lines.append(f"           CVEs: {', '.join(f.cves)}")
            lines.append(f"           {f.why}")
        lines.append("=" * 68)
        lines.append("[i] Version-based matches — confirm the specific CVE "
                     "against the live service before reporting.")
    if reviews:
        lines += ["", "-" * 68,
                  "  VERSIONED SERVICES TO REVIEW (no confident match — check CVEs)",
                  "-" * 68]
        for r in reviews:
            where = f" — {r.port_line}" if r.port_line else ""
            lines.append(f"[REVIEW]  {r.product} {r.version}{where}")
            lines.append(f"           {r.link}")
        lines.append("-" * 68)
        lines.append("[i] These carry a pinned version but no entry in the "
                     "built-in table — follow the link to check for CVEs.")
    lines.append("")
    return "\n".join(lines)
