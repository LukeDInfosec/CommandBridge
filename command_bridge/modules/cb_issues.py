"""
Named issues — the difference between a scanner and a report.

Burp's scanner does not hand you the line its check printed. It hands you an
*issue definition*: a settled name, a severity, a paragraph on what the problem
actually is, a paragraph on how to fix it, and a CWE. The raw output of the
check becomes the evidence underneath it.

That is what this module is. ``ISSUES`` is the library; ``for_testssl`` maps
one of testssl's JSON records onto an entry in it. The effect on the Coffee
Break screen is the one Luke asked for: a host offering CBC ciphers produces a
finding called **Lucky 13**, not a truncated copy of testssl's own sentence,
and the list of CBC ciphers it printed becomes the proof underneath.

Anything testssl reports that has no entry here still comes through — it just
comes through as a generic TLS finding, with its own text intact rather than
chopped at ninety characters.
"""

from __future__ import annotations

import re

# ─────────────────────────────────────────────────────────────────────────────
#  The library
# ─────────────────────────────────────────────────────────────────────────────
#
# Each entry: severity, title, detail, remediation, cwe, references.
# Severity is the one the issue carries in general; a scanner that is more
# certain than usual can raise it, but the default is here so that two runs of
# the same finding never disagree with each other.

#: Issue keys whose severity legitimately comes from the tool rather than
#: from here: one is a passthrough for "whatever CVE this happens to be", the
#: others are catch-alls with no fixed meaning of their own.
TOOL_RATED = {"known_cve", "tls_generic", "scan_information"}

#: Issues the scanners can detect but that this house does not report in an
#: assessment — low-signal findings a tester would not raise. They are still
#: DETECTED (the console says so, and nothing about the detection logic
#: changes), but they are kept out of the findings list by default.
#:
#: BREACH is the example that prompted this: it needs HTTP compression, a
#: secret and attacker-controlled input reflected in the same response, and
#: no masking — a combination a scanner cannot actually confirm, and most
#: testers do not flag it. It is suppressed here rather than deleted so the
#: decision is in one visible place and easy to change.
DEFAULT_LOW_SIGNAL = frozenset({
    "breach",
})


def _issue(severity, title, detail, remediation, cwe="", references=()):
    return {"severity": severity, "title": title, "detail": detail,
            "remediation": remediation, "cwe": cwe,
            "references": list(references)}


#: Keys that are OBSERVATIONS, not issues.
#:
#: A finding has to be able to say "this is what was seen" without
#: borrowing a vulnerability class to say it in — that is what the
#: decision engine falls back to when a detector's class cannot be
#: supported by its evidence. These entries carry no remediation and no
#: CWE on purpose: there is nothing to fix and nothing to classify,
#: because no weakness is being claimed. Writing advice for them would
#: put back exactly the boilerplate the Findings section was cut down to
#: remove.
#:
#: Declared here rather than exempted inside a test, so the exemption is
#: visible to anyone reading the library.
OBSERVATION_KEYS = frozenset({
    "security_header_observation",
    "content_observation",
    "path_observation",
})

ISSUES = {
    # ── observations, named as observations ──────────────────────────────
    #
    # A finding has to be able to say "this is what was seen" without
    # borrowing a vulnerability class to say it in. Without these keys,
    # a detector that reads a header had nowhere to land except a class
    # that claimed more than the header shows.
    "xss_protection_deprecated": _issue(
        "INFO", "Deprecated X-XSS-Protection header",
        "The response sets the legacy X-XSS-Protection header. Chrome "
        "removed the XSS auditor in 2019 and no current browser acts on "
        "this header, so neither its presence nor its value affects the "
        "application's security. It is not evidence of a cross-site "
        "scripting vulnerability.",
        "Remove the header, or leave it — it has no effect either way. A "
        "Content-Security-Policy is what restricts script execution.",
        "CWE-1022"),
    "security_header_observation": _issue(
        "INFO", "Security header observation",
        "A scanner reported a response header. The header and its value "
        "are recorded; no vulnerability is claimed from them alone.",
        "", "CWE-16"),
    "content_observation": _issue(
        "INFO", "Response content observation",
        "A scanner read something out of a response. The observation is "
        "recorded; no vulnerability is claimed from it alone.",
        "", ""),
    "path_observation": _issue(
        "INFO", "Reachable path",
        "A path answered. That it answered is recorded; what it serves and "
        "whether that matters has not been established.",
        "", ""),
    # ── component identification, kept apart from exploitation ───────────
    #
    # A component fingerprint, a known-vulnerable component and a
    # confirmed exploitable vulnerability are three findings. Collapsing
    # them is how Nikto's JAMon line — which identifies an admin
    # interface and mentions that old versions had XSS — was published as
    # a HIGH reflected XSS with no parameter, payload or reflection.
    "component_admin_exposed": _issue(
        "MEDIUM", "Administrative interface is reachable",
        "An administrative or monitoring interface answers on this host. "
        "That is the finding: the interface is reachable. Whether any "
        "historical vulnerability in the product applies depends on its "
        "version, which is reported separately when it can be read.",
        "Restrict the interface to trusted networks or require "
        "authentication in front of it.",
        "CWE-284"),
    "component_known_vulnerable": _issue(
        "MEDIUM", "Component version with known vulnerabilities",
        "The component's version was established and falls in a range with "
        "published vulnerabilities. The CVE is context about the product, "
        "not a demonstration against this host — exploitability still "
        "depends on configuration and exposure.",
        "Update the component to a supported version.",
        "CWE-1395"),
    "sri_missing": _issue(
        "LOW", "Subresource Integrity missing on external script",
        "The page loads a script or stylesheet from another origin with no "
        "integrity attribute, so the browser cannot tell whether the file "
        "it received is the file the author intended. If that origin is "
        "ever compromised, the script runs with this page's privileges.",
        "Add an integrity attribute with the expected hash, plus "
        "crossorigin, to external script and link tags.",
        "CWE-353",
        ("https://developer.mozilla.org/en-US/docs/Web/Security/"
         "Subresource_Integrity",)),
    "shell_history_exposed": _issue(
        "HIGH", "Exposed shell history file",
        "A shell history file is readable over HTTP and its contents were "
        "returned. Command history routinely holds credentials passed on "
        "the command line, internal hostnames and database connection "
        "strings.",
        "Remove the file from the web root and stop serving dotfiles.",
        "CWE-200"),
    "private_key_exposed": _issue(
        "CRITICAL", "Exposed private key",
        "A private key file is readable over HTTP and its contents were "
        "returned. Whatever the key authenticates can be impersonated.",
        "Remove the key from the web root and rotate it — treat it as "
        "compromised.",
        "CWE-522"),
    # ── TLS: the named attacks ───────────────────────────────────────────
    "lucky13": _issue(
        "LOW", "Lucky13",
        "The server negotiates CBC-mode cipher suites. The way TLS composes "
        "MAC-then-encrypt with CBC padding leaks, through the time taken to "
        "reject a record, whether the padding was well formed. Given enough "
        "captured records an attacker on the path can recover plaintext a byte "
        "at a time — session cookies being the usual target. The listed suites "
        "are the ones this host actually agreed to.",
        "Prefer AEAD suites (AES-GCM, ChaCha20-Poly1305) and remove the CBC "
        "suites from the server's cipher list. On TLS 1.3 this is automatic; "
        "on TLS 1.2 it means an explicit cipher string.",
        "CWE-203", ("CVE-2013-0169", "https://www.isg.rhul.ac.uk/tls/")),
    "beast": _issue(
        "LOW", "BEAST (CBC ciphers over TLS 1.0)",
        "TLS 1.0 uses a predictable CBC initialisation vector, which lets an "
        "attacker who can inject chosen plaintext into the same connection "
        "recover earlier blocks. Every modern browser has client-side "
        "mitigations, which is why this is low rather than high, but the "
        "protocol version that makes it possible should not be on.",
        "Disable TLS 1.0 and 1.1 entirely.",
        "CWE-326", ("CVE-2011-3389",)),
    "poodle": _issue(
        "MEDIUM", "TLS/SSL POODLE Vulnerability",
        "SSLv3's CBC padding is not covered by the MAC, so a man in the middle "
        "who can force a downgrade to SSLv3 can decrypt a byte at a time.",
        "Disable SSLv3. There is no configuration that makes it safe.",
        "CWE-310", ("CVE-2014-3566",)),
    "sweet32": _issue(
        "MEDIUM", "Sweet32 (64-bit block ciphers)",
        "3DES and Blowfish use a 64-bit block, so a birthday collision becomes "
        "likely after roughly 32GB on one connection — enough to recover "
        "repeated plaintext such as a session cookie from a long-lived "
        "connection.",
        "Remove 3DES and any other 64-bit block cipher from the cipher list.",
        "CWE-327", ("CVE-2016-2183",)),
    "robot": _issue(
        "HIGH", "ROBOT (RSA PKCS#1 v1.5 padding oracle)",
        "The server's different responses to malformed RSA padding form an "
        "oracle. With enough queries an attacker can decrypt a recorded session "
        "or forge a signature with the server's private key, without ever "
        "holding the key.",
        "Disable RSA key-exchange cipher suites; use ECDHE throughout. Patch "
        "the TLS stack.",
        "CWE-203", ("CVE-2017-13099", "https://robotattack.org/")),
    "heartbleed": _issue(
        "HIGH", "OpenSSL Heartbleed",
        "The server returns up to 64KB of its own process memory for each "
        "malformed heartbeat request. That memory routinely contains session "
        "tokens, credentials and the server's private key. There is no trace "
        "of it in any log.",
        "Update OpenSSL, then reissue and revoke the certificate and invalidate "
        "every session — assume the key has been taken.",
        "CWE-119", ("CVE-2014-0160",)),
    "ccs": _issue(
        "HIGH", "CCS injection",
        "The server accepts a ChangeCipherSpec message early in the handshake, "
        "which lets a man in the middle force both sides onto keying material "
        "they know, and so read and modify the session.",
        "Update OpenSSL to a patched release.",
        "CWE-310", ("CVE-2014-0224",)),
    "ticketbleed": _issue(
        "HIGH", "Ticketbleed (session-ticket memory disclosure)",
        "The F5 TLS stack returns uninitialised memory alongside the session "
        "ID, leaking up to 31 bytes per handshake from another connection.",
        "Apply the F5 fix, or disable session tickets.",
        "CWE-200", ("CVE-2016-9244",)),
    "drown": _issue(
        "HIGH", "SSL DROWN Attack",
        "A server that still speaks SSLv2 anywhere on the same key lets an "
        "attacker decrypt recorded TLS sessions, even sessions made by clients "
        "that never used SSLv2.",
        "Disable SSLv2 on every service sharing the key, and reissue the "
        "certificate.",
        "CWE-310", ("CVE-2016-0800",)),
    "freak": _issue(
        "HIGH", "SSL/TLS EXPORT_RSA <= 512bit Cipher Suites Supported (FREAK)",
        "The server offers export cipher suites, so a man in the middle can "
        "force a 512-bit RSA key exchange and factor it in hours.",
        "Remove all EXPORT cipher suites.",
        "CWE-310", ("CVE-2015-0204",)),
    "logjam": _issue(
        "MEDIUM", "Logjam (weak or common Diffie-Hellman parameters)",
        "The server's DH group is either export grade or one of the well-known "
        "primes that have been precomputed. Either way the key exchange can be "
        "broken and the session read.",
        "Use a unique 2048-bit-or-larger DH group, or prefer ECDHE.",
        "CWE-310", ("CVE-2015-4000", "https://weakdh.org/")),
    "crime": _issue(
        "MEDIUM", "CRIME (TLS-level compression enabled)",
        "Compression before encryption means the ciphertext length reveals how "
        "much the injected data matched the secret, which recovers session "
        "cookies byte by byte.",
        "Disable TLS compression.",
        "CWE-310", ("CVE-2012-4929",)),
    "breach": _issue(
        "LOW", "BREACH (HTTP compression with reflected input)",
        "HTTP-level compression of a response that contains both a secret (a "
        "CSRF token) and attacker-controlled input leaks the secret through the "
        "response length.",
        "Mask per-response secrets, separate secrets from reflected input, or "
        "disable compression on responses containing tokens.",
        "CWE-310", ("CVE-2013-3587",)),
    "rc4": _issue(
        "MEDIUM", "TLS/SSL Server Supports RC4 Cipher Algorithms",
        "RC4's keystream is measurably biased. A cookie sent across enough "
        "sessions can be recovered from those biases alone.",
        "Remove every RC4 suite from the cipher list.",
        "CWE-327", ("RFC 7465",)),
    "renegotiation": _issue(
        "MEDIUM", "SSL/TLS Renegotiation Handshakes MiTM Plaintext Data Injection",
        "Renegotiation without RFC 5746 binding lets an attacker prepend chosen "
        "plaintext to the victim's request; client-initiated renegotiation is "
        "in any case a cheap way to exhaust the server's CPU.",
        "Require secure renegotiation and refuse client-initiated "
        "renegotiation.",
        "CWE-310", ("CVE-2009-3555",)),
    "fallback": _issue(
        "LOW", "No downgrade protection (TLS_FALLBACK_SCSV missing)",
        "Without the fallback signalling suite, an attacker who interrupts the "
        "handshake can make each side think the other only speaks an older "
        "protocol version.",
        "Enable TLS_FALLBACK_SCSV in the TLS stack.",
        "CWE-757", ("RFC 7507",)),

    # ── TLS: protocol versions and certificates ──────────────────────────
    "obsolete_protocol": _issue(
        "MEDIUM", "Obsolete TLS protocol version enabled",
        "The host still negotiates a protocol version that is deprecated and "
        "carries known attacks. Browsers have already removed support, so this "
        "is usually serving nothing but an attacker's downgrade.",
        "Offer TLS 1.2 and 1.3 only.",
        "CWE-326", ("RFC 8996",)),
    "cert_expiring": _issue(
        "LOW", "TLS Certificate Expires Soon (<30 days)",
        "The certificate is still valid but not for much longer. Worth "
        "raising because the failure mode is an outage plus a browser "
        "interstitial, and because a certificate close to expiry is often a "
        "sign that nothing is automating the renewal.",
        "Renew it, and automate the renewal so the date stops being "
        "something anyone has to remember.",
        "CWE-298"),
    "cert_expired": _issue(
        "MEDIUM", "Expired SSL Certificate",
        "Every client sees an interstitial warning, and the ones that do not — "
        "mobile apps, API clients — typically fail closed or, worse, are "
        "configured to ignore certificate errors entirely.",
        "Renew the certificate and automate the renewal.",
        "CWE-298"),
    "cert_untrusted": _issue(
        "MEDIUM", "SSL Certificate Cannot Be Trusted",
        "The chain is self-signed, incomplete, or signed by an authority the "
        "client does not trust. Users are trained by it to click through the "
        "warning that would otherwise stop a real attack.",
        "Serve the full chain from a publicly trusted authority.",
        "CWE-295"),
    "cert_hostname": _issue(
        "MEDIUM", "Certificate does not match the hostname",
        "The common name and subject alternative names do not cover the name "
        "the client asked for, so the certificate cannot authenticate this "
        "host.",
        "Reissue with the correct names, or serve the right certificate for "
        "this virtual host.",
        "CWE-297"),
    "cert_weak_signature": _issue(
        "MEDIUM", "SSL Certificate Signed with Weak Hashing Algorithm",
        "The certificate is signed with an algorithm (MD5, SHA-1) for which "
        "collisions are practical, so a forged certificate is possible.",
        "Reissue with SHA-256 or better.",
        "CWE-327"),
    "cert_weak_key": _issue(
        "MEDIUM", "SSL Certificate Chain Contains RSA Keys Less Than 2048 Bits",
        "The key is below the size now considered sound, which shortens the "
        "work needed to recover it.",
        "Reissue with a 2048-bit RSA key or a 256-bit elliptic curve key.",
        "CWE-326"),
    "weak_cipher": _issue(
        "MEDIUM", "SSL Weak Cipher Suites Supported",
        "The server accepts suites with no encryption, export-grade key sizes, "
        "or broken primitives. Any of them can be forced by an attacker who "
        "controls the handshake.",
        "Set an explicit modern cipher list and remove NULL, anonymous, "
        "export and 3DES suites.",
        "CWE-327"),
    "tls_weak_signature_alg": _issue(
        "LOW", "Weak signature algorithms offered for TLS 1.2",
        "The server advertises SHA-1 among the signature algorithms it will "
        "accept for the handshake. SHA-1 collisions have been practical since "
        "2017, so a signature over it is not a proof of anything: an attacker "
        "who can produce a collision can have one signature validate two "
        "different handshakes. RSA-PKCS#1 v1.5 signatures (shown as plain "
        "'RSA+SHA…' rather than 'RSA-PSS-RSAE+SHA…') are also the weaker of "
        "the two schemes on offer and are what the ROBOT family of padding "
        "oracle attacks works against.",
        "Remove SHA-1 from the signature_algorithms list and prefer RSA-PSS "
        "or ECDSA. On OpenSSL this is the SignatureAlgorithms option; on IIS "
        "it is the cipher suite order policy.",
        "CWE-327"),
    "caa_missing": _issue(
        "INFO", "No CAA record published",
        "No DNS CAA record says which certificate authorities may issue for "
        "this name, so any public CA will. It is not a vulnerability; it is a "
        "control that is available and not switched on.",
        "Publish a CAA record naming the authorities you actually use.",
        "CWE-16"),
    "login_panel_exposed": _issue(
        "MEDIUM", "Administrative login panel publicly reachable",
        "A management or CMS login page is reachable from the internet. It "
        "gives an attacker a place to spray credentials, a version to look up "
        "and, on most products, a different authentication path from the one "
        "the application's own users take. It is usually the first thing "
        "found and the last thing anybody restricts.",
        "Restrict the panel by source address or put it behind a VPN; if it "
        "must stay public, enforce multi-factor authentication and rate "
        "limiting on it.",
        "CWE-284"),
    "scan_information": _issue(
        "INFO", "Scanner observation",
        "Descriptive output from a tool. Not a finding in itself; kept "
        "because it is useful context for the ones that are.",
        "No action required.",
        "CWE-16"),

    "tls_generic": _issue(
        "LOW", "TLS configuration weakness",
        "Reported by testssl against the TLS configuration.",
        "Review against the server's TLS hardening guide.",
        "CWE-326"),

    # ── Transport ────────────────────────────────────────────────────────
    "cleartext_http": _issue(
        "HIGH", "Unencrypted communications",
        "The application is served over HTTP. Everything — credentials, "
        "session cookies, the content itself — is readable and modifiable by "
        "anyone on the path, and there is no way for the client to know it is "
        "talking to the right server.",
        "Redirect all HTTP to HTTPS and send HSTS.",
        "CWE-319"),
    "mixed_content": _issue(
        "LOW", "Mixed content",
        "An HTTPS page pulls in scripts, styles or frames over HTTP. An "
        "attacker who can modify that request controls the page.",
        "Serve every subresource over HTTPS; add "
        "upgrade-insecure-requests to the CSP.",
        "CWE-311"),
    "cacheable_https": _issue(
        "LOW", "Cacheable HTTPS response",
        "A response containing sensitive content has no cache directives, so "
        "proxies and the browser's disk cache may keep a copy where another "
        "user of the machine can read it.",
        "Send Cache-Control: no-store on responses carrying private data.",
        "CWE-525"),

    # ── Response headers ─────────────────────────────────────────────────
    "csp_missing": _issue(
        # LOW, not MEDIUM: the absence of a defence-in-depth header is not
        # itself a way in. A *misconfigured* CSP rates higher, because the
        # operator believes they are covered when they are not.
        "LOW", "Content-Security-Policy is missing",
        "Without a CSP an injected script runs with the full privileges of "
        "the page. It is the single most effective mitigation against XSS, "
        "and the only one that limits the damage when everything else fails.",
        "Set a policy naming the sources you actually use; start in "
        "report-only mode to find them.",
        "CWE-693"),
    "csp_unsafe_script": _issue(
        "MEDIUM", "CSP allows untrusted script execution",
        "The policy permits 'unsafe-inline', 'unsafe-eval' or a wildcard "
        "script source, which means an injected script still runs. The header "
        "is present but is not doing the job it exists for.",
        "Remove unsafe-inline and unsafe-eval; use a per-response nonce or "
        "hash, and name explicit script origins.",
        "CWE-693"),
    # ONE finding for framing, named as the organisation names it.
    #
    # There were two — "CSP allows clickjacking" and "X-Frame-Options
    # missing" — which are the same weakness reached from two headers,
    # and a host with neither header got both findings. The framing
    # policy is now assessed once from the parsed directives and both
    # headers together (modules/csp_analysis.py), and reported here.
    #
    # "Clickjacking" names one way of abusing framing: overlaying a
    # decoy on the framed page. The finding is about the framing, which
    # is what was observed.
    "cross_site_framing": _issue(
        "MEDIUM", "Cross-Site Framing",
        "Nothing in the response restricts which origins may embed the "
        "page: there is no CSP frame-ancestors directive and no effective "
        "X-Frame-Options. A page another site can embed can be overlaid or "
        "framed invisibly, so a user's click or keystroke lands somewhere "
        "they did not intend.",
        "Add frame-ancestors 'self' (or an explicit allow-list) to the "
        "Content-Security-Policy, and send X-Frame-Options: DENY for older "
        "browsers.",
        "CWE-1021"),
    "csp_clickjacking": _issue(
        # Kept so saved scans and muted-issue files that reference the
        # old key still resolve. New findings use cross_site_framing.
        "LOW", "Cross-Site Framing (CSP frame-ancestors missing)",
        "The policy has no frame-ancestors directive, so the page can be "
        "framed by any origin.",
        "Add frame-ancestors 'self' (or an explicit allow-list).",
        "CWE-1021"),
    "csp_form_hijack": _issue(
        "LOW", "CSP allows form hijacking",
        "No form-action directive, so injected markup can point a form at an "
        "attacker's origin and collect whatever the user types.",
        "Add form-action 'self'.",
        "CWE-693"),
    "csp_report_only": _issue(
        "LOW", "CSP is not enforced",
        "The policy is sent report-only. It records violations and prevents "
        "none of them.",
        "Move the policy to Content-Security-Policy once the reports are "
        "clean.",
        "CWE-693"),
    "hsts_missing": _issue(
        # MEDIUM. It is the most serious of the response-header findings (a
        # path attacker can strip the HTTP→HTTPS redirect), so it is ranked
        # ABOVE the Missing HTTP Security Headers group in the UI — but the
        # rating itself is Medium, not High. The ranking is done in the view
        # (tabs_coffee._cb_dress_finding), not by inflating the severity.
        "MEDIUM", "Strict-Transport-Security is missing",
        "A browser that has never seen the HTTPS site will try HTTP first, "
        "which is where an attacker on the path strips the redirect.",
        "Send 'max-age=31536000; includeSubDomains' over HTTPS, and consider "
        "preloading.",
        "CWE-319"),
    "xfo_missing": _issue(
        # MEDIUM, not LOW: unlike the advisory headers this sits beside,
        # the absence of framing protection is directly exploitable — it is
        # the whole precondition for clickjacking. The header is named in
        # the title so the finding is searchable by it in a report.
        "MEDIUM", "Cross-Site Framing (no X-Frame-Options)",
        "The page can be embedded in a frame on another origin, which is what "
        "clickjacking needs. Neither X-Frame-Options nor a CSP "
        "frame-ancestors directive is set, so any site can frame this one "
        "and overlay it.",
        "Send 'X-Frame-Options: DENY' and, for modern browsers, a CSP "
        "'frame-ancestors' directive \u2014 frame-ancestors supersedes "
        "X-Frame-Options where both are understood.",
        "CWE-1021"),
    "nosniff_missing": _issue(
        "LOW", "X-Content-Type-Options is missing",
        "Browsers may sniff a response's type, so an upload served as text "
        "can be executed as script.",
        "Send 'X-Content-Type-Options: nosniff'.",
        "CWE-430"),
    "hsts_short_max_age": _issue(
        # INFO: the protection is present and working. This is advice about
        # the length of the window, not a hole — and reporting it at the
        # same level as a missing header teaches the reader to ignore both.
        "INFO", "Strict-Transport-Security max-age is short",
        "HSTS is enforced, so this is not a gap — but the policy expires "
        "sooner than the usual guidance. A browser that has not visited "
        "within the window falls back to plain HTTP for the first request, "
        "which is the request an attacker on the path wants.",
        "Raise max-age to 31536000 (one year). Preload lists will not accept "
        "a policy below that, and it is the figure most baselines ask for.",
        "CWE-319"),
    "referrer_policy": _issue(
        "INFO", "Referrer-Policy is missing",
        "Full URLs — including anything sensitive in the path or query — are "
        "sent to third parties in the Referer header.",
        "Send 'Referrer-Policy: strict-origin-when-cross-origin'.",
        "CWE-200"),
    "permissions_policy": _issue(
        "INFO", "Permissions-Policy is missing",
        "Embedded content inherits access to camera, microphone and location.",
        "Send a Permissions-Policy naming only the features the page uses.",
        "CWE-693"),
    "xpcdp_missing": _issue(
        "LOW", "X-Permitted-Cross-Domain-Policies is missing",
        "Without this header an Adobe client (Flash, and still today Acrobat "
        "and some PDF viewers and mobile SDKs) will fetch /crossdomain.xml "
        "from the site root and honour whatever it finds. On a host where "
        "anyone can write to the web root — an upload directory mapped to /, "
        "a shared CDN origin — that is a policy file an attacker supplies, "
        "granting their domain read access to this one on a user's behalf. "
        "The header costs nothing and closes the question.",
        "Send 'X-Permitted-Cross-Domain-Policies: none' (or 'master-only' if "
        "you genuinely serve a policy file).",
        "CWE-942"),
    "csp_wildcard_source": _issue(
        "MEDIUM", "CSP allows script from a wildcard or scheme-wide source",
        "The policy permits script from '*', from a bare scheme such as "
        "'https:', or from 'data:'/'blob:'. Any of those lets an attacker who "
        "can get content onto ANY host — a CDN, a sandbox domain, a data URI "
        "they construct themselves — run script in this origin. A policy that "
        "names a wildcard is doing bookkeeping, not security.",
        "Name the exact origins that serve your script, or use a "
        "per-response nonce.",
        "CWE-693"),
    "csp_missing_object_base": _issue(
        "LOW", "CSP does not restrict object-src or base-uri",
        "Without object-src an injected <object> or <embed> can load a plugin "
        "document and execute; without base-uri an injected <base> tag "
        "re-points every relative script URL on the page at the attacker's "
        "host. Both are standard ways round an otherwise sound policy.",
        "Add \"object-src 'none'\" and \"base-uri 'self'\".",
        "CWE-693"),
    "coop_missing": _issue(
        "INFO", "Cross-origin isolation headers not set",
        "Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy and "
        "Cross-Origin-Resource-Policy are absent. They limit what another "
        "origin can do with a window handle to this page and what can embed "
        "its resources — relevant to Spectre-class attacks and to tab-nabbing "
        "through window.opener.",
        "Send 'Cross-Origin-Opener-Policy: same-origin' and "
        "'Cross-Origin-Resource-Policy: same-origin' where the site's "
        "embedding needs allow it.",
        "CWE-1021"),

    "content_type_missing": _issue(
        "INFO", "Content type is not specified or is wrong",
        "The browser has to guess how to treat the response, and its guess is "
        "attacker-influenceable.",
        "Send an accurate Content-Type with a charset.",
        "CWE-16"),

    # ── Cookies ──────────────────────────────────────────────────────────
    "cookie_no_secure": _issue(
        "LOW", "Cookie set without the Secure flag",
        "The cookie will be sent over plain HTTP, so a single downgraded "
        "request hands it to anyone on the path. On a session cookie this is "
        "account takeover.",
        "Set Secure on every cookie.",
        "CWE-614"),
    "cookie_no_httponly": _issue(
        "LOW", "Cookie set without the HttpOnly flag",
        "Injected script can read the cookie, which turns any XSS into "
        "session theft.",
        "Set HttpOnly on cookies the page's own JavaScript does not need.",
        "CWE-1004"),
    "cookie_no_samesite": _issue(
        "LOW", "Cookie set without SameSite",
        "The cookie rides along on cross-site requests, which is the "
        "precondition for CSRF.",
        "Set SameSite=Lax, or Strict for anything session-bearing.",
        "CWE-1275"),
    "cookie_parent_domain": _issue(
        "LOW", "Cookie scoped to a parent domain",
        "Every sibling host under the parent domain receives the cookie, "
        "including ones this application does not control.",
        "Scope the cookie to the exact host that needs it.",
        "CWE-565"),
    "session_token_in_url": _issue(
        "MEDIUM", "Session token in the URL",
        "The token is written to browser history, proxy and server logs, and "
        "is sent to third parties in the Referer header.",
        "Carry session state in a cookie, never in the query string.",
        "CWE-598"),
    "password_in_cookie": _issue(
        "HIGH", "Password value set in a cookie",
        "The password itself, rather than a session token, is stored on the "
        "client, where script, logs and anyone with the device can read it.",
        "Store an opaque session identifier; never the credential.",
        "CWE-522"),

    # ── Cross-origin ─────────────────────────────────────────────────────
    "cors_arbitrary_origin": _issue(
        "HIGH", "CORS: arbitrary origin trusted",
        "The server reflects whatever Origin it is sent and allows "
        "credentials, so any site the victim visits can read authenticated "
        "responses from this one.",
        "Allow-list specific origins; never reflect the Origin header when "
        "Access-Control-Allow-Credentials is true.",
        "CWE-942"),
    "cors_null_origin": _issue(
        "HIGH", "CORS: null origin trusted",
        "A sandboxed iframe or a data: URL sends Origin: null, so an attacker "
        "can reach authenticated responses from a context they fully control.",
        "Remove null from the allowed origins.",
        "CWE-942"),
    "cors_subdomains": _issue(
        "MEDIUM", "CORS: all subdomains trusted",
        "Any subdomain can read authenticated responses, so one forgotten "
        "staging host or one subdomain takeover becomes access to this "
        "application's data.",
        "Name the origins explicitly.",
        "CWE-942"),
    "cors_insecure_origin": _issue(
        "MEDIUM", "CORS: unencrypted origin trusted",
        "An http:// origin is allowed, so a man in the middle on that origin "
        "can read this application's responses.",
        "Allow HTTPS origins only.",
        "CWE-942"),
    "crossdomain_policy": _issue(
        "MEDIUM", "Permissive cross-domain policy file",
        "crossdomain.xml or clientaccesspolicy.xml grants other domains "
        "read access to this one on the user's behalf.",
        "Remove the file, or restrict it to the domains that need it.",
        "CWE-942"),
    "cross_domain_script": _issue(
        "LOW", "Cross-domain script include",
        "The page executes script from a third-party origin with full "
        "privileges. If that origin is ever compromised, so is this page.",
        "Self-host the script, or pin it with subresource integrity.",
        "CWE-829"),
    "referer_leakage": _issue(
        "LOW", "Cross-domain Referer leakage",
        "Sensitive values in the URL are sent to third-party hosts in the "
        "Referer header.",
        "Keep secrets out of URLs and set a strict Referrer-Policy.",
        "CWE-200"),

    # ── Injection ────────────────────────────────────────────────────────
    "sqli": _issue(
        "CRITICAL", "SQL injection",
        "User input reaches a SQL query as code. Read or modify any data the "
        "database account can touch, and on many deployments run commands on "
        "the database host.",
        "Use parameterised queries throughout. Escaping is not a fix.",
        "CWE-89"),
    "command_injection": _issue(
        "CRITICAL", "OS command injection",
        "Input reaches a shell. This is full control of the application "
        "server under whatever account it runs as.",
        "Do not call a shell with user input. Use an API, or exec with an "
        "argument array and a strict allow-list.",
        "CWE-78"),
    "code_injection": _issue(
        "CRITICAL", "Server-side code injection",
        "Input is evaluated as application code (eval, deserialisation, or a "
        "template engine), which is as complete a compromise as command "
        "injection.",
        "Remove the dynamic evaluation; if unavoidable, take no part of the "
        "expression from user input.",
        "CWE-94"),
    "ssti": _issue(
        "CRITICAL", "Server-side template injection",
        "Input is used to build the template rather than to fill it, so the "
        "template engine evaluates attacker expressions — usually a route to "
        "code execution.",
        "Render a fixed template and pass user data as context only.",
        "CWE-1336"),
    "deserialization": _issue(
        "CRITICAL", "Insecure deserialisation",
        "A serialised object is accepted from the client. Gadget chains in the "
        "application's own dependencies turn that into code execution.",
        "Do not deserialise untrusted input; use a data-only format with a "
        "strict schema.",
        "CWE-502"),
    "ssrf": _issue(
        "HIGH", "Server-side request forgery",
        "The server can be made to fetch a URL of the attacker's choosing, "
        "reaching internal services, cloud metadata endpoints and anything "
        "else the network trusts it to reach.",
        "Allow-list destinations, resolve and check the address, and block "
        "link-local and private ranges.",
        "CWE-918"),
    "xxe": _issue(
        "HIGH", "XML external entity injection",
        "The XML parser resolves external entities, which reads local files "
        "and makes requests from the server.",
        "Disable external entities and DTD processing in the parser.",
        "CWE-611"),
    "ldap_injection": _issue(
        "HIGH", "LDAP injection",
        "Input is placed into an LDAP filter as syntax, which can bypass "
        "authentication or enumerate the directory.",
        "Escape according to RFC 4515, or use a parameterised filter API.",
        "CWE-90"),
    "xpath_injection": _issue(
        "HIGH", "XPath injection",
        "Input alters an XPath query, exposing the whole document rather than "
        "the intended node.",
        "Use parameterised XPath; never concatenate.",
        "CWE-643"),
    "ssi_injection": _issue(
        "HIGH", "Server-side includes injection",
        "SSI directives in user input are executed by the web server, which "
        "reads files and on many configurations runs commands.",
        "Disable SSI where it is not needed and never render user input into "
        "a page the SSI parser processes.",
        "CWE-97"),
    "crlf_injection": _issue(
        "MEDIUM", "HTTP response header injection",
        "A newline in user input splits the response, which allows header "
        "injection, cache poisoning and reflected XSS in the injected body.",
        "Strip CR and LF from anything placed in a header.",
        "CWE-113"),
    "request_smuggling": _issue(
        "HIGH", "HTTP request smuggling",
        "Front-end and back-end disagree about where one request ends, so an "
        "attacker can prepend content to another user's request — capturing "
        "their session or serving them a poisoned response.",
        "Make the whole chain use HTTP/2 end to end, or reject requests with "
        "both Content-Length and Transfer-Encoding.",
        "CWE-444"),
    "cache_poisoning": _issue(
        "HIGH", "Web cache poisoning",
        "An unkeyed input influences a cached response, so one attacker "
        "request serves attacker content to everyone who follows.",
        "Include every input that affects the response in the cache key, or "
        "do not cache those responses.",
        "CWE-444"),
    "host_header_injection": _issue(
        "MEDIUM", "Host header injection",
        "The application builds absolute URLs from the Host header, which "
        "poisons password-reset links and caches.",
        "Use a configured canonical hostname, and reject unexpected Host "
        "values at the edge.",
        "CWE-644"),
    "xss_reflected": _issue(
        "HIGH", "Cross-site scripting (reflected)",
        "Input is echoed into the response without context-correct encoding, "
        "so a crafted link runs script as the victim, in their session.",
        "Encode on output for the context, and add a CSP without "
        "unsafe-inline.",
        "CWE-79"),
    "xss_stored": _issue(
        "HIGH", "Cross-site scripting (stored)",
        "Attacker input is saved and served to other users, so the payload "
        "runs for everyone who views the page — no link required.",
        "Encode on output; validate on input; add a CSP.",
        "CWE-79"),
    "xss_dom": _issue(
        "HIGH", "Cross-site scripting (DOM-based)",
        "Client-side script writes attacker-controlled data into a sink such "
        "as innerHTML or eval, so the payload never has to reach the server.",
        "Use safe DOM APIs (textContent, setAttribute), and Trusted Types "
        "where available.",
        "CWE-79"),
    "prototype_pollution": _issue(
        "HIGH", "Client-side prototype pollution",
        "A property name from the URL or a message reaches Object.prototype, "
        "changing the behaviour of unrelated code — usually into a script "
        "gadget and so into XSS.",
        "Reject __proto__, constructor and prototype as keys; use Map or "
        "Object.create(null).",
        "CWE-1321"),
    "csrf": _issue(
        "MEDIUM", "Cross-site request forgery",
        "A state-changing request can be triggered from another site using "
        "the victim's own session, because nothing in the request proves it "
        "came from this application.",
        "Require a per-session anti-CSRF token on every state change, and set "
        "SameSite on the session cookie.",
        "CWE-352"),
    "traversal": _issue(
        "CRITICAL", "Path traversal",
        "A parameter is used to build a file path and can be walked out of "
        "the intended directory, reading arbitrary files from the server.",
        "Do not build paths from user input. Map an identifier to a known "
        "file, or resolve and confirm the path stays inside the directory.",
        "CWE-22"),
    "file_inclusion": _issue(
        "CRITICAL", "File inclusion",
        "A parameter selects a file that the application then executes. Local "
        "inclusion reaches code execution through log or session files; "
        "remote inclusion is direct code execution.",
        "Use a fixed allow-list of includable files; disable "
        "allow_url_include.",
        "CWE-98"),
    "file_upload": _issue(
        "MEDIUM", "File upload functionality",
        "An upload that does not constrain type, name and storage location is "
        "one of the shortest routes to code execution on the server.",
        "Validate type by content, store outside the web root under a "
        "generated name, and serve with a fixed Content-Type.",
        "CWE-434"),
    "open_redirect": _issue(
        "MEDIUM", "Open redirection",
        "The application sends the browser to a location taken from the "
        "request without checking it. Useful for phishing, and for stealing "
        "OAuth codes when the parameter feeds a redirect_uri.",
        "Allow-list the destinations, or map an opaque key to a destination "
        "server-side.",
        "CWE-601"),
    "graphql_introspection": _issue(
        "LOW", "GraphQL introspection enabled",
        "The full schema — every type, field and mutation, including the ones "
        "not used by the front end — is readable by anyone.",
        "Disable introspection in production.",
        "CWE-200"),
    "graphql_suggestions": _issue(
        "LOW", "GraphQL suggestions enabled",
        "Error messages suggest near-miss field names, which reconstructs the "
        "schema even with introspection off.",
        "Turn off field suggestions in production.",
        "CWE-209"),

    # ── Tokens and secrets ───────────────────────────────────────────────
    "jwt_unverified": _issue(
        "CRITICAL", "JWT signature not verified",
        "The application accepts a token without checking its signature, so "
        "any claim — including the user id and the role — can be set by the "
        "client.",
        "Verify the signature against a pinned key before reading any claim.",
        "CWE-347"),
    "jwt_none": _issue(
        "HIGH", "JWT 'none' algorithm accepted",
        "A token with alg: none is treated as valid, which is an unsigned "
        "token the client writes itself.",
        "Pin the expected algorithm; reject none outright.",
        "CWE-347"),
    "jwt_weak_secret": _issue(
        "HIGH", "JWT signed with a weak HMAC secret",
        "The signing secret can be recovered offline from a single captured "
        "token, after which any token can be forged.",
        "Use a long random secret, or move to an asymmetric algorithm.",
        "CWE-326"),
    "jwt_key_injection": _issue(
        "HIGH", "JWT key injection via header",
        "The token's own jwk, jku or x5u header is trusted to supply the "
        "verification key, so the attacker signs with a key they chose.",
        "Ignore key material in the token header; verify against a "
        "configured key.",
        "CWE-347"),
    "private_key_disclosed": _issue(
        "CRITICAL", "Private key disclosed",
        "A private key is readable. Whatever it authenticates — TLS, signing, "
        "SSH — must now be treated as belonging to whoever found it.",
        "Revoke and rotate the key, then remove it from the served tree and "
        "from version control history.",
        "CWE-522"),
    "credentials_disclosed": _issue(
        "HIGH", "Credentials or API key disclosed",
        "A usable secret is served to anyone who asks for the file.",
        "Rotate the secret, move it to the environment or a secret store, and "
        "purge it from the repository history.",
        "CWE-522"),
    "cloud_key_disclosed": _issue(
        "CRITICAL", "Cloud provider key disclosed",
        "An access key for a cloud account is exposed. These are harvested "
        "automatically within minutes of publication.",
        "Revoke the key immediately, review the account's activity log, then "
        "rotate.",
        "CWE-522"),
    "db_connection_string": _issue(
        "HIGH", "Database connection string disclosed",
        "The host, database name and usually the credentials are readable.",
        "Remove the file from the served tree and rotate the credentials.",
        "CWE-200"),
    "cleartext_password": _issue(
        "HIGH", "Credentials submitted in cleartext or by GET",
        "The password crosses the network unprotected, or is placed in a URL "
        "where it is written to history and logs.",
        "Submit credentials over HTTPS, by POST, in the body.",
        "CWE-319"),

    # ── Exposure ─────────────────────────────────────────────────────────
    "source_code_disclosure": _issue(
        "HIGH", "Source code disclosure",
        "Server-side source is returned rather than executed, handing over "
        "the application's logic and usually its secrets.",
        "Fix the handler mapping so these files are never served.",
        "CWE-540"),
    "backup_file": _issue(
        "HIGH", "Backup or editor file accessible",
        "A .bak, .old, .swp or ~ copy is served as text, which discloses "
        "source and configuration the live file hides.",
        "Remove them, and block the extensions at the web server.",
        "CWE-530"),
    "vcs_exposed": _issue(
        "HIGH", "Version control directory exposed",
        "A .git, .svn or .hg directory is readable, so the full repository — "
        "every past version, including deleted secrets — can be reconstructed.",
        "Block the directory at the web server and stop deploying it.",
        "CWE-527"),
    "env_file_exposed": _issue(
        "CRITICAL", "Environment file exposed",
        "A .env file is served. These hold exactly the values that were kept "
        "out of the code: database credentials, API keys, signing secrets.",
        "Remove it from the served tree and rotate everything it contained.",
        "CWE-497"),
    "config_disclosed": _issue(
        "HIGH", "Configuration file disclosed",
        "A configuration file is readable, exposing internal hostnames, "
        "service credentials and the shape of the deployment.",
        "Move configuration outside the document root.",
        "CWE-497"),
    "directory_listing": _issue(
        "LOW", "Directory listing enabled",
        "The server enumerates a directory's contents, which removes the need "
        "to guess file names and frequently reveals backups and uploads.",
        "Disable automatic indexing.",
        "CWE-548"),
    "debug_enabled": _issue(
        "MEDIUM", "Debug or tracing mode enabled",
        "A debug endpoint or tracing handler is live in production, exposing "
        "configuration, environment and often an interactive console.",
        "Turn debugging off in the production configuration.",
        "CWE-489"),
    "info_page_exposed": _issue(
        "MEDIUM", "Diagnostic page exposed",
        "A phpinfo, server-status, actuator or similar page is reachable, "
        "listing modules, paths, environment variables and live requests.",
        "Remove the page or restrict it to trusted addresses.",
        "CWE-200"),
    "error_message": _issue(
        "LOW", "Verbose error message",
        "The response contains a stack trace or database error, naming "
        "internal paths, component versions and query structure.",
        "Return a generic error to the client and log the detail server-side.",
        "CWE-209"),
    "software_disclosed": _issue(
        "INFO", "Software identified in response headers",
        "The response names the software serving the application. On its "
        "own that is identification rather than a version leak: it tells "
        "a reader what the stack is without saying which release.",
        "Suppress or generalise the header where the software allows it, "
        "if the exposure is unwanted.",
        "CWE-200"),
    "wildcard_certificate": _issue(
        "LOW", "Wildcard SSL Certificate In Use",
        "The certificate is valid for every host under a domain. One "
        "private key therefore protects every one of those hosts, so a "
        "compromise anywhere it is deployed — including a host nobody is "
        "watching — is a compromise of all of them.",
        "Prefer per-host certificates with automated renewal. Where a "
        "wildcard is kept, restrict where its private key is deployed.",
        "CWE-295"),
    "version_disclosure": _issue(
        "INFO", "Software version disclosed",
        "The response names the software and often its version, which turns "
        "'find a vulnerability' into 'look up a CVE'.",
        "Suppress or flatten the header at the proxy.",
        "CWE-200"),
    # Categories for what a port scan finds. The rating on each finding
    # comes from modules/port_risk.py, which knows the service and
    # whether the host is internet-facing; these entries carry the
    # wording that is the same whichever service it was.
    "admin_service_exposed": _issue(
        "HIGH", "Administrative service reachable",
        "An administrative or build service is answering on this host. "
        "These authenticate the thing they administer, frequently ship "
        "with default credentials, and in the case of CI systems execute "
        "code as their reason for existing.",
        "Restrict it to a management network or VPN and require strong "
        "authentication with MFA.",
        "CWE-284"),
    "management_interface_exposed": _issue(
        "HIGH", "Out-of-band management interface reachable",
        "A management controller or hardware console is answering. These "
        "sit below the operating system: access means power control, "
        "console and virtual media, and the protocols have a poor "
        "security history.",
        "Management interfaces belong on an isolated network that is not "
        "routable from user networks and never from the internet.",
        "CWE-284"),
    "orchestration_api_exposed": _issue(
        "CRITICAL", "Container or orchestration API reachable",
        "A container runtime or cluster control-plane API is answering. "
        "These are designed to run code and hold the credentials of "
        "everything they schedule, so reaching one is usually equivalent "
        "to compromising the hosts behind it.",
        "Never expose these APIs. Require mutual TLS, disable anonymous "
        "authentication, and restrict to the control-plane network.",
        "CWE-306"),
    "mail_service_exposed": _issue(
        "LOW", "Mail service reachable",
        "A mail service is answering and discloses its software. Worth "
        "testing for open relay and for user enumeration through the "
        "VRFY, EXPN and RCPT responses.",
        "Require authentication for submission, disable VRFY and EXPN, "
        "and confirm the server is not an open relay.",
        "CWE-200"),
    "directory_service_exposed": _issue(
        "HIGH", "Directory service reachable",
        "A directory service is answering. Anonymous bind, where it is "
        "permitted, hands over the organisation's user list and group "
        "membership before any credential is needed.",
        "Disable anonymous bind, require LDAPS, and restrict access to "
        "the hosts that need it.",
        "CWE-200"),
    "file_share_exposed": _issue(
        "HIGH", "File sharing service reachable",
        "A file sharing service is answering. These are the services "
        "ransomware spreads through, and their authorisation is often "
        "based on the client asserting who it is.",
        "Block these at the perimeter and restrict exports and shares by "
        "address with authenticated, signed protocols.",
        "CWE-284"),
    "legacy_service_exposed": _issue(
        "MEDIUM", "Obsolete service reachable",
        "A service with no modern purpose is answering. Its existence is "
        "usually a sign that nobody has reviewed what this host runs.",
        "Disable the service, and review what else this host is running "
        "that nobody has looked at recently.",
        "CWE-1104"),
    "message_broker_exposed": _issue(
        "HIGH", "Message broker reachable",
        "A broker carrying application messages is answering. Several "
        "common brokers have no authentication in their default "
        "configuration, and others ship with guest credentials.",
        "Require authentication and TLS, and restrict to the application "
        "network.",
        "CWE-306"),
    "monitoring_exposed": _issue(
        "MEDIUM", "Monitoring or metrics service reachable",
        "A metrics or monitoring endpoint is answering. These routinely "
        "disclose internal host names, software versions, request paths "
        "and sometimes credentials in labels.",
        "Require authentication and restrict to the monitoring network.",
        "CWE-200"),
    "service_exposed": _issue(
        "INFO", "Open port recorded",
        "This port is open and the service on it was not recognised. "
        "Recorded so the port inventory in the report is complete.",
        "Confirm the service is meant to be reachable from where it was "
        "found.",
        "CWE-1327"),
    "web_service_observed": _issue(
        "INFO", "Web service observed",
        "A web service is answering on this port. Recorded for the port "
        "inventory; the web tests cover what it serves.",
        "No action for the port itself — what it serves is covered by the "
        "web stages of this scan.",
        "CWE-1327"),
    "service_version_disclosed": _issue(
        "LOW", "Service version disclosed",
        "The service returns its software name and version before "
        "authentication. That is the starting point of a CVE search, and "
        "it tells an attacker which exploits are worth trying before they "
        "send anything that would be logged as an attack.",
        "Suppress or generalise version banners where the software allows "
        "it. This is defence in depth: the fix for the versions "
        "themselves is to keep them current.",
        "CWE-200"),
    "excessive_ports": _issue(
        "LOW", "Potentially excessive open ports",
        "More services are reachable than a host serving this role needs. "
        "Each open port is another service to patch, another authentication "
        "surface and another thing that can be fingerprinted — and services "
        "left listening because nobody decided to turn them off are the ones "
        "least likely to be monitored.",
        "Review each listening service against what this host is for, and "
        "restrict the rest at the firewall or by binding them to localhost.",
        "CWE-1327"),
    "infrastructure_disclosed": _issue(
        "INFO", "Underlying infrastructure identified",
        "The service banners name the software behind this host. That is "
        "worth recording in its own right: it tells a reader what the stack "
        "is, and it is what a CVE search starts from.",
        "Suppress product and version strings in service banners where the "
        "software allows it.",
        "CWE-200"),
    "outdated_software": _issue(
        "MEDIUM", "Outdated software version",
        "The version in use is behind the current release and has published "
        "vulnerabilities against it.",
        "Update, and put the component on a patch schedule.",
        "CWE-1104"),
    "vulnerable_dependency": _issue(
        "MEDIUM", "Vulnerable JavaScript dependency",
        "A client-side library with known vulnerabilities is loaded. "
        "Exploitability depends on how the page uses it, so confirm before "
        "reporting it as live.",
        "Upgrade the library; pin versions and keep them under review.",
        "CWE-1104"),
    "known_cve": _issue(
        "HIGH", "Known vulnerability in an exposed component",
        "A component with a published CVE is reachable. Confirm the version "
        "and the affected configuration before treating it as exploitable.",
        "Apply the vendor's fix, or remove the component's exposure.",
        "CWE-1395"),
    "email_disclosure": _issue(
        "INFO", "Email addresses disclosed",
        "Addresses in the response feed phishing and credential-stuffing "
        "lists, and often name valid usernames.",
        "Publish a role address rather than personal ones.",
        "CWE-200"),
    "internal_ip_disclosure": _issue(
        "INFO", "Internal IP address disclosed",
        "The response reveals internal addressing, which maps the network "
        "behind the proxy.",
        "Strip internal addresses from headers and error pages.",
        "CWE-200"),
    "user_enumeration": _issue(
        "LOW", "Usernames enumerable",
        "Valid accounts can be told from invalid ones, which makes password "
        "spraying cheap and targeted.",
        "Return the same response and timing regardless of whether the "
        "account exists.",
        "CWE-204"),
    "api_spec_exposed": _issue(
        "LOW", "API definition exposed",
        "A Swagger, OpenAPI or GraphQL schema is public, listing every "
        "endpoint and parameter including the undocumented ones.",
        "Restrict the specification to authenticated users, or publish only "
        "the intended subset.",
        "CWE-200"),
    "robots_disclosure": _issue(
        "INFO", "Interesting paths in robots.txt",
        "The file names paths the operator wanted hidden from search engines, "
        "which is a shortlist of where to look.",
        "Do not rely on robots.txt to hide anything; control access instead.",
        "CWE-200"),

    # ── Access control and methods ───────────────────────────────────────
    "access_control": _issue(
        "HIGH", "Broken access control",
        "A resource that should require authorisation is reachable without "
        "it, or with the wrong user's.",
        "Enforce authorisation server-side on every request, against the "
        "object being accessed.",
        "CWE-284"),
    "edge_bypass": _issue(
        "HIGH", "Access restriction bypassed",
        "The block is enforced at the edge and can be stepped around with a "
        "header or a path rewrite, so whatever it was protecting is "
        "reachable.",
        "Enforce authorisation in the application, not only in the proxy, and "
        "normalise the path before the rule is applied.",
        "CWE-284"),
    "default_credentials": _issue(
        "CRITICAL", "Default or guessable credentials",
        "An account is reachable with credentials that were never changed. "
        "This needs no skill to exploit and is usually administrative.",
        "Change them, and block the defaults from ever being set.",
        "CWE-1392"),
    "admin_exposed": _issue(
        "MEDIUM", "Administrative interface exposed",
        "A management interface is reachable from the internet, giving "
        "brute-force and known-vulnerability attacks a target.",
        "Restrict it by network, and put it behind strong authentication.",
        "CWE-284"),
    "put_enabled": _issue(
        "HIGH", "HTTP PUT method enabled",
        "Files can be written to the web root, which is a direct route to "
        "uploading a web shell.",
        "Disable PUT, or restrict it to authenticated paths that cannot "
        "execute.",
        "CWE-650"),
    "dangerous_method": _issue(
        "MEDIUM", "Unsafe HTTP method enabled",
        "A method such as DELETE, MOVE or PROPFIND is accepted, exposing "
        "operations the application never intended to offer.",
        "Allow only the methods the application uses.",
        "CWE-650"),
    "trace_enabled": _issue(
        "LOW", "HTTP TRACE method enabled",
        "TRACE echoes the request, including headers the page's script cannot "
        "otherwise read.",
        "Disable TRACE and TRACK.",
        "CWE-16"),

    # ── Network services ─────────────────────────────────────────────────
    "exposed_datastore": _issue(
        "HIGH", "Datastore reachable from the network",
        "A database or cache is answering on a public interface. Several of "
        "these ship with no authentication at all.",
        "Bind it to localhost or a private network, require authentication, "
        "and firewall the port.",
        "CWE-306"),
    "cleartext_service": _issue(
        "MEDIUM", "Cleartext network service",
        "The service carries credentials without encryption, so anyone on the "
        "path can read them.",
        "Replace it with an encrypted equivalent and disable the old one.",
        "CWE-319"),
    "remote_access_exposed": _issue(
        "MEDIUM", "Remote access service exposed",
        "A remote administration service faces the network, where it will be "
        "found and attacked continuously.",
        "Restrict it to a VPN or a bastion, and require key-based "
        "authentication.",
        "CWE-284"),
}


# ─────────────────────────────────────────────────────────────────────────────
#  testssl → issue
# ─────────────────────────────────────────────────────────────────────────────
#
# Matched in order, first hit wins. testssl's ids are stable enough to key on;
# where a family shares a prefix (BEAST_CBC_TLS1, cipherlist_3DES_IDEA) the
# pattern covers the family rather than naming every member.

_TESTSSL_IDS = (
    # testssl reports the CBC suites under their own ids as well as under
    # LUCKY13; they are the same issue and belong on the same finding.
    (r"^(LUCKY13|cbc)", "lucky13"),
    (r"^BEAST", "beast"),
    (r"^POODLE", "poodle"),
    (r"^SWEET32", "sweet32"),
    (r"^ROBOT", "robot"),
    (r"^heartbleed", "heartbleed"),
    (r"^CCS", "ccs"),
    (r"^ticketbleed", "ticketbleed"),
    (r"^DROWN", "drown"),
    (r"^FREAK", "freak"),
    (r"^LOGJAM", "logjam"),
    (r"^CRIME", "crime"),
    (r"^BREACH", "breach"),
    (r"^RC4", "rc4"),
    (r"^(secure_renego|secure_client_renego|renego)", "renegotiation"),
    (r"^fallback_SCSV", "fallback"),
    (r"^(SSLv2|SSLv3|TLS1$|TLS1_1)", "obsolete_protocol"),
    (r"^cert_expiration", "cert_expired"),   # refined below by the text
    (r"^cert_(chain_of_trust|trust|caIssuers)", "cert_untrusted"),
    (r"^cert_(commonName|subjectAltName|hostname)", "cert_hostname"),
    (r"^cert_signatureAlgorithm", "cert_weak_signature"),
    (r"^cert_keySize", "cert_weak_key"),
    # Only the genuinely-weak cipher lists map to the weak-cipher finding.
    # testssl's "AVERAGE" list is CBC/SHA suites (that is the Lucky13 Low
    # finding, not a Medium weak-cipher one), and STRONG/HIGH/AEAD are fine —
    # mapping a bare `cipherlist_`/`std_` turned a server offering only
    # AES-CBC/GCM into a Medium "weak ciphers" false positive. cipher_negotiated
    # is the suite in use, not a weakness, so it is not a finding at all.
    (r"^(cipherlist|std)_(null|anull|aNULL|NULL|exp|export|low|des|rc4|"
     r"3des|idea|weak|56|64)", "weak_cipher"),
)

#: What the finding text says, when the id is not enough. testssl reuses a
#: generic id for several checks in older releases.
_TESTSSL_TEXT = (
    (r"\blucky\s*13\b|CBC ciphers", "lucky13"),
    (r"\bBEAST\b", "beast"),
    (r"\bPOODLE\b", "poodle"),
    (r"\bSWEET32\b|64 bit block", "sweet32"),
    (r"\bROBOT\b", "robot"),
    (r"\bheartbleed\b", "heartbleed"),
    (r"\bDROWN\b", "drown"),
    (r"\bFREAK\b", "freak"),
    (r"\bLOGJAM\b|common prime", "logjam"),
    (r"\bRC4\b", "rc4"),
    (r"\bexport\b|\bNULL cipher|\banon\b|\b3DES\b", "weak_cipher"),
    (r"expired|not yet valid", "cert_expired"),
    (r"self.signed|chain of trust|untrusted", "cert_untrusted"),
    (r"SHA1 with|MD5 with|signature algorithm", "cert_weak_signature"),
)

#: testssl's own severities. OK and INFO mean "we looked, it was fine" — the
#: single biggest source of the noise on the findings screen was treating
#: those as things to report.
TESTSSL_BENIGN = {"OK", "INFO", "DEBUG", "WARN", "FATAL"}

_NOT_VULNERABLE = re.compile(
    r"not vulnerable|no (?:CBC|RC4|weak|export)|not offered|"
    r"not supported|isn't vulnerable|downgrade attack protection", re.I)

#: A testssl cert_trust / chain_of_trust record only reports a PROBLEM when
#: the text says the trust check FAILED. Passing results — "passed.",
#: "Ok via SAN and CN", "trust is via wildcard" (the hostname matched a
#: wildcard SAN and trust succeeded) — share the same id and must not be
#: read as "SSL Certificate Cannot Be Trusted". A "NOT ok" is the failure.
_CERT_TRUST_FAIL = re.compile(
    r"not ok|not trusted|self[\s-]?signed|untrusted|unable to|cannot|"
    r"can't|expired|not yet valid|revoked|mismatch|wrong host|"
    r"general (?:failure|error)|verification fail|bad|invalid", re.I)
_CERT_TRUST_PASS = re.compile(
    r"\bpassed\b|\bok\b|\bok via\b|trust is via|is trusted|chain of trust ok",
    re.I)


#: Where the id alone would give the wrong headline. testssl reports both
#: "expired" and "expires < 30 days" under cert_expirationStatus, and calling
#: a live certificate expired in a client report is the kind of mistake that
#: costs you the next engagement.
_TESTSSL_REFINE = (
    ("cert_expired", re.compile(r"expires?\s*[<(]|expires? in|\bdays\b", re.I),
     "cert_expiring"),
)


def for_testssl(record):
    """Map one testssl JSON record onto a library entry.

    Returns ``(key, issue)`` or ``(None, None)`` when the record is telling us
    the host is *fine* — which is most of them, and none of which belongs on a
    findings screen.
    """
    severity = str(record.get("severity", "")).upper()
    identifier = str(record.get("id", ""))
    finding = str(record.get("finding", ""))

    if severity in TESTSSL_BENIGN:
        return None, None
    if _NOT_VULNERABLE.search(finding):
        return None, None

    for pattern, key in _TESTSSL_IDS:
        # Case-insensitively: testssl's own ids are consistent, but the
        # console fallback reconstructs an id from the printed label, which
        # is capitalised however the section header was.
        if re.search(pattern, identifier, re.I):
            # A trust-chain record is a finding ONLY when the check failed.
            # "trust is via wildcard" / "Ok via SAN" are passes that share
            # the cert_trust id and were being reported as untrusted.
            if key == "cert_untrusted" and not _CERT_TRUST_FAIL.search(finding) \
                    and (_CERT_TRUST_PASS.search(finding) or not finding.strip()):
                return None, None
            for candidate, text_pattern, refined in _TESTSSL_REFINE:
                if key == candidate and text_pattern.search(finding) \
                        and "expired" not in finding.lower():
                    return refined, ISSUES[refined]
            return key, ISSUES[key]
    for pattern, key in _TESTSSL_TEXT:
        if re.search(pattern, finding, re.I):
            # Same guard on the text path: the bare word "trust" in a
            # passing phrase must not raise "cannot be trusted".
            if key == "cert_untrusted" and not _CERT_TRUST_FAIL.search(finding):
                continue
            return key, ISSUES[key]
    return "tls_generic", ISSUES["tls_generic"]


# ─────────────────────────────────────────────────────────────────────────────
#  Everything else → issue
# ─────────────────────────────────────────────────────────────────────────────
#
# nuclei, Nikto and wpscan all describe the same problems in their own words.
# Matching those words onto the library is what makes three tools produce one
# finding instead of three differently-worded ones. Order matters: the more
# specific pattern has to come first.

_TEXT_ISSUES = (
    (r"\.env\b|env file", "env_file_exposed"),
    (r"\.git/(config|HEAD)|git[ -]?(config|repository|directory)[ -]?"
     r"(exposed|exposure|disclos|found)|\.svn/|\.hg/|git-config",
     "vcs_exposed"),
    (r"private key|BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY", "private_key_disclosed"),
    (r"aws[_ -]?(access[_ -]?key|secret)|AKIA[0-9A-Z]{16}|"
     r"gcp service account|azure storage key", "cloud_key_disclosed"),
    (r"connection string|jdbc:|mongodb(\+srv)?://\S+:", "db_connection_string"),
    (r"api[_ -]?key|secret[_ -]?key|hardcoded credential|token disclos",
     "credentials_disclosed"),
    (r"default (password|credential)|admin:admin|weak credential|"
     r"login bypass with default", "default_credentials"),
    (r"phpinfo|server-status|server-info|actuator|/debug/pprof|"
     r"\bheapdump\b|env endpoint", "info_page_exposed"),
    (r"debug mode|tracing enabled|stack ?trace|django debug|"
     r"werkzeug (console|debugger)", "debug_enabled"),
    (r"backup file|\.bak\b|\.old\b|\.swp\b|~ file", "backup_file"),
    (r"source ?code disclos|source disclos", "source_code_disclosure"),
    (r"directory (listing|indexing)|index of /", "directory_listing"),
    (r"sql ?injection|sqli\b", "sqli"),
    (r"command injection|\brce\b|remote code execution|code execution",
     "command_injection"),
    (r"template injection|ssti", "ssti"),
    (r"deserial", "deserialization"),
    (r"\bssrf\b|server.side request forgery", "ssrf"),
    (r"\bxxe\b|external entity", "xxe"),
    (r"ldap injection", "ldap_injection"),
    (r"xpath injection", "xpath_injection"),
    (r"local file inclusion|remote file inclusion|\blfi\b|\brfi\b",
     "file_inclusion"),
    (r"(path|directory) traversal|\.\./\.\./", "traversal"),
    (r"open redirect|unvalidated redirect", "open_redirect"),
    (r"request smuggling", "request_smuggling"),
    (r"cache poison", "cache_poisoning"),
    (r"host header", "host_header_injection"),
    (r"(crlf|response (header )?splitting|header injection)", "crlf_injection"),
    (r"prototype pollution", "prototype_pollution"),
    (r"stored (xss|cross.site scripting)", "xss_stored"),
    (r"dom.based (xss|cross.site scripting)", "xss_dom"),
    (r"(xss|cross.site scripting)", "xss_reflected"),
    # CSRF is the ABSENCE of protection on a state-changing request, so it
    # is matched only on wording that says a defence is MISSING — never on
    # the bare letters "csrf", which also appear in the NAME of the defence.
    # Nikto's "Uncommon header 'x-csrf-token' found" reported a token being
    # PRESENT (the opposite of the vulnerability) and the old `\bcsrf\b`
    # pattern turned it into a Confirmed CSRF finding. A real CSRF cannot be
    # confirmed from a passive header read anyway; the house would rather
    # miss it than invert it. See _indicates_csrf_defence below, which is
    # the backstop for any "csrf" match that is really a token sighting.
    (r"\b(missing|no|absent|lacks?|lacking|without|disabled)\b[^.]{0,30}"
     r"(anti.?csrf|csrf|xsrf)[^.]{0,20}(token|protection|header|defen[cs]e)?"
     r"|(anti.?csrf|csrf|xsrf)[^.]{0,24}"
     r"\b(missing|absent|not (present|set|found|implemented|used|enforced))\b"
     r"|cross.site request forgery", "csrf"),
    (r"jwt.*(none|alg)|none algorithm", "jwt_none"),
    (r"jwt.*(weak|brute|secret)", "jwt_weak_secret"),
    (r"jwt.*(jku|x5u|jwk)", "jwt_key_injection"),
    (r"cors|cross.origin resource sharing", "cors_arbitrary_origin"),
    (r"crossdomain\.xml|clientaccesspolicy", "crossdomain_policy"),
    (r"graphql introspection", "graphql_introspection"),
    (r"graphql suggestion", "graphql_suggestions"),
    (r"swagger|openapi|api-docs|graphql playground", "api_spec_exposed"),
    (r"\bput method\b|put is enabled|webdav write", "put_enabled"),
    (r"\btrace\b method|track method|http-trace|trace is enabled",
     "trace_enabled"),
    (r"(delete|move|copy|propfind|mkcol) method", "dangerous_method"),
    # nuclei files every one of these under exposed-panels/ at severity
    # "info", so the name and the template id both have to be enough on their
    # own. A reachable management login is a finding whatever a tool calls it.
    (r"(login|admin|management|cms|sign.?in) panel|exposed.?panel|"
     r"/umbraco|/wp-login|/wp-admin|/administrator/|/manager/html|"
     r"phpmyadmin|\badminer\b|/cpanel|/plesk|/webmail|/roundcube|"
     r"(admin|administrator|management) (login|portal|console|interface)|"
     r"[\w-]+-(login|panel|admin)\b|login page (found|detected)",
     "login_panel_exposed"),
    (r"admin (panel|interface|console)|management interface", "admin_exposed"),
    (r"unauthenticated|missing authentication|auth(orisation|orization) bypass|"
     r"improper access control", "access_control"),
    (r"file upload", "file_upload"),
    (r"outdated|end.of.life|no longer supported|is out of date",
     "outdated_software"),
    (r"(vulnerable|outdated) (javascript|js) (library|dependency)|"
     r"retire\.?js", "vulnerable_dependency"),
    (r"CVE-\d{4}-\d+", "known_cve"),
    (r"user(name)?s? (enumerat|identified)|account enumeration",
     "user_enumeration"),
    (r"email address", "email_disclosure"),
    (r"internal ip|private ip", "internal_ip_disclosure"),
    (r"robots\.txt", "robots_disclosure"),
    (r"mixed content", "mixed_content"),
    # Nikto words BREACH as a Content-Encoding observation; testssl names it.
    # They are the same issue and must land on the same finding.
    (r"content-encoding header is set to \"?(deflate|gzip)|"
     r"\bbreach\b|compression.*(reflected|breach)", "breach"),
    (r"cacheable|cache.control", "cacheable_https"),
    (r"clickjack|frame.?able|x-frame-options", "xfo_missing"),
    (r"content.security.policy|\bcsp\b", "csp_missing"),
    (r"strict.transport.security|\bhsts\b", "hsts_missing"),
    (r"x-content-type-options|mime.?sniff", "nosniff_missing"),
    (r"httponly|cookies-without-httponly", "cookie_no_httponly"),
    (r"samesite", "cookie_no_samesite"),
    (r"secure flag|cookie without secure|cookies-without-secure",
     "cookie_no_secure"),
    (r"session (token|id) in url", "session_token_in_url"),
    (r"wildcard certificate|\*\.[a-z0-9-]+\.[a-z]{2,}\s+certificate",
     "wildcard_certificate"),
    (r"version (disclos|leak)|banner|^server\s*:\s*\S|"
     r"^retrieved x-powered-by", "version_disclosure"),
)


#: A release number in a line: two dotted parts, or one with a letter
#: suffix the way OpenSSH writes 8.9p1. "cloudflare" has none; "nginx
#: 1.18.0" does.
_VERSION_IN_TEXT = re.compile(r"\b\d+\.\d+(?:\.\d+)*[A-Za-z]*\d*\b")


def _has_version(text):
    return bool(_VERSION_IN_TEXT.search(str(text or "")))


#: A word that negates whatever follows — "no anti-CSRF token", "token not
#: present". Its presence means the line describes a MISSING defence, i.e.
#: the genuine vulnerability, so the defence guard must stand down.
_CSRF_ABSENCE = re.compile(
    r"\b(missing|absent|no|not|without|lacks?|lacking|disabled|"
    r"unprotected)\b", re.I)

#: The NAME of an anti-CSRF token, in its common framework spellings.
_CSRF_TOKEN_NAME = re.compile(
    r"\b(x-?csrf-?token|csrf-?token|xsrf-?token|x-?xsrf-?token|"
    r"__requestverificationtoken|anti.?csrf|_csrf|csrfmiddlewaretoken|"
    r"authenticity_token|csrf[_-]?param)\b", re.I)

#: Words that say a thing is present.
_CSRF_PRESENT = re.compile(
    r"\b(found|present|set|detected|observed|seen|returned|exists|"
    r"enabled|contains)\b", re.I)


def _indicates_csrf_defence(text):
    """True when the text shows an anti-CSRF token/defence is PRESENT.

    The distinction the CSRF false positive turned on: a token that EXISTS
    is a countermeasure, not the vulnerability — Nikto's "Uncommon header
    'x-csrf-token' found" is exactly this. But "no anti-CSRF token" names
    the same token while reporting its ABSENCE, which IS the vulnerability,
    so a negation anywhere in the line stands the guard down.
    """
    blob = str(text or "")
    if _CSRF_ABSENCE.search(blob):
        return False
    if _CSRF_TOKEN_NAME.search(blob):
        return True
    if re.search(r"csrf[^.]{0,20}token", blob, re.I) and \
            _CSRF_PRESENT.search(blob):
        return True
    return False


def for_text(text, default=None):
    """Map a tool's own wording onto a library entry.

    Returns ``(key, issue)``, or ``(None, None)`` when nothing matches — in
    which case the caller keeps the tool's line as it stands rather than
    forcing it into an issue it is not.
    """
    blob = str(text or "")
    for pattern, key in _TEXT_ISSUES:
        if re.search(pattern, blob, re.I):
            # "Software version disclosed" over the evidence
            # "server: cloudflare" is wrong in the way that matters: no
            # version was disclosed. The pattern that catches a Server
            # header cannot tell the two apart, so the text decides.
            if key == "version_disclosure" and not _has_version(blob):
                key = "software_disclosed"
            # A line that names a CSRF token being PRESENT describes the
            # defence, not the vulnerability — the backstop for any csrf
            # match that is really a token sighting. An anti-CSRF token is
            # a good sign; it is not a finding, so it is dropped here.
            if key == "csrf" and _indicates_csrf_defence(blob):
                return None, None
            return key, ISSUES[key]
    if default and default in ISSUES:
        return default, ISSUES[default]
    return None, None


def for_nuclei(template_id, name, description=""):
    """A nuclei match, classified from the template's IDENTITY only.

    The identity of a check is its template id and its name. Its
    ``description`` is prose *about* the class of problem, written for a
    human, and it is not evidence of anything.

    Reading the description was a real bug and a bad one. nuclei ships
    ``weak-csp-detect`` with a description ending "…which can lead to
    arbitrary code execution", :data:`_TEXT_ISSUES` matches "code execution"
    before it reaches the CSP pattern, and a Content-Security-Policy header
    was published as a CRITICAL CWE-78 OS command injection with the CSP
    string sitting underneath it as the proof. The description is now kept
    as metadata by the caller and never consulted here.

    ``description`` is retained in the signature so existing callers keep
    working; it is deliberately unused.
    """
    del description                     # never classify on prose. See above.
    identifier = str(template_id or "")
    if re.match(r"^CVE-\d{4}-\d+$", identifier, re.I):
        # The template id is the CVE itself; the name says what kind of bug it
        # is, so look there before falling back to "known CVE".
        key, issue = for_text(str(name or ""))
        return (key, issue) if key else ("known_cve", ISSUES["known_cve"])
    return for_text(f"{identifier} {name}")


#: nmap service names that are findings in themselves, and which issue they
#: are. A datastore on a public interface is not the same problem as telnet.
#: How many open ports a tester would start asking questions about.
#: Four is the working rule: 80 and 443 plus a couple of expected
#: management services is ordinary; more than that on one host is worth
#: a line in the report even when each individual service is fine.
EXCESSIVE_PORT_THRESHOLD = 4

#: Products worth naming when nmap's version column identifies them.
#: Matched case-insensitively against the version string, longest first
#: so "Microsoft IIS" is not reported as "IIS httpd" and nginx is not
#: missed because the banner also says "Ubuntu".
INFRASTRUCTURE_PRODUCTS = (
    "nginx", "apache httpd", "apache tomcat", "apache traffic server",
    "microsoft iis", "iis httpd", "litespeed", "openresty", "caddy",
    "lighttpd", "haproxy", "varnish", "envoy", "traefik", "squid",
    "cloudflare", "gunicorn", "uvicorn", "waitress", "jetty", "jboss",
    "wildfly", "weblogic", "websphere", "glassfish", "node.js",
    "express", "kestrel", "openssh", "postfix", "exim", "dovecot",
    "proftpd", "vsftpd", "pure-ftpd", "filezilla", "bind", "powerdns",
    "unbound", "dnsmasq", "mariadb", "mysql", "postgresql", "redis",
    "mongodb", "rabbitmq", "kafka", "elasticsearch", "kibana",
    "jenkins", "gitlab", "grafana", "prometheus", "consul", "vault",
    # Runtimes, because a disclosed PHP or OpenSSL version is the one a
    # reader looks up first — and because identification findings are
    # kept one per product, which needs the product to be recognised.
    "php", "openssl", "perl", "python", "ruby", "asp.net", "coldfusion",
)


#: How each product is spelled in a report. Title-casing a lowercase
#: match gives "Openssh" and "Mysql", which looks like a tool wrote it.
INFRASTRUCTURE_NAMES = {
    "nginx": "nginx", "openresty": "OpenResty", "caddy": "Caddy",
    "lighttpd": "lighttpd", "haproxy": "HAProxy", "varnish": "Varnish",
    "envoy": "Envoy", "traefik": "Traefik", "squid": "Squid",
    "apache httpd": "Apache httpd", "apache tomcat": "Apache Tomcat",
    "apache traffic server": "Apache Traffic Server",
    "microsoft iis": "Microsoft IIS", "iis httpd": "Microsoft IIS",
    "litespeed": "LiteSpeed", "cloudflare": "Cloudflare",
    "gunicorn": "Gunicorn", "uvicorn": "Uvicorn", "waitress": "Waitress",
    "jetty": "Jetty", "jboss": "JBoss", "wildfly": "WildFly",
    "weblogic": "WebLogic", "websphere": "WebSphere",
    "glassfish": "GlassFish", "node.js": "Node.js", "express": "Express",
    "kestrel": "Kestrel", "openssh": "OpenSSH", "postfix": "Postfix",
    "exim": "Exim", "dovecot": "Dovecot", "proftpd": "ProFTPD",
    "vsftpd": "vsftpd", "pure-ftpd": "Pure-FTPd",
    "filezilla": "FileZilla", "bind": "BIND", "powerdns": "PowerDNS",
    "unbound": "Unbound", "dnsmasq": "dnsmasq", "mariadb": "MariaDB",
    "mysql": "MySQL", "postgresql": "PostgreSQL", "redis": "Redis",
    "mongodb": "MongoDB", "rabbitmq": "RabbitMQ", "kafka": "Kafka",
    "elasticsearch": "Elasticsearch", "kibana": "Kibana",
    "jenkins": "Jenkins", "gitlab": "GitLab", "grafana": "Grafana",
    "prometheus": "Prometheus", "consul": "Consul", "vault": "Vault",
    "php": "PHP", "openssl": "OpenSSL", "perl": "Perl",
    "python": "Python", "ruby": "Ruby", "asp.net": "ASP.NET",
    "coldfusion": "ColdFusion",
}


def infrastructure_name(product):
    """How to write this product's name in a finding."""
    key = str(product or "").strip().lower()
    return INFRASTRUCTURE_NAMES.get(key, product)


def infrastructure_in(banner):
    """Products named in an nmap version string, longest match first."""
    text = str(banner or "").lower()
    found = []
    for product in sorted(INFRASTRUCTURE_PRODUCTS, key=len, reverse=True):
        if product in text and not any(product in seen for seen in found):
            found.append(product)
    return found


NMAP_SERVICES = {
    "redis": "exposed_datastore", "mongodb": "exposed_datastore",
    "memcached": "exposed_datastore", "elasticsearch": "exposed_datastore",
    "mysql": "exposed_datastore", "postgresql": "exposed_datastore",
    "ms-sql-s": "exposed_datastore", "cassandra": "exposed_datastore",
    "couchdb": "exposed_datastore", "ftp": "cleartext_service",
    "telnet": "cleartext_service", "rsh": "cleartext_service",
    "rlogin": "cleartext_service", "rexec": "cleartext_service",
    "pop3": "cleartext_service", "imap": "cleartext_service",
    "snmp": "cleartext_service", "vnc": "remote_access_exposed",
    "ms-wbt-server": "remote_access_exposed", "rdp": "remote_access_exposed",
    "microsoft-ds": "remote_access_exposed", "smb": "remote_access_exposed",
    "netbios-ssn": "remote_access_exposed",
}

#: A service that is risky enough to raise above the library's default. Telnet
#: carrying a password is worse than an unauthenticated IMAP banner.
NMAP_SEVERITY = {"telnet": "HIGH", "rsh": "HIGH", "rlogin": "HIGH",
                 "rexec": "HIGH", "redis": "HIGH", "mongodb": "HIGH",
                 "memcached": "HIGH", "elasticsearch": "HIGH"}


def severity_for(key, tool_severity=""):
    """The severity a finding is reported at.

    THE LIBRARY WINS. This is the house scoring policy — one place to change
    how an issue is rated, and the same answer every time whichever tool
    happened to find it. Letting a tool escalate was why "deprecated TLS
    versions" came out HIGH on a host where testssl rated SSLv3 high, when
    the policy here says MEDIUM.

    The exceptions are the keys in TOOL_RATED, which have no severity of
    their own to defend.
    """
    issue = ISSUES.get(key)
    if not issue:
        return (tool_severity or "MEDIUM").upper()
    if key in TOOL_RATED and tool_severity:
        return tool_severity.upper()
    return issue["severity"]


#: What each obsolete protocol version is rated, because they are not
#: one issue. SSLv2 and SSLv3 are broken protocols — POODLE and DROWN
#: are attacks on the protocol itself, and no browser has spoken either
#: for years, so a host offering one is offering it to an attacker
#: performing a downgrade and to nobody else. TLS 1.0 and 1.1 are
#: deprecated rather than broken: still negotiated by real clients,
#: still failing a modern baseline.
#:
#: Rating them all MEDIUM under one merged finding is what hid SSLv3 on
#: a live engagement. The row said "Obsolete TLS protocol versions
#: enabled: SSLv3, TLS 1.0" at MEDIUM, and the fact that mattered —
#: SSLv3, which testssl itself rates high — was averaged away.
OBSOLETE_PROTOCOL_SEVERITY = {
    "sslv2": "HIGH",
    "sslv3": "MEDIUM",
    "tls1": "MEDIUM",
    "tls1_1": "MEDIUM",
}

#: Display names, so a finding is titled with the version a tester would
#: write in a report rather than testssl's identifier.
OBSOLETE_PROTOCOL_NAMES = {
    "sslv2": "SSLv2",
    "sslv3": "SSLv3",
    "tls1": "TLS 1.0",
    "tls1_1": "TLS 1.1",
}

#: Canonical pentest-report finding title per obsolete protocol token, so
#: a Coffee Break protocol finding carries the exact name used in the
#: report (TLS 1.0 and 1.1 share one title).
CANONICAL_PROTOCOL_TITLE = {
    "sslv2":  "SSL Version 2 Detection",
    "sslv3":  "SSL Version 3 Detection",
    "tls1":   "TLS Version 1.0 / 1.1 Detection",
    "tls1_1": "TLS Version 1.0 / 1.1 Detection",
}


#: Every spelling of an obsolete protocol that reaches this code, mapped
#: to the one token the rest of it uses. testssl's JSON ids are SSLv3 /
#: TLS1 / TLS1_1; ssl_cipher_check records "SSL 3.0" and "TLS 1.0";
#: sslyze says TLSv1.0. One table so a finding does not depend on which
#: tool happened to supply the version.
_PROTOCOL_SPELLINGS = {
    "sslv2": "sslv2", "ssl2": "sslv2", "ssl20": "sslv2", "sslv20": "sslv2",
    "sslv3": "sslv3", "ssl3": "sslv3", "ssl30": "sslv3", "sslv30": "sslv3",
    "tls1": "tls1", "tls10": "tls1", "tlsv1": "tls1", "tlsv10": "tls1",
    "tls11": "tls1_1", "tlsv11": "tls1_1", "tls1_1": "tls1_1",
}


def protocol_token(label):
    """Normalise any spelling of a protocol version, or return "".

    Returns "" for a current version, so TLS 1.2 and 1.3 never produce
    a finding however they are written.
    """
    squashed = re.sub(r"[^a-z0-9]", "",
                      str(label or "").strip().lower())
    return _PROTOCOL_SPELLINGS.get(squashed, "")


def obsolete_protocol_version(identifier):
    """Which obsolete protocol a testssl record id names, or ""."""
    token = str(identifier or "").strip().lower()
    if token in OBSOLETE_PROTOCOL_NAMES:
        return token
    return protocol_token(identifier)


def worst(*severities):
    """The most serious of the severities given, ignoring anything unknown."""
    order = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    best = 0
    for severity in severities:
        if severity and str(severity).upper() in order:
            best = max(best, order.index(str(severity).upper()))
    return order[best]


# ─────────────────────────────────────────────────────────────────────────────
#  Noise
# ─────────────────────────────────────────────────────────────────────────────
#
# A scanner that prints everything is a scanner nobody reads. Burp keeps this
# material too, but it keeps it as *information*, collapsed, and out of the way
# of the things that need acting on. These are the checks whose output is
# inventory rather than a finding.

#: nuclei template ids (and id prefixes) that describe what the stack is, not
#: what is wrong with it. They are folded into one "Technology fingerprint"
#: entry instead of one row each.
NUCLEI_FINGERPRINT = (
    # Audited: an entry here is SILENTLY FOLDED, so anything that is a real
    # finding must not be on this list. Four were, and had to come off —
    # git-config (a readable .git is a HIGH), http-trace, cookies-without and
    # the OpenAPI/Swagger pair are all findings in the library, and listing
    # them here made them disappear.
    "tech-detect", "waf-detect", "favicon-detect", "fingerprinthub",
    "ssl-dns-names", "ssl-issuer", "tls-version",
    "http-missing-security-headers",   # our own header probe is authoritative
    "options-method", "robots-txt", "sitemap", "wappalyzer",
    "metatag-cms", "caa-fingerprint", "mx-fingerprint", "txt-fingerprint",
    "nameserver-fingerprint", "ptr-fingerprint", "cname-fingerprint",
    "security-txt", "wordpress-detect", "php-detect", "nginx-version",
    "apache-detect", "iis-version", "server-version", "url-analyse",
    "dns-fingerprint", "ssl-issuer-detect",
)

#: Nikto's line prefixes that are inventory, a banner, or the scan's own
#: bookkeeping. Nikto prints a lot of these and every one of them used to
#: become a row.
NIKTO_NOISE = (
    "target ", "start time", "end time", "server:", "root page", "no cgi",
    "scan terminated", "host(s) tested", "ssl info", "allowed http",
    "retrieved x-powered-by", "retrieved access-control", "uncommon header",
    "the anti-clickjacking", "the x-content-type-options",
    "the x-xss-protection", "no cgi directories", "multiple index files",
    "web server returns", "cookie ", "retrieved via header",
    "reports it is", "appears to be outdated",     # handled as its own issue
)


# ─────────────────────────────────────────────────────────────────────────────
#  What is not a finding
# ─────────────────────────────────────────────────────────────────────────────
#
# A scanner's own bookkeeping is not a result. "1 host(s) tested" is a
# statement about the scan; "Failed to check for updates: 403" is a complaint
# about the scanner's own internet access. Neither belongs on a findings
# screen at any severity, and putting them there at Low is worse than not
# reporting them at all, because it teaches the reader that Low means nothing.

NOT_A_FINDING = (
    re.compile(r"^\d+\s+host\(s\)\s+tested", re.I),
    re.compile(r"^\d+\s+requests?\s*:\s*\d+\s+error", re.I),
    re.compile(r"^\d+\s+item\(s\)\s+reported", re.I),
    re.compile(r"failed to check for updates", re.I),
    re.compile(r"^(start|end)\s+time\s*:", re.I),
    re.compile(r"^target\s+(ip|hostname|port|site)\s*:", re.I),
    re.compile(r"^(platform|server)\s*:\s*(unknown|no banner|none)?\s*$", re.I),
    re.compile(r"^scan terminated", re.I),
    re.compile(r"^ssl info\s*:", re.I),
    re.compile(r"^no CGI directories found", re.I),
    re.compile(r"^nikto v?\d", re.I),
    re.compile(r"^\+?\s*$"),
    re.compile(r"^using .* for", re.I),
    re.compile(r"^root page .* redirects to", re.I),
    re.compile(r"^\d+ error\(s\) and \d+ item\(s\) reported", re.I),
    re.compile(r"^(done|finished|complete)\b", re.I),
    re.compile(r"^-+$"),
    re.compile(r"^\d+:\d+:\d+\s+(start|end)", re.I),
    # The scanner telling us about ITS OWN trouble. These were being
    # reported as findings against the client:
    #
    #   ERROR: *** Error limit (20) reached for host, giving up.
    #          Last error: opening stream: ssl connect failed. ***
    #   ERROR: *** Consider using mitmproxy to avoid TLS fingerprinting.
    #
    # The first says the scan failed, the second is advice to the
    # operator. Neither says anything about the target, and a scan that
    # gave up is a gap in coverage — which belongs in the console, not
    # in the findings list.
    re.compile(r"^\**\s*error\b.*\*{0,3}$", re.I),
    re.compile(r"error limit\s*\(?\d*\)?\s*reached", re.I),
    re.compile(r"\bgiving up\b", re.I),
    re.compile(r"consider using mitmproxy", re.I),
    re.compile(r"tls fingerprinting", re.I),
    re.compile(r"opening stream\s*:", re.I),
    re.compile(r"^cannot (connect|resolve)", re.I),
    re.compile(r"^(connection|read) (timed out|refused|reset)", re.I),
    re.compile(r"^no web server found", re.I),
    re.compile(r"^\**\s*(warning|notice)\s*:", re.I),
)


def is_statement(line):
    """True when a line describes the scan rather than the target."""
    text = re.sub(r"^\+\s*", "", str(line or "")).strip()
    return any(pattern.search(text) for pattern in NOT_A_FINDING)


#: Severity discipline. A tool's own rating is not trusted: Nikto has one
#: severity for everything it prints. The rule here is the one a report needs
#: — something that is a weakness is LOW or above, something that is merely an
#: observation is INFO, and nothing in between.
OBSERVATION_ONLY = (
    re.compile(r"retrieved [\w-]+ header", re.I),
    re.compile(r"uncommon header", re.I),
    re.compile(r"^/\S*\s*:\s*(this might be interesting|may be interesting)",
               re.I),
    re.compile(r"allowed http methods\s*:\s*(get|head|post|options)"
               r"(\s*,\s*(get|head|post|options))*\s*$", re.I),
    re.compile(r"^the site uses (ssl|tls)", re.I),
    re.compile(r"cookie \S+ created without", re.I),   # handled as its own
    re.compile(r"^(apache|nginx|iis|php|openssl)[\w./-]*\s+appears", re.I),
    re.compile(r"favicon", re.I),
    re.compile(r"^robots\.txt", re.I),
    re.compile(r"^/\S*\s*:\s*(directory|file) found\.?$", re.I),
    re.compile(r"entry .* in robots\.txt", re.I),
)


def is_observation(line):
    """True when a line is information rather than a weakness."""
    return any(pattern.search(str(line or "")) for pattern in OBSERVATION_ONLY)


#: The cipher-list RATING records testssl emits (cipherlist_* / std_*) are
#: category summaries, not findings — cipherlist_OBSOLETED, cipherlist_AVERAGE,
#: cipherlist_STRONG and so on were being reported as "Unclassified TLS
#: configuration checks". They are suppressed as informational, EXCEPT the
#: genuinely-weak lists below, which are real weak-cipher findings and must not
#: be swallowed. This pattern is the exception that rescues them.
WEAK_CIPHERLIST_ID = re.compile(
    r"^(cipherlist|std)_(null|anull|exp|export|low|des|rc4|3des|idea|weak|"
    r"56|64)", re.I)


#: testssl records that describe the configuration rather than fault it. These
#: come back on every host and were being reported as "TLS configuration
#: weakness" with the raw record as the only explanation.
TESTSSL_INFORMATIONAL = re.compile(
    r"^(FS_|DNS_CAArecord|cipher_order|cipherorder_|cert_serialNumber|"
    r"cert_fingerprint|cert_commonName$|cert_subjectAltName$|cert_caIssuers|"
    r"cert_crlDistributionPoints|cert_ocspURL|cert_mustStaple|"
    r"cert_eTLS|cert_numbers|intermediate_cert|OCSP_stapling|"
    r"HTTP_(status_code|clock_skew|headerTime)|banner_|service|"
    r"engine_problem|scanTime|clientsimulation|protocol_negotiated|"
    r"TLS_extensions|TLS_session_ticket|SSL_sessionID_support|"
    r"sub_cipherlists|std_|cipherlist_|grade|cert_chain_of_trust$|"
    # testssl's own bookkeeping and its rating section. None of these
    # fault anything, and all of them were falling through to
    # tls_generic — which is how a finding reading
    #
    #     TLS configuration weakness            CRITICAL
    #       cert_notAfter: 2026-12-12 23:59
    #       security_headers:
    #       overall_grade: M
    #
    # reached a report. A certificate's expiry DATE is not a weakness
    # (cert_expirationStatus is the check that says whether it is a
    # problem), an empty header list is not a weakness, and a letter
    # grade is a summary of the other checks, not a check.
    r"overall_grade|final_score|grade_cap_reason|security_headers$|"
    r"cert_not(After|Before)$|cert_revocation|cert_validity|"
    r"certificate_transparency|cert_extlifeSpan|rating|"
    r"scanProblem|scanResult|startTime|optimal_proto|"
    r"cipher_negotiated|cert_keyUsage|cert_extKeyUsage|"
    # The per-suite inventory — "cipher-tls1_2_xc009: TLSv1.2 xc009
    # ECDHE-ECDSA-AES128-SHA …". Twelve of these came out as one
    # "TLS configuration weakness" at MEDIUM with no statement of what
    # was wrong with any of them. They are the list of suites the host
    # offers; they are read into the cipher enumeration instead, where
    # they become the evidence for the findings that DO name a weakness.
    r"cipher[-_][a-z0-9_]+_x|cipher-|"
    # And testssl's observation that a header contains an IP or a
    # cookie. Not a weakness, and it was pasting Set-Cookie values —
    # session cookies included — into the report.
    r"ipv4_in_header|ip_in_header|cookie_(count|bogus)|"
    r"HSTS_time|security_headers_)", re.I)

#: The few testssl records that are informational by id but worth a named
#: entry of their own rather than silence.
TESTSSL_NAMED_INFO = (
    # NOTE: "Weak signature algorithms offered for TLS 1.2"
    # (tls_weak_signature_alg) is deliberately NOT reported — it is not one of
    # the report's finding titles, so it is dropped rather than raised.
    (re.compile(r"^DNS_CAArecord", re.I), "caa_missing",
     re.compile(r"^\s*$|no CAA|none", re.I)),
)


def for_testssl_informational(record):
    """Is this informational record worth naming? Returns a key or None.

    ``FS_TLS12_sig_algs`` listing RSA+SHA1 is worth a line, because SHA-1 in a
    signature algorithm list is a real (if low) weakness. The same record
    without SHA-1 is not worth anything, and neither is the CAA record when
    one exists.
    """
    identifier = str(record.get("id", ""))
    finding = str(record.get("finding", ""))
    for pattern, key, matters in TESTSSL_NAMED_INFO:
        if pattern.search(identifier) and matters.search(finding):
            return key
    return None


def clean_title(text, limit=118):
    """A title that reads like a title.

    Strips ANSI, collapses whitespace, drops testssl's trailing parentheticals,
    and — this is the part that was wrong before — cuts on a word boundary with
    an ellipsis rather than mid-word at a fixed offset. The full text is always
    kept as the finding's detail, so nothing is lost by shortening it here.
    """
    text = re.sub(r"\x1b\[[0-9;]*m", "", str(text or ""))
    text = re.sub(r"\s+", " ", text).strip(" \t-—:;.")
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0].rstrip(",;:-")
    return (cut or text[:limit]) + "…"


#: Nikto's path-based findings, given titles a reader can act on. Nikto's
#: own wording is a sentence of explanation, not a title — "[002743]
#: /.bash_history: A user's home directory may be set to the web root, the
#: shell history was retrieved. This should not be accessible via the web."
#: truncated to a title column reads as "[002743] /.sh_history: …", which
#: names neither the problem nor the file.
NIKTO_PATH_TITLES = (
    ((".bash_history", ".sh_history", ".zsh_history", ".history"),
     "Shell history file is readable"),
    ((".env",), "Environment file is readable"),
    ((".git/", ".git/config", ".git/head"), "Git repository is exposed"),
    ((".svn/", ".hg/"), "Version control directory is exposed"),
    (("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"),
     "Private SSH key is readable"),
    ((".ssh/authorized_keys",), "SSH authorized_keys is readable"),
    ((".htpasswd",), "Password file is readable"),
    ((".htaccess",), "Access control file is readable"),
    ((".netrc", ".pgpass", ".my.cnf"),
     "Credentials file is readable"),
    (("wp-config", "web.config", "settings.py", "database.yml",
      "configuration.php"), "Application configuration file is readable"),
    ((".aws/credentials", ".docker/config.json", ".dockercfg"),
     "Cloud or container credentials file is readable"),
    ((".npmrc", ".pypirc"), "Package manager credentials file is readable"),
    ((".sql", ".dump", ".sqlite"), "Database dump is readable"),
    ((".bak", ".old", ".orig", ".save", ".swp", "~"),
     "Backup or editor leftover file is readable"),
    ((".pem", ".key", ".keystore", ".jks"),
     "Private key or keystore is readable"),
    (("phpinfo", "info.php"), "PHP configuration page is exposed"),
    (("server-status", "server-info"),
     "Server status page is exposed"),
    (("crossdomain.xml", "clientaccesspolicy.xml"),
     "Permissive cross-domain policy file"),
    ((".ds_store",), "macOS directory metadata file is readable"),
    (("web.xml",), "Java deployment descriptor is readable"),
)

#: Boilerplate Nikto appends to most of its lines. It belongs in the
#: detail, never in a title.
_NIKTO_BOILERPLATE = re.compile(
    r"\s*(this should not be accessible via the web|"
    r"this might be interesting|"
    r"this may be a false positive|"
    r"consider (?:removing|restricting) it)\.?\s*$", re.I)


def nikto_title(line):
    """A title for a Nikto finding that names the problem and the file.

    Returns ``""`` when the line is not in Nikto's path form, so the
    caller can fall back to its own handling rather than being handed a
    guess.
    """
    text = re.sub(r"\s+", " ", str(line or "")).strip()
    text = re.sub(r"^\[\d+\]\s*", "", text)          # drop "[002743] "
    match = re.match(r"^(/[^\s:]{0,200}):\s*(.*)$", text)
    if not match:
        return ""
    path, rest = match.group(1), match.group(2).strip()
    lowered = path.lower()

    for markers, title in NIKTO_PATH_TITLES:
        if any(marker in lowered for marker in markers):
            return f"{title} ({path})"

    # Unknown path: use Nikto's own first sentence, minus the boilerplate,
    # and say which path it is about. Better a tool's sentence with the
    # path attached than a truncated one with neither.
    rest = _NIKTO_BOILERPLATE.sub("", rest).strip()
    first = re.split(r"(?<=[.!])\s+", rest)[0].strip().rstrip(".") \
        if rest else ""
    if not first:
        return f"{path} is accessible"
    if len(first) > 80:
        first = first[:80].rsplit(" ", 1)[0].rstrip(",;:-") + "…"
    return f"{first} ({path})"


def is_fingerprint(template_id):
    """True when a nuclei template is describing the stack rather than a bug."""
    lowered = str(template_id or "").lower()
    return any(lowered.startswith(n) or n in lowered
               for n in NUCLEI_FINGERPRINT)


def is_nikto_noise(line):
    lowered = str(line or "").strip().lower()
    return any(lowered.startswith(n) for n in NIKTO_NOISE)
