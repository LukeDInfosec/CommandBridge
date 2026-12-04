"""JavaScript library fingerprinting + vulnerability knowledge for JS Investigator.

Three layers, matching the design agreed with the operator:

1. DETECTORS — how to recognise a library and pull its version out of a JS
   file's URL or its source (retire.js style). Broad coverage.

2. Bundled vulnerabilities (VULNS) — a conservative, offline set of
   well-known library CVEs keyed by version range, so the tool works with no
   network. The live OSV.dev lookup (osv.py) supplements this with anything
   newer / broader.

3. INVESTIGATION — the value-add. For a vulnerability, a machine-matchable
   description of the *condition* that makes it actually exploitable: the
   trigger text a human reads, plus regex `patterns` that are grepped against
   the application's own JavaScript. This is what turns "you run a vulnerable
   jQuery" into "…and your app passes location.hash to a selector, so it
   likely applies" (or "…but nothing here uses that sink, so review manually").

Everything here is DATA, grown by adding rows — no code change. Patterns are
deliberately high-signal (a real sink, not just a keyword) so a match means
something. A library with no investigation entry still lists its CVEs with the
advisory text for manual review.
"""

from __future__ import annotations

import re
import urllib.parse


# ── version helpers ──────────────────────────────────────────────────────────

def version_tuple(v: str):
    """Leading dotted-numeric part as a tuple. '3.4.1' -> (3,4,1)."""
    m = re.match(r"\d+(?:\.\d+)*", (v or "").strip())
    return tuple(int(n) for n in m.group(0).split(".")) if m else ()


def _lt(a: str, b: str) -> bool:
    ta, tb = version_tuple(a), version_tuple(b)
    return bool(ta) and ta < tb


def _ge(a: str, b: str) -> bool:
    ta, tb = version_tuple(a), version_tuple(b)
    return bool(ta) and ta >= tb


def in_range(version: str, below=None, at_or_above=None, exact=None) -> bool:
    """Is `version` affected, given below / at_or_above / exact bounds?"""
    if exact is not None:
        return version_tuple(version) == version_tuple(exact)
    ok = True
    if at_or_above is not None:
        ok = ok and _ge(version, at_or_above)
    if below is not None:
        ok = ok and _lt(version, below)
    return ok


# ── latest-version lookup (npm registry) ─────────────────────────────────────
#
# The report should list a library only when it is OUTDATED (or vulnerable), so
# the tool needs the current release to compare against. The npm registry is
# the authoritative source and needs no key. Results are cached for the run.

_LATEST_CACHE = {}
NPM_REGISTRY = "https://registry.npmjs.org"


def latest_version(library, timeout=10):
    """The current npm release for a library id, or "" on any failure.

    Keyed by the library id the detectors use; mapped to the npm package via
    OSV_PACKAGE. Network/parse failures return "" so the caller simply cannot
    judge 'outdated' for that one, rather than crashing or guessing.
    """
    pkg = OSV_PACKAGE.get(library, library)
    if pkg in _LATEST_CACHE:
        return _LATEST_CACHE[pkg]
    import json
    import urllib.request
    url = f"{NPM_REGISTRY}/{urllib.parse.quote(pkg, safe='@')}/latest"
    version = ""
    try:
        req = urllib.request.Request(
            url, headers={"Accept": "application/json",
                          "User-Agent": "CommandBridge-JS-Investigator"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        version = str(data.get("version") or "")
    except Exception:                                       # noqa: BLE001
        version = ""
    _LATEST_CACHE[pkg] = version
    return version


def is_outdated(detected, latest):
    """True when `detected` is strictly older than `latest`.

    False when either is unknown/unparseable (we do not claim 'outdated' on a
    version we cannot compare), and False when they are equal.
    """
    dt, lt = version_tuple(detected), version_tuple(latest)
    if not dt or not lt:
        return False
    return dt < lt


# ── 1. DETECTORS ─────────────────────────────────────────────────────────────
#
# Each library maps to a list of (where, regex). `where` is "uri" (match the
# script URL / filename) or "content" (match the file's source). group(1) of
# the regex MUST capture the version. Content detectors win over URI ones.

_V = r"(\d+\.\d+(?:\.\d+)?)"

# A BOUNDED gap. Minified bundles are one line with no newlines, so an
# unbounded lazy gap (".*?" / "[^\n]*?") expands across the whole multi-MB
# line and backtracks catastrophically for every anchor occurrence — that was
# the JS Investigator freeze-then-crash on Next.js. A small fixed bound makes
# every detector run in time linear in the file size, so it can never hang.
_GAP = r"[^\n]{0,120}?"

DETECTORS = {
    "jquery": [
        ("content", r"jQuery JavaScript Library v" + _V),
        ("content", r"jQuery v" + _V),
        ("uri", r"jquery[.-]" + _V + r"(?:\.min|\.slim)?\.js"),
        ("content", r"jquery\.fn\.jquery\s*=\s*[\"']" + _V),
    ],
    "jquery-ui": [
        ("content", r"jQuery UI" + _GAP + r"v?" + _V),
        ("uri", r"jquery-ui[.-]" + _V),
    ],
    "jquery-migrate": [
        ("content", r"jQuery Migrate" + _GAP + r"v?" + _V),
        ("uri", r"jquery-migrate[.-]" + _V),
    ],
    "bootstrap": [
        ("content", r"Bootstrap v" + _V),
        ("uri", r"bootstrap[.-]" + _V),
    ],
    "angularjs": [
        ("content", r"AngularJS v" + _V),
        ("content", r"angular" + _GAP + r"\.version" + _GAP
         + r"full[\"']?\s*:\s*[\"']" + _V),
        ("uri", r"angular[.-]" + _V),
    ],
    "angular": [
        ("uri", r"@angular/core" + _GAP + _V),
    ],
    "react": [
        ("content", r"React\.version\s*=\s*[\"']" + _V),
        ("content", r"reactVersion\s*[:=]\s*[\"']" + _V),
        ("uri", r"react[.-]" + _V),
    ],
    "react-dom": [
        ("uri", r"react-dom[.-]" + _V),
    ],
    "vue": [
        ("content", r"Vue\.version\s*=\s*[\"']" + _V),
        ("content", r"/\*!\s*Vue\.js v" + _V),
        ("uri", r"vue[.-]" + _V),
    ],
    "lodash": [
        ("content", r"lodash" + _GAP + r"VERSION\s*=\s*[\"']" + _V),
        ("content", r"@license\s*Lodash" + _GAP + _V),
        ("uri", r"lodash[.-]" + _V),
    ],
    "underscore": [
        ("content", r"underscore" + _GAP + r"VERSION\s*=\s*[\"']" + _V),
        ("uri", r"underscore[.-]" + _V),
    ],
    "handlebars": [
        ("content", r"Handlebars" + _GAP + r"VERSION\s*=\s*[\"']" + _V),
        ("uri", r"handlebars[.-]" + _V),
    ],
    "moment": [
        ("content", r"//!\s*moment\.js" + _GAP + _V),
        ("content", r"moment\.version\s*=\s*[\"']" + _V),
        ("uri", r"moment[.-]" + _V),
    ],
    "dompurify": [
        ("content", r"DOMPurify\.version\s*=\s*[\"']" + _V),
        ("uri", r"(?:purify|dompurify)[.-]" + _V),
    ],
    "axios": [
        ("uri", r"axios[.-]" + _V),
    ],
    "backbone": [
        ("content", r"Backbone\.VERSION\s*=\s*[\"']" + _V),
        ("uri", r"backbone[.-]" + _V),
    ],
    "knockout": [
        ("content", r"ko\.version\s*=\s*[\"']" + _V),
        ("uri", r"knockout[.-]" + _V),
    ],
    "ember": [
        ("uri", r"ember[.-]" + _V),
    ],
    "d3": [
        ("content", r"d3[^\n]{0,20}version\s*=\s*[\"']" + _V),
        ("uri", r"d3[.-]" + _V),
    ],
    "ckeditor": [
        ("content", r"CKEDITOR\.version\s*=\s*[\"']" + _V),
        ("uri", r"ckeditor[.-]" + _V),
    ],
    "tinymce": [
        ("content", r"tinymce[^\n]{0,30}majorVersion[^\n]{0,20}" + _V),
        ("uri", r"tinymce[.-]" + _V),
    ],
    "mootools": [
        ("content", r"MooTools[^\n]{0,20}version\s*:\s*[\"']" + _V),
        ("uri", r"mootools[.-]" + _V),
    ],
    "prototype": [
        ("content", r"Prototype\.Version\s*=\s*[\"']" + _V),
        ("uri", r"prototype[.-]" + _V),
    ],
    "select2": [
        ("uri", r"select2[.-]" + _V),
    ],
    "swiper": [
        ("uri", r"swiper[.-]" + _V),
    ],
    "chart.js": [
        ("content", r"Chart\.js v" + _V),
        ("uri", r"chart[.-]" + _V),
    ],

    # ── CSS-shipped front-end libraries ──────────────────────────────────
    # These disclose their version in the CSS banner (and sometimes only
    # there — e.g. bootstrap.min.css under a bower/ path with no version in
    # the file name). The Investigator now collects and scans CSS, so these
    # are caught the same way a JS banner is.
    "font-awesome": [
        ("content", r"Font\s*Awesome(?:\s+Free|\s+Pro)?[^\n]{0,30}?" + _V),
        ("uri", r"font-?awesome[.-]" + _V),
    ],
    "bulma": [
        ("content", r"bulma(?:\.io)?\s+v?" + _V),
        ("uri", r"bulma[.-]" + _V),
    ],
    "foundation-sites": [
        ("content", r"Foundation(?: for Sites)?[^\n]{0,20}?v?" + _V),
        ("uri", r"foundation[.-]" + _V),
    ],
    "animate.css": [
        ("content", r"Animate\.css[^\n]{0,40}?" + _V),
        ("uri", r"animate[.-]" + _V),
    ],
    "normalize.css": [
        ("content", r"normalize\.css v?" + _V),
        ("uri", r"normalize[.-]" + _V),
    ],
    "tailwindcss": [
        ("content", r"tailwindcss\s+v?" + _V),
        ("uri", r"tailwind[.-]" + _V),
    ],

    # ── modern frameworks / build outputs ────────────────────────────────
    # Several of these do not expose their version in the client bundle
    # (Next.js, Nuxt, SvelteKit, Remix). They are presence-only detectors:
    # the regex has no capture group, so detect() reports the framework with
    # an unknown version. That still puts them in the dropdown and tells the
    # tester the framework is in use, even when no CVE lookup is possible.
    "next.js": [
        # Version-bearing first. Next sets window.next = { version, router,
        # emitter, appDir, … } in a client chunk, and Terser does not mangle
        # those property names by default, so the literal version survives in
        # the bundle. These are anchored on Next-specific neighbours so a
        # stray {version:"…"} from another library is not mistaken for Next's.
        ("content", r"window\.next\s*=\s*\{" + _GAP
         + r"version:\s*[\"'](\d+\.\d+\.\d+[^\"']*)"),
        ("content", r"version:\s*[\"'](\d+\.\d+\.\d+[^\"']*)[\"']" + _GAP
         + r"appDir"),
        ("content", r"appDir[\"']?\s*:" + _GAP
         + r"version:\s*[\"'](\d+\.\d+\.\d+[^\"']*)"),
        ("content", r"__NEXT_VERSION__?[\"']?\s*[:=]\s*[\"']"
         r"(\d+\.\d+\.\d+[^\"']*)"),
        # Presence-only fallback: the framework is in use but the version is
        # not in the assets (it is exposed at runtime as window.next.version,
        # which is what a browser extension reads).
        ("uri", r"/_next/static/"),
        ("content", r"__NEXT_DATA__"),
        ("content", r"__next_f\b"),
        ("uri", r"/_next/"),
    ],
    "nuxt": [
        ("uri", r"/_nuxt/"),
        ("content", r"__NUXT__"),
    ],
    "remix": [
        ("content", r"__remixContext"),
        ("content", r"__remixManifest"),
    ],
    "svelte": [
        ("content", r"SvelteComponent"),
        ("uri", r"/_app/immutable/"),
        ("uri", r"svelte[.-]" + _V),
    ],
    "preact": [
        ("content", r"preact" + _GAP + r"version[\"']?\s*[:=]\s*[\"']" + _V),
        ("uri", r"preact[.-]" + _V),
    ],
    "alpinejs": [
        ("content", r"Alpine\.version\s*=\s*[\"']" + _V),
        ("uri", r"alpine(?:js)?[.-]" + _V),
    ],
    "gsap": [
        ("content", r"GreenSock" + _GAP + _V),
        ("content", r"gsap[^\n]{0,20}version\s*:\s*[\"']" + _V),
        ("uri", r"gsap[.-]" + _V),
    ],
    "three.js": [
        ("content", r"REVISION\s*=\s*[\"']" + r"(\d+(?:\.\d+)?)"),
        ("uri", r"three[.-]r?" + _V),
    ],
    "dayjs": [
        ("uri", r"dayjs[.-]" + _V),
    ],
    "popper": [
        ("uri", r"popper[.-]" + _V),
    ],
    "datatables": [
        ("content", r"DataTables\s+" + _V),
        ("uri", r"(?:jquery\.)?dataTables[.-]" + _V),
    ],
    "highcharts": [
        ("content", r"Highcharts[^\n]{0,20}version\s*:\s*[\"']" + _V),
        ("uri", r"highcharts[.-]" + _V),
    ],
    "leaflet": [
        ("content", r"Leaflet[^\n]{0,20}version\s*[:=]\s*[\"']" + _V),
        ("uri", r"leaflet[.-]" + _V),
    ],
    "video.js": [
        ("content", r"video\.js\s+" + _V),
        ("uri", r"video[.-]?js[.-]" + _V),
    ],
    "core-js": [
        ("uri", r"core-js[.-]" + _V),
    ],
    "redux": [
        ("uri", r"redux[.-]" + _V),
    ],
    "rxjs": [
        ("uri", r"rxjs[.-]" + _V),
    ],
}

#: Which npm package name each library maps to, for the OSV.dev lookup.
OSV_PACKAGE = {
    "jquery": "jquery", "jquery-ui": "jquery-ui",
    "jquery-migrate": "jquery-migrate", "bootstrap": "bootstrap",
    "angularjs": "angular", "angular": "@angular/core", "react": "react",
    "react-dom": "react-dom", "vue": "vue", "lodash": "lodash",
    "underscore": "underscore", "handlebars": "handlebars",
    "moment": "moment", "dompurify": "dompurify", "axios": "axios",
    "backbone": "backbone", "knockout": "knockout", "ember": "ember-source",
    "d3": "d3", "ckeditor": "ckeditor4", "tinymce": "tinymce",
    "mootools": "mootools", "prototype": "prototype",
    "select2": "select2", "swiper": "swiper", "chart.js": "chart.js",
    # Modern frameworks. The presence-only ones (next.js, nuxt, remix,
    # svelte) still map to their npm package so a version-bearing hit, if one
    # ever turns up, can be looked up; a version-less hit skips the lookup.
    "next.js": "next", "nuxt": "nuxt", "remix": "@remix-run/react",
    "svelte": "svelte", "preact": "preact", "alpinejs": "alpinejs",
    "gsap": "gsap", "three.js": "three", "dayjs": "dayjs",
    "popper": "@popperjs/core", "datatables": "datatables.net",
    "highcharts": "highcharts", "leaflet": "leaflet", "video.js": "video.js",
    "core-js": "core-js", "redux": "redux", "rxjs": "rxjs",
    # CSS-shipped libraries → their npm package.
    "font-awesome": "@fortawesome/fontawesome-free", "bulma": "bulma",
    "foundation-sites": "foundation-sites", "animate.css": "animate.css",
    "normalize.css": "normalize.css", "tailwindcss": "tailwindcss",
}


# ── 1b. RUNTIME version probes ───────────────────────────────────────────────
#
# A static fetch cannot read a version that only exists once the page's JS has
# run (window.next.version is the obvious one). These are the expressions a
# tester would type into the browser console, one per library, each returning
# the version string or null. They are evaluated in the loaded page by a real
# headless browser (see js_runtime.py) as a FALLBACK/corroboration when the
# static crawl cannot determine a version. Each must be side-effect free and
# must never throw out to the caller — js_runtime wraps them, but they are
# written defensively anyway.
#
# Only accessors that are reliable in PRODUCTION builds are included; libraries
# whose version is genuinely not exposed at runtime (Nuxt, Remix, SvelteKit,
# Preact, Redux, RxJS, core-js, Modernizr) are deliberately absent and stay
# presence-only.
RUNTIME_PROBES = {
    "jquery": "window.jQuery&&jQuery.fn&&jQuery.fn.jquery",
    "jquery-ui": "window.jQuery&&jQuery.ui&&jQuery.ui.version",
    "bootstrap":
        "(window.bootstrap&&(bootstrap.Modal||bootstrap.Tooltip||bootstrap.Alert)"
        "&&(bootstrap.Modal||bootstrap.Tooltip||bootstrap.Alert).VERSION)"
        "||(window.jQuery&&jQuery.fn&&jQuery.fn.tooltip&&jQuery.fn.tooltip."
        "Constructor&&jQuery.fn.tooltip.Constructor.VERSION)",
    "angularjs": "window.angular&&angular.version&&angular.version.full",
    # Angular 2+ stamps the version on the root component element.
    "angular":
        "(function(){var e=document.querySelector('[ng-version]');"
        "return e?e.getAttribute('ng-version'):null;})()",
    # React does not expose a global in production; the DevTools hook it
    # registers does carry each renderer's version.
    "react":
        "(function(){try{var h=window.__REACT_DEVTOOLS_GLOBAL_HOOK__;"
        "if(h&&h.renderers){for(var r of h.renderers.values()){"
        "if(r&&r.version)return r.version;}}}catch(e){}"
        "return (window.React&&React.version)||null;})()",
    # Vue 2 is global; Vue 3 hangs the version off the mounted app instance.
    "vue":
        "(window.Vue&&Vue.version)||(function(){try{var e="
        "document.querySelector('[data-v-app]')||document.getElementById('app');"
        "return e&&e.__vue_app__&&e.__vue_app__.version;}catch(x){return null;}})()",
    "next.js": "window.next&&next.version",
    "lodash": "window._&&_.VERSION",
    "underscore": "window._&&_.VERSION",
    "moment": "window.moment&&moment.version",
    "d3": "window.d3&&d3.version",
    "three.js": "window.THREE&&THREE.REVISION",
    "handlebars": "window.Handlebars&&Handlebars.VERSION",
    "backbone": "window.Backbone&&Backbone.VERSION",
    "knockout": "window.ko&&ko.version",
    "ember": "window.Ember&&Ember.VERSION",
    "dompurify": "window.DOMPurify&&DOMPurify.version",
    "axios": "window.axios&&axios.VERSION",
    "swiper": "window.Swiper&&Swiper.version",
    "chart.js": "window.Chart&&Chart.version",
    "gsap": "window.gsap&&gsap.version",
    "highcharts": "window.Highcharts&&Highcharts.version",
    "leaflet": "window.L&&L.version",
    "video.js": "window.videojs&&videojs.VERSION",
    "ckeditor": "window.CKEDITOR&&CKEDITOR.version",
    "tinymce":
        "window.tinymce&&(tinymce.majorVersion+'.'+tinymce.minorVersion)",
    "popper":
        "(window.Popper&&Popper.version)||(window.Popper&&Popper.default&&"
        "Popper.default.version)",
    "mootools": "window.MooTools&&MooTools.version",
    "prototype": "window.Prototype&&Prototype.Version",
}


def runtime_probe_expressions(library_ids=None):
    """{library_id: expression} for the libraries to probe at runtime.

    With no argument, every library that has a runtime accessor. Given a set of
    ids, only those that have one — so the caller can probe just what the static
    pass detected, or everything to catch libraries the crawl missed.
    """
    if library_ids is None:
        return dict(RUNTIME_PROBES)
    want = {str(x).lower() for x in library_ids}
    return {k: v for k, v in RUNTIME_PROBES.items() if k in want}


# ── 2. Bundled vulnerabilities (offline baseline) ────────────────────────────
#
# Conservative, well-known CVEs only — OSV supplies the rest. Each: the library,
# the affected range (below / at_or_above / exact), identifiers, severity and a
# one-line summary. `invest` optionally names an INVESTIGATION key.

def _v(library, below=None, at_or_above=None, cves=(), severity="medium",
       summary="", invest=None):
    return {"library": library, "below": below, "at_or_above": at_or_above,
            "cves": tuple(cves), "severity": severity, "summary": summary,
            "invest": invest}


VULNS = [
    # ── jQuery ───────────────────────────────────────────────────────────────
    _v("jquery", below="1.9.0", cves=("CVE-2012-6708",), severity="medium",
       summary="$() treats a string starting with a hash as HTML — DOM XSS "
               "when untrusted input reaches the selector.",
       invest="jquery-selector-xss"),
    _v("jquery", below="3.0.0", at_or_above="1.4.0", cves=("CVE-2015-9251",),
       severity="medium",
       summary="Cross-domain AJAX responses can execute script when dataType "
               "is not set (text/javascript treated as executable).",
       invest="jquery-ajax-crossdomain"),
    _v("jquery", below="3.4.0", cves=("CVE-2019-11358",), severity="medium",
       summary="Prototype pollution via $.extend(true, {}, …) with "
               "attacker-controlled keys (__proto__).",
       invest="jquery-extend-proto"),
    _v("jquery", below="3.5.0", cves=("CVE-2020-11022", "CVE-2020-11023"),
       severity="medium",
       summary="Passing untrusted HTML containing certain self-closing tags "
               "to DOM-manipulation methods (.html/.append/…) can XSS.",
       invest="jquery-htmlprefilter-xss"),
    # ── jQuery UI ────────────────────────────────────────────────────────────
    _v("jquery-ui", below="1.12.0", cves=("CVE-2016-7103",), severity="medium",
       summary="XSS in the dialog's closeText option.",
       invest="jqueryui-closetext"),
    _v("jquery-ui", below="1.13.0", cves=("CVE-2021-41182", "CVE-2021-41183",
       "CVE-2021-41184"), severity="medium",
       summary="XSS via the altField (datepicker) and *Text options when fed "
               "untrusted values.",
       invest="jqueryui-options-xss"),
    # ── Bootstrap ────────────────────────────────────────────────────────────
    _v("bootstrap", below="3.4.0", cves=("CVE-2018-14041", "CVE-2018-14042",
       "CVE-2016-10735"), severity="medium",
       summary="XSS through data-target / data-container and tooltip/popover "
               "content rendered as HTML.",
       invest="bootstrap-data-xss"),
    _v("bootstrap", below="4.1.2", at_or_above="4.0.0",
       cves=("CVE-2018-14040", "CVE-2018-14041", "CVE-2018-14042"),
       severity="medium",
       summary="XSS via collapse data-parent, scrollspy data-target and "
               "tooltip/popover HTML.",
       invest="bootstrap-data-xss"),
    _v("bootstrap", below="4.3.1", at_or_above="4.0.0",
       cves=("CVE-2019-8331",), severity="medium",
       summary="XSS in tooltip/popover when the template/sanitiser is bypassed "
               "with crafted data attributes.",
       invest="bootstrap-data-xss"),
    # ── lodash ───────────────────────────────────────────────────────────────
    _v("lodash", below="4.17.12", cves=("CVE-2019-10744",), severity="high",
       summary="Prototype pollution in defaultsDeep / merge / set via a "
               "__proto__ key in attacker-controlled input.",
       invest="lodash-proto"),
    _v("lodash", below="4.17.21", at_or_above="4.17.12",
       cves=("CVE-2020-8203", "CVE-2021-23337"), severity="high",
       summary="Prototype pollution (zipObjectDeep/set) and command injection "
               "via template with untrusted input.",
       invest="lodash-proto"),
    # ── Handlebars ───────────────────────────────────────────────────────────
    _v("handlebars", below="4.0.14", cves=("CVE-2019-19919",), severity="high",
       summary="Prototype pollution / RCE when compiling attacker-controlled "
               "templates.",
       invest="handlebars-template"),
    _v("handlebars", below="4.7.7", at_or_above="4.0.14",
       cves=("CVE-2021-23369", "CVE-2021-23383"), severity="high",
       summary="Template RCE via lookup/with helpers when compiling untrusted "
               "templates with certain options.",
       invest="handlebars-template"),
    # ── moment ───────────────────────────────────────────────────────────────
    _v("moment", below="2.29.2", cves=("CVE-2022-24785",), severity="high",
       summary="Path traversal via a crafted locale string passed to moment().",
       invest="moment-locale"),
    _v("moment", below="2.29.4", at_or_above="2.29.2",
       cves=("CVE-2022-31129",), severity="high",
       summary="ReDoS when parsing very long, attacker-controlled date "
               "strings.",
       invest="moment-redos"),
    # ── AngularJS (1.x, EOL) ─────────────────────────────────────────────────
    _v("angularjs", below="1.8.0", cves=("CVE-2019-10768", "CVE-2020-7676"),
       severity="medium",
       summary="Multiple client-side issues incl. prototype pollution and "
               "sandbox/sanitiser bypasses leading to XSS.",
       invest="angularjs-binding"),
    _v("angularjs", below="1.8.3", at_or_above="1.8.0",
       cves=("CVE-2022-25869", "CVE-2022-25844"), severity="medium",
       summary="XSS via SVG/textarea interpolation and a $resource/locale "
               "ReDoS.",
       invest="angularjs-binding"),
    # ── DOMPurify ────────────────────────────────────────────────────────────
    _v("dompurify", below="2.0.17", cves=("CVE-2020-26870",), severity="medium",
       summary="Sanitiser bypass (mutation XSS) — sanitised output could still "
               "execute in some browsers.",
       invest=None),
    _v("dompurify", below="2.4.0", at_or_above="2.0.17",
       cves=("CVE-2022-39299",), severity="medium",
       summary="Sanitiser bypass via crafted nested markup.",
       invest=None),
]


# ── 3. INVESTIGATION patterns ────────────────────────────────────────────────
#
# For a vuln's `invest` key: the human condition, and regex `patterns` that, if
# found in the application's JavaScript, mean the vulnerable sink is actually
# used here. A match → "likely applies"; nothing found → "not observed, review
# manually"; no entry → "manual" (we can't auto-check it).

def _p(condition, patterns):
    return {"condition": condition,
            "patterns": [re.compile(p, re.I) for p in patterns]}


INVESTIGATION = {
    "jquery-selector-xss": _p(
        "Exploitable only where untrusted input reaches the jQuery selector, "
        "e.g. $(location.hash) or $(decodeURIComponent(...)).",
        [r"\$\(\s*(?:window\.)?location\.(?:hash|href|search)",
         r"jQuery\(\s*(?:window\.)?location\.",
         r"\$\(\s*decodeURIComponent",
         r"\$\(\s*window\.name",
         r"\$\(\s*['\"]#['\"]\s*\+"]),
    "jquery-ajax-crossdomain": _p(
        "Exploitable where $.ajax/$.get fetches cross-domain without pinning "
        "dataType, so a malicious response can run as script.",
        [r"\$\.(?:ajax|get)\(\s*[^)]*crossDomain\s*:\s*true",
         r"\$\.getScript\(",
         r"\$\.ajax\((?![^)]*dataType)"]),
    "jquery-extend-proto": _p(
        "Exploitable where $.extend(true, …) deep-merges attacker-controlled "
        "objects (JSON from the URL, postMessage, etc.).",
        [r"\$\.extend\(\s*true\s*,",
         r"jQuery\.extend\(\s*true\s*,"]),
    "jquery-htmlprefilter-xss": _p(
        "Exploitable where untrusted HTML is passed to .html()/.append()/"
        ".prepend()/.before()/.after()/.wrap().",
        [r"\.html\(\s*(?:location|decodeURIComponent|window\.name|[a-z_]*param)",
         r"\.(?:append|prepend|before|after|wrap)\(\s*(?:location|decodeURIComponent|window\.name)"]),
    "jqueryui-closetext": _p(
        "Exploitable where the dialog closeText option is set from untrusted "
        "input.",
        [r"closeText\s*:", r"\.dialog\(\s*\{[^}]*closeText"]),
    "jqueryui-options-xss": _p(
        "Exploitable where datepicker altField / *Text options take untrusted "
        "values.",
        [r"altField\s*:", r"\.datepicker\(", r"(?:prevText|nextText|closeText)\s*:"]),
    "bootstrap-data-xss": _p(
        "Exploitable where tooltip/popover title or content, or data-* "
        "attributes, are built from untrusted input and rendered as HTML.",
        [r"\.(?:tooltip|popover)\(\s*\{[^}]*html\s*:\s*true",
         r"data-(?:template|target|container)\s*=",
         r"\.(?:tooltip|popover)\(\s*\{[^}]*(?:title|content)\s*:"]),
    "lodash-proto": _p(
        "Exploitable where _.merge/_.mergeWith/_.defaultsDeep/_.set/_.setWith/"
        "_.zipObjectDeep is called with attacker-controlled keys.",
        [r"_\.(?:merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)\(",
         r"lodash\.(?:merge|set|defaultsDeep)\("]),
    "handlebars-template": _p(
        "Exploitable where Handlebars.compile() is given a template built from "
        "untrusted input (templates, not just data).",
        [r"Handlebars\.compile\(\s*(?:location|decodeURIComponent|[a-z_]*(?:input|param|data))",
         r"Handlebars\.precompile\("]),
    "moment-locale": _p(
        "Exploitable where moment() / moment.locale() is given an "
        "attacker-controlled locale string.",
        [r"moment\.locale\(\s*(?:location|decodeURIComponent|[a-z_]*param)",
         r"moment\(\s*[^,]+,\s*(?:location|[a-z_]*param)"]),
    "moment-redos": _p(
        "Exploitable where moment() parses long, attacker-controlled date "
        "strings.",
        [r"moment\(\s*(?:location|decodeURIComponent|window\.name|[a-z_]*param)"]),
    "angularjs-binding": _p(
        "Exploitable where user input reaches an Angular expression/binding or "
        "$sce.trustAsHtml / ng-bind-html with untrusted data.",
        [r"\$sce\.trustAsHtml\(",
         r"ng-bind-html\s*=",
         r"\$scope\.[a-z_]+\s*=\s*(?:location|decodeURIComponent)"]),
}


# ── detection ────────────────────────────────────────────────────────────────

def _snippet(hay, start, end, pad=60):
    """A short, single-line window of `hay` around [start:end), for evidence.

    This is the text a tester pastes into a report to prove the version is in
    the file. Whitespace (including the absent newlines of a minified bundle)
    is collapsed so the snippet is readable.
    """
    a = max(0, start - pad)
    b = min(len(hay), end + pad)
    frag = hay[a:b]
    frag = re.sub(r"\s+", " ", frag).strip()
    return (("…" if a > 0 else "") + frag + ("…" if b < len(hay) else ""))


def detect_detailed(url: str, content: str):
    """Like detect(), but with the proof for each hit.

    Returns a list of dicts: {library, version, where ("content"/"uri"),
    snippet, proof_url}. `snippet` is the exact matched text in context, and
    `proof_url` is the file it was found in — together they are the evidence a
    report needs to show a given version is really served by the target.
    """
    content = content or ""
    url = url or ""
    out = []
    seen = set()
    for library, rules in DETECTORS.items():
        if library in seen:
            continue
        for where, pattern in rules:
            hay = content if where == "content" else url
            m = re.search(pattern, hay, re.I)
            if not m:
                continue
            # A presence-only detector (no capture group) reports the library
            # with no version — some frameworks (Next.js, Nuxt …) only expose
            # it at runtime. A version-bearing rule is tried first, so this is
            # the fallback when no version literal is in the assets.
            version = m.group(1) if m.re.groups else ""
            out.append({
                "library": library,
                "version": version,
                "where": where,
                "snippet": (_snippet(hay, *m.span())
                            if where == "content" else url),
                "proof_url": url,
            })
            seen.add(library)
            break
    return out


def detect(url: str, content: str):
    """Return [(library, version)] found in one JS file (url + source)."""
    return [(d["library"], d["version"]) for d in detect_detailed(url, content)]


def bundled_vulns(library: str, version: str):
    """Bundled CVEs affecting this library version (offline baseline)."""
    out = []
    for v in VULNS:
        if v["library"] != library:
            continue
        if in_range(version, below=v["below"], at_or_above=v["at_or_above"]):
            out.append(v)
    return out


def investigate(invest_key, app_js: str):
    """Grep the app's JS for a vuln's trigger patterns.

    Returns (verdict, matched_snippets). verdict is "likely" (a sink was
    found), "not_observed" (patterns exist but none matched here), or "manual"
    (no pattern set for this vuln).
    """
    entry = INVESTIGATION.get(invest_key)
    if not entry:
        return "manual", []
    hits = []
    for pat in entry["patterns"]:
        for m in pat.finditer(app_js or ""):
            seg = (app_js[max(0, m.start() - 20):m.end() + 40]
                   .replace("\n", " ").strip())
            hits.append(seg)
            if len(hits) >= 5:
                break
        if len(hits) >= 5:
            break
    return ("likely" if hits else "not_observed"), hits


def investigation_condition(invest_key):
    entry = INVESTIGATION.get(invest_key)
    return entry["condition"] if entry else ""


def library_names():
    """All libraries the detector knows, for the UI autocomplete."""
    return sorted(DETECTORS.keys())


# ── OSV.dev live supplement ──────────────────────────────────────────────────

OSV_ENDPOINT = "https://api.osv.dev/v1/query"


#: Keyword → short vulnerability-class label, for the report summary table.
#: Ordered: the first match wins, so more specific classes come first.
_CVE_TYPES = (
    (r"prototype pollution", "Prototype Pollution"),
    (r"request smuggl", "HTTP Request Smuggling"),
    (r"desync", "Client-Side Desync"),
    (r"cross[- ]?site script|xss", "XSS"),
    (r"cross[- ]?site request for|csrf", "CSRF"),
    (r"ssrf|server[- ]side request", "SSRF"),
    (r"sql injection|sqli", "SQL Injection"),
    (r"command inject|rce|remote code", "RCE"),
    (r"redos|regular expression denial|catastrophic backtrack", "ReDoS"),
    (r"denial of service|dos\b", "DoS"),
    (r"open redirect", "Open Redirect"),
    (r"path travers|directory travers", "Path Traversal"),
    (r"information (disclosure|exposure)|data exposure|leak", "Info Disclosure"),
    (r"deserial", "Insecure Deserialization"),
    (r"bypass", "Security Bypass"),
    (r"inject", "Injection"),
    (r"overflow", "Buffer Overflow"),
)


def cve_type(summary):
    """A short vulnerability-class tag from an advisory summary, or ""."""
    text = (summary or "").lower()
    for pattern, label in _CVE_TYPES:
        if re.search(pattern, text):
            return label
    return ""


def advisory_links(library, version):
    """Authoritative advisory pages for an exact library version.

    OSV (which this tool queries live) can lag vendor databases, so the output
    always hands the tester the Snyk and OSV pages for the exact version to
    cross-check against — a quick way to catch anything the live query had not
    yet ingested. Returns [(label, url)], npm package names only.
    """
    pkg = OSV_PACKAGE.get(library, library)
    enc = urllib.parse.quote(pkg, safe="@/")
    links = [
        ("Snyk", f"https://security.snyk.io/package/npm/{enc}/{version}"),
        ("OSV", f"https://osv.dev/list?ecosystem=npm&q={urllib.parse.quote(pkg)}"),
        ("GitHub advisories",
         f"https://github.com/advisories?query=ecosystem%3Anpm+"
         f"{urllib.parse.quote(pkg)}"),
    ]
    return links


def _cvss_base_score(vector):
    """Compute a CVSS v3.x base score from its vector string, or None.

    Deterministic per the CVSS 3.1 spec, so a record that ships only a vector
    (most CVE-sourced OSV entries) still yields a real High/Critical rather
    than being dropped to a default. Metrics beyond Base are ignored.
    """
    try:
        parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    except Exception:                                   # noqa: BLE001
        return None
    if "AV" not in parts or "C" not in parts:
        return None
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(parts.get("AV"))
    ac = {"L": 0.77, "H": 0.44}.get(parts.get("AC"))
    ui = {"N": 0.85, "R": 0.62}.get(parts.get("UI"))
    scope_changed = parts.get("S") == "C"
    pr_map = ({"N": 0.85, "L": 0.68, "H": 0.5} if scope_changed
              else {"N": 0.85, "L": 0.62, "H": 0.27})
    pr = pr_map.get(parts.get("PR"))
    cia = {"H": 0.56, "L": 0.22, "N": 0.0}
    try:
        c, i, a = cia[parts["C"]], cia[parts["I"]], cia[parts["A"]]
    except Exception:                                   # noqa: BLE001
        return None
    if None in (av, ac, ui, pr):
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    exploit = 8.22 * av * ac * pr * ui
    raw = (1.08 if scope_changed else 1.0) * (impact + exploit)
    import math
    return min(round(math.ceil(raw * 10) / 10, 1), 10.0)


def _score_to_severity(score):
    if score is None:
        return ""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return ""


def _osv_severity(advisory):
    """Best-effort severity label from an OSV record."""
    # OSV 'database_specific.severity' (GHSA) is a clean label when present.
    ds = advisory.get("database_specific") or {}
    sev = (ds.get("severity") or "").upper()
    if sev in ("CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW"):
        return "MEDIUM" if sev == "MODERATE" else sev
    # Else compute the base score from a CVSS vector (v3/v4). Take the worst.
    best = None
    for s in advisory.get("severity") or []:
        score = _cvss_base_score(str(s.get("score", "")))
        if score is not None and (best is None or score > best):
            best = score
    label = _score_to_severity(best)
    if label:
        return label
    # A vector we could not parse at all (e.g. CVSS v4 only) is still notable.
    return "MEDIUM" if (advisory.get("severity")) else ""


def osv_query(package: str, version: str, timeout=15):
    """Query OSV.dev for advisories affecting an npm package version.

    Returns [{"id", "cves"(tuple), "severity", "summary"}]. Network errors
    return [] — the caller falls back to the bundled set. Sends only the public
    package name and version, nothing about the target.
    """
    import json
    import urllib.request
    body = json.dumps({
        "version": version,
        "package": {"ecosystem": "npm", "name": package},
    }).encode()
    req = urllib.request.Request(
        OSV_ENDPOINT, data=body,
        headers={"Content-Type": "application/json",
                 "User-Agent": "CommandBridge-JS-Investigator"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return []
    out = []
    for adv in data.get("vulns") or []:
        aliases = adv.get("aliases") or []
        cves = tuple(a for a in aliases if a.upper().startswith("CVE-"))
        out.append({
            "id": adv.get("id", ""),
            "cves": cves or (adv.get("id", ""),),
            "severity": _osv_severity(adv),
            "summary": (adv.get("summary") or adv.get("details") or "")[:300],
        })
    return out
