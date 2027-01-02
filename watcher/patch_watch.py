"""
Patch-availability check (deterministic, no AI).

Every 15 minutes it compares confirmed versions - packages from lockfiles read through the
GitHub API and the `assets` declared in repos.json - with OSV, the GitHub Advisory Database
and vendor advisories/releases, and notifies once when a fix becomes available.
It only reads public advisory data and your repositories; it never touches deployed systems.

Also runs on its own (one check, never the daily scan or AI):
  python3 patch_watch.py [--dry-run] [--repo owner/name]

Python standard library only.
"""
import argparse
import base64
import email.utils
import fcntl
import hashlib
import json
import os
import re
import sys
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

import error_reporting

INTERVAL = 900
CYCLE_DEADLINE = 600          # stop sending requests after this many seconds in one cycle
DEFAULT_BUDGET = 600          # requests per cycle (304 answers count too)
MAX_BYTES = 50 * 1024 * 1024
MAX_LINE = 2000
MAX_SPLITS = 20               # halvings per repository after a rejected batch (the request budget still caps a cycle)
FIRST_HOLD_CYCLES = 8
GITHUB = "https://api.github.com"
OSV = "https://api.osv.dev"

OK, NO_FIX, FIX = "no_known_vulnerability", "vulnerable_no_fix", "fix_available"
UNKNOWN, UNAVAILABLE = "unknown_version", "source_unavailable"

SKIP_DIRS = {"node_modules", "vendor", ".git"}
UNSUPPORTED_LOCKS = {"bun.lock", "bun.lockb", "packages.lock.json", "gradle.lockfile", "mix.lock", "pubspec.lock"}

# accepted spelling (lowercase) -> OSV ecosystem
ECOSYSTEMS = {e.lower(): e for e in (
    "Packagist", "npm", "PyPI", "Go", "crates.io", "RubyGems", "Maven", "NuGet", "Hex", "Pub", "SwiftURL",
    "GitHub Actions", "Debian", "Ubuntu", "Alpine", "Red Hat", "Rocky Linux", "AlmaLinux", "Wolfi",
    "Chainguard", "Bitnami", "Linux")}
ECOSYSTEMS.update({"composer": "Packagist", "pip": "PyPI", "golang": "Go", "rust": "crates.io", "cargo": "crates.io",
                   "gem": "RubyGems", "actions": "GitHub Actions"})
# OSV ecosystem -> GitHub Advisory Database ecosystem
GHSA_ECOSYSTEMS = {"Packagist": "composer", "npm": "npm", "PyPI": "pip", "Go": "go", "crates.io": "rust",
                   "RubyGems": "rubygems", "Maven": "maven", "NuGet": "nuget", "Hex": "erlang", "Pub": "pub",
                   "SwiftURL": "swift", "GitHub Actions": "actions"}


class Unavailable(Exception):
    """A source could not be read; whatever depended on it is not known to be clean."""

    def __init__(self, message, status=None, deferred=False):
        super().__init__(message)
        self.status, self.deferred = status, deferred  # deferred: rate limit or budget, not asked at all


# ---------------------------------------------------------------- HTTP

def http_fetch(method, url, headers, body, timeout):
    """Returns (status, headers, bytes). Only http(s); Authorization is not forwarded on redirects."""
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError(f"refusing non-http(s) URL: {url[:100]}")
    req = urllib.request.Request(url, data=body, method=method)
    for key, value in headers.items():
        if key == "Authorization":
            req.add_unredirected_header(key, value)
        else:
            req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosemgrep
            raw = resp.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise OSError("response too large")
            return resp.status, dict(resp.headers), raw
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), e.read(2000)


def retry_at(value, now):
    try:
        return now + int(value)
    except ValueError:
        try:
            return email.utils.parsedate_to_datetime(value).timestamp()
        except (TypeError, ValueError):
            return now + INTERVAL


class Client:
    """Budgeted, cached (ETag) HTTP with rate limits remembered in the state."""

    def __init__(self, fetch, state, token, clock, budget, on_block):
        self.fetch, self.state, self.token, self.clock, self.on_block = fetch, state, token, clock, on_block
        self.budget = budget
        self.deadline = clock() + CYCLE_DEADLINE
        self.used_urls = set()
        self.deferred = False
        self.splits = {}  # repository -> halvings left this cycle, shared by OSV and GHSA

    @staticmethod
    def may_split(error, items):
        return error.status in (400, 422) and len(items) >= 2

    def _block(self, host, until):
        self.state["blocked"][host] = max(until, self.state["blocked"].get(host, 0))
        self.on_block()

    def request(self, method, url, body=None, reduce=None):
        """Returns (data, next_page_url). `reduce` makes a GET cacheable and shrinks what is cached."""
        host = urllib.parse.urlsplit(url).netloc
        now = self.clock()
        until = self.state["blocked"].get(host, 0)
        if until > now:
            self.deferred = True
            raise Unavailable(f"{host} rate limit, waiting {int(until - now)} s", deferred=True)
        if self.budget <= 0 or now > self.deadline:
            self.deferred = True
            raise Unavailable("request budget of this cycle is used up", deferred=True)
        self.budget -= 1
        headers = {"User-Agent": "security-watch", "Accept": "application/json"}
        if url.startswith(GITHUB + "/"):
            headers.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                            "Authorization": f"Bearer {self.token}"})
        if body is not None:
            headers["Content-Type"] = "application/json"
        cached = self.state["cache"].get(url) if reduce else None
        if cached:
            headers["If-None-Match"] = cached["etag"]
        try:
            status, raw_headers, raw = self.fetch(method, url, headers, body, 30)
        except Exception as e:  # noqa: BLE001 - any transport error means "not known"
            raise Unavailable(f"{host}: {str(e)[:120]}") from None
        received = self.clock()  # relative delays count from the answer, not from the request
        h = {k.lower(): v for k, v in raw_headers.items()}
        remaining, reset = h.get("x-ratelimit-remaining"), h.get("x-ratelimit-reset")
        exhausted = remaining == "0" and reset and reset.isdigit()
        if exhausted:
            self._block(host, int(reset))
        if status in (403, 429, 503):
            if h.get("retry-after"):
                self._block(host, retry_at(h["retry-after"], received))
            elif not exhausted and (status == 429 or b"rate limit" in raw.lower()):
                self._block(host, received + INTERVAL)
        if status == 304 and cached:
            self.used_urls.add(url)
            return cached["data"], cached["next"]
        if status != 200:
            raise Unavailable(f"{host} answered HTTP {status}", status=status)
        m = re.search(r'<([^>]+)>;\s*rel="next"', h.get("link", ""))
        next_url = m.group(1) if m else None
        if next_url and urllib.parse.urlsplit(next_url).netloc != host:
            raise Unavailable(f"{host}: unexpected pagination link")
        try:
            data = json.loads(raw)
            if reduce:
                data = reduce(data)
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise Unavailable(f"{host}: unreadable response ({type(e).__name__})") from None
        if reduce and h.get("etag"):
            self.state["cache"][url] = {"etag": h["etag"], "data": data, "next": next_url}
            self.used_urls.add(url)
        return data, next_url

    def pages(self, url, reduce):
        out = []
        while url:
            data, url = self.request("GET", url, reduce=reduce)
            out += data
        return out


# ---------------------------------------------------------------- versions

def _split_rejected(client, error, batch, key=None):
    """What to ask next after a source rejected `batch` (400/422): a list of parts, or None = give up.

    A batch of several repositories first falls apart into one batch per repository, so a repository whose
    input is rejected can only fail itself. Inside one repository the batch is halved until the bad target
    stands alone; each repository has MAX_SPLITS halvings per cycle (client.splits), whatever batches it is in."""
    if not client.may_split(error, batch):
        return None
    by_repo = {}
    for t in batch:
        by_repo.setdefault(t["repo"], []).append(t)
    if len(by_repo) > 1:
        return [part for _, part in sorted(by_repo.items())]
    repo = batch[0]["repo"]
    if client.splits.get(repo, MAX_SPLITS) <= 0:
        return None
    client.splits[repo] = client.splits.get(repo, MAX_SPLITS) - 1
    if key:  # halve by distinct query, so equal queries stay together
        distinct = sorted({key(t) for t in batch})
        if len(distinct) < 2:
            return None
        low = set(distinct[:len(distinct) // 2])
        return [[t for t in batch if key(t) in low], [t for t in batch if key(t) not in low]]
    return [batch[:len(batch) // 2], batch[len(batch) // 2:]]


_PRE = {"dev": -4, "snapshot": -4, "alpha": -3, "a": -3, "beta": -2, "b": -2, "rc": -1, "pre": -1, "preview": -1}
_POST = {"p", "pl", "patch", "post"}


def vkey(version):
    """Sort key good enough for semver-like versions: 1.0-rc1 < 1.0 == 1.0.0 < 1.0-p1 < 1.0.1"""
    key, zeros = [], []
    for tok in re.findall(r"\d+|[a-z]+", str(version).lower().lstrip("v").split("+")[0]):
        if tok.isdigit():
            if int(tok):
                key += zeros + [(2, int(tok))]
                zeros = []
            else:
                zeros.append((2, 0))
            continue
        zeros = []  # 1.0.0-rc1 == 1-rc1
        key.append((_PRE[tok], 0) if tok in _PRE else (1, 0) if tok in _POST else (-1, 0))
    return tuple(key) + ((0, 0),)


def confirmed(version):
    return bool(re.match(r"v?\d", str(version or "")))


# php/php-src writes closed intervals "7.4.15 - 7.4.33", joined by commas that mean OR (not AND)
# Supported endpoint grammar, ASCII only (installed versions and advisory bounds alike): v?digits(.digits)*, then
# either a -/+ suffix of non-empty parts or attached tags (a, b, rc, dev, post ... + number, any case, -/./_ optional)
_TAG = r"(?:alpha|beta|preview|snapshot|patch|post|dev|pre|rc|pl|a|b|p)(?![A-Za-z])[0-9]*(?:[-_.][0-9]+)?"
_VERSION = (r"v?[0-9]+(?:\.[0-9]+)*(?:[-+][0-9A-Za-z]+(?:[-+.][0-9A-Za-z]+)*"
            rf"|(?ai:(?:[-_.]?{_TAG})+)(?:\+[0-9A-Za-z]+(?:[-+.][0-9A-Za-z]+)*)?)?")
_INTERVAL = re.compile(rf"\s*({_VERSION})\s+-\s+({_VERSION})\s*")
_TERM = re.compile(rf"\s*(>=|<=|>|<|=)?\s*({_VERSION})\s*")


def _consistent(terms):
    """False when no version satisfies all terms. One pass: strongest lower and upper bound, equalities."""
    lower = upper = None  # (bound, inclusive)
    equal = set()
    for op, x in terms:
        if op == "=":
            equal.add(x)
        elif op in (">", ">=") and (lower is None or x > lower[0] or (x == lower[0] and op == ">")):
            lower = (x, op == ">=")
        elif op in ("<", "<=") and (upper is None or x < upper[0] or (x == upper[0] and op == "<")):
            upper = (x, op == "<=")
    if len(equal) > 1:
        return False
    if lower and upper and (lower[0] > upper[0] or (lower[0] == upper[0] and not (lower[1] and upper[1]))):
        return False
    for x in equal:
        if lower and not (x > lower[0] or (x == lower[0] and lower[1])):
            return False
        if upper and not (x < upper[0] or (x == upper[0] and upper[1])):
            return False
    return True


def in_range(version, spec, patched=None):
    """GitHub range syntax: ">= 1.0, < 1.2" (alternatives split by "||"). Raises ValueError if unreadable.

    Vendors also write "and" for the comma, list one upper bound per branch ("< 3.2.4 and < 4.0.3"),
    and leave a range open (">= 1.0") that only the `patched` versions close.
    """
    unreadable = ValueError(f"unreadable version range {str(spec)[:60]!r}")
    v = vkey(version)
    test = {">=": lambda b: v >= b, "<=": lambda b: v <= b, ">": lambda b: v > b,
            "<": lambda b: v < b, "=": lambda b: v == b}
    closing = [("<", vkey(p)) for p in re.findall(r"\d[\w.+-]*", str(patched or ""))]

    def branch(bounds):
        # only the bound of our branch counts, or of the next one up when ours is not listed
        return sorted((t for t in bounds if t[1][0] >= v[0]), key=lambda t: t[1])[:1]

    hit = False
    for alternative in str(spec or "").split("||"):
        # "A - B" intervals are joined by commas only; an "and" next to one is unreadable
        intervals = [_INTERVAL.fullmatch(part) for part in alternative.split(",")]
        if any(intervals):
            if not all(intervals):
                raise unreadable  # intervals mixed with operators or "and": AND or OR is unknown
            if any(vkey(m.group(1)) > vkey(m.group(2)) for m in intervals):
                raise unreadable  # reversed bounds can never match
            hit |= any(vkey(m.group(1)) <= v <= vkey(m.group(2)) for m in intervals)
            continue
        terms = []
        for part in re.split(r",|\band\b", alternative):
            m = _TERM.fullmatch(part)
            if not m:
                raise unreadable
            terms.append((m.group(1) or "=", vkey(m.group(2))))
        upper_only = len(terms) > 1 and all(op in ("<", "<=") for op, _ in terms)
        if not upper_only and not _consistent(terms):
            raise unreadable  # contradictory bounds (">= 3, < 2") can never match
        if upper_only:
            major = [bound[0] for _, bound in terms]
            if len(set(major)) != len(major):
                raise unreadable
            terms = branch(terms)
        elif closing and all(op in (">", ">=") for op, _ in terms):
            terms = terms + branch(closing) if branch(closing) else []
        hit |= bool(terms) and all(test[op](bound) for op, bound in terms)
    return hit


def lowest_newer(candidates, version):
    newer = [c for c in candidates if c and confirmed(c) and vkey(c) > vkey(version)]
    return min(newer, key=vkey) if newer else None


def osv_fix(record, eco, name, version):
    """Lowest version that fixes `record` for this package, or None."""
    in_branch, others = [], []
    v = vkey(version)
    for aff in record["affected"]:
        a_eco, a_name, ranges = aff
        if a_eco.split(":")[0] != eco.split(":")[0] or norm_name(eco, a_name) != norm_name(eco, name):
            continue
        for events in ranges:
            introduced = None
            for kind, value in events:
                if kind == "introduced":
                    introduced = value
                elif kind in ("fixed", "last_affected"):
                    hit = introduced is not None and (introduced == "0" or v >= vkey(introduced)) \
                        and (v < vkey(value) if kind == "fixed" else v <= vkey(value))
                    if kind == "fixed":
                        (in_branch if hit else others).append(value)
                    introduced = None
            if introduced is not None and (introduced == "0" or v >= vkey(introduced)):
                return None  # the branch we are on has no fix
    return lowest_newer(in_branch, version) or lowest_newer(others, version)


def norm_name(eco, name):
    if eco == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


# ---------------------------------------------------------------- lockfiles

def lock_kind(path):
    parts = path.split("/")
    if SKIP_DIRS.intersection(parts[:-1]):
        return None
    name = parts[-1]
    if name in PARSERS or name in UNSUPPORTED_LOCKS:
        return name
    return "requirements.txt" if re.fullmatch(r"requirements[\w.-]*\.txt", name) else None


def _composer(text):
    data = json.loads(text)
    return [("Packagist", p["name"].lower(), p["version"]) for k in ("packages", "packages-dev")
            for p in data.get(k) or []]


def _npm(text):
    data = json.loads(text)
    out = []
    if "packages" in data:
        for path, p in data["packages"].items():
            if "node_modules/" in path and not p.get("link"):
                out.append(("npm", p.get("name") or path.rsplit("node_modules/", 1)[1], p.get("version")))
        return out

    def walk(deps):
        for name, p in deps.items():
            out.append(("npm", name, p.get("version")))
            walk(p.get("dependencies") or {})
    walk(data.get("dependencies") or {})
    return out


def _yarn(text):
    out, name = [], None
    for line in text.splitlines():
        if line and not line.startswith((" ", "#")):
            spec = line.rstrip(":").split(",")[0].strip().strip('"')
            alias = spec.partition("@npm:")[2]
            if "@" in alias[1:]:
                spec = alias  # "alias@npm:real@range" installs `real`
            at = spec.find("@", 1)
            name = spec[:at] if at > 0 and "@workspace:" not in spec else None
            continue
        m = re.match(r'\s{2}version:?\s+"?([^"\s]+)', line)
        if m and name:
            out.append(("npm", name, m.group(1)))
            name = None
    if not out and "resol" in text:
        raise ValueError("unknown yarn.lock layout")
    return out


def _pnpm(text):
    out, inside = [], False
    for line in text.splitlines():
        if line and not line.startswith(" "):
            inside = line.rstrip() == "packages:"
            continue
        m = inside and re.match(r"  '?/?((?:@[^/@\s]+/)?[^/@\s':(]+)[@/](\d[^(_':\s]*)", line)
        if m:
            out.append(("npm", m.group(1), m.group(2)))
            continue
        m = inside and re.match(r"  '?((?:@[^/@\s]+/)?[^/@\s':(]+)@(?:https?|git|file)\b", line)
        if m:
            out.append(("npm", m.group(1), None))
    if not out and "resolution:" in text:
        raise ValueError("unknown pnpm-lock.yaml layout")
    return out


def _toml_python(text):
    return [("PyPI", norm_name("PyPI", p["name"]), p.get("version")) for p in tomllib.loads(text).get("package", [])
            if not {"virtual", "editable"} & set(p.get("source") or {})]


def _pipfile(text):
    data = json.loads(text)
    return [("PyPI", norm_name("PyPI", n), (p.get("version") or "").removeprefix("=="))
            for k in ("default", "develop") for n, p in (data.get(k) or {}).items()]


def _cut_after_space(line, token):
    """line up to the first `token` that is at index 0 or preceded by whitespace of any kind (linear, no pattern)."""
    i = line.find(token)
    while i > 0 and not line[i - 1].isspace():
        i = line.find(token, i + 1)
    return line if i < 0 else line[:i]


def _strip_comment(line):
    """pip's comment rule `(^|\\s+)#.*$` without a pattern: '#' at the start or after any whitespace starts a comment,
    a '#' glued to the text (a URL fragment) does not."""
    return _cut_after_space(line, "#").rstrip()


def _requirement_part(line):
    """The requirement of a comment-free line without options and marker."""
    head = _cut_after_space(line, "--")
    if "://" in head:  # a URL may contain ';' and '#'
        return _cut_after_space(head, ";")
    return head.partition("#")[0].partition(";")[0]


def _requirements(text):
    out = []
    for line in text.splitlines():
        line = _strip_comment(line)  # first: every later decision (length, URL, options) sees no comment
        if not line or line.lstrip().startswith("-"):
            continue
        if len(line) > MAX_LINE:  # hashes and markers make real lines long: cut them first (linear)
            line = _requirement_part(line)
            if len(line) > MAX_LINE:  # the requirement itself is this long: hostile, never run patterns over it
                out.append(("PyPI", url_name(line), None))
                continue
        if "://" in _cut_after_space(line, "--"):  # a URL in a per-requirement option is not the requirement
            out.append(("PyPI", url_name(line), None))
            continue
        line = _requirement_part(line).strip().rstrip("\\").strip()
        m = re.match(r"([A-Za-z0-9][\w.-]*)\s*(\[[^\]]*\])?\s*(.*)$", line)
        if m:
            pin = re.fullmatch(r"===?\s*(\d[\w.+!-]*)", m.group(3))
            out.append(("PyPI", norm_name("PyPI", m.group(1)), pin.group(1) if pin else None))
    return out


def _gomod(text):
    mods, replaces, block = {}, {}, None
    for line in text.splitlines():
        line = line.split("//")[0].strip()
        if line.endswith("("):
            block = line[:-1].strip()
        elif line == ")":
            block = None
        elif line:
            parts = line.split()
            verb = block or parts.pop(0)
            if verb == "require" and len(parts) >= 2:
                mods[parts[0]] = parts[1]
            elif verb == "replace" and "=>" in parts:
                i = parts.index("=>")
                replaces[parts[0], parts[1] if i == 2 else None] = parts[i + 1:]
    out = []
    for name, version in mods.items():  # against the original requirements: replacements do not chain
        new = replaces.get((name, version), replaces.get((name, None)))
        if new is not None:  # a local directory has no released version
            name, version = (new[0], new[1]) if len(new) == 2 else (name, "")
        out.append((name, version))
    return [("Go", n, v.removeprefix("v").removesuffix("+incompatible")) for n, v in out]


def _cargo(text):
    return [("crates.io", p["name"],  # git dependencies have no released version to compare
             p["version"] if p["source"].startswith(("registry+", "sparse+")) else None)
            for p in tomllib.loads(text).get("package", []) if p.get("source")]  # no source: local crate


def _gemfile(text):
    out, section = [], ""
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section = line
        m = section in ("GEM", "GIT") and re.match(r" {4}([^\s(]+) \((\d[^-)]*)", line)
        if m:
            out.append(("RubyGems", m.group(1), m.group(2) if section == "GEM" else None))
    return out


PARSERS = {
    "composer.lock": _composer, "package-lock.json": _npm, "npm-shrinkwrap.json": _npm, "yarn.lock": _yarn,
    "pnpm-lock.yaml": _pnpm, "poetry.lock": _toml_python, "uv.lock": _toml_python, "Pipfile.lock": _pipfile,
    "requirements.txt": _requirements, "go.mod": _gomod, "Cargo.lock": _cargo, "Gemfile.lock": _gemfile,
}


# what may be queried, cached and logged: no whitespace, comma, control characters or surrogates
NAME = re.compile(r"[A-Za-z0-9@_][\w.@/:~+-]{0,213}", re.ASCII)
VERSION = re.compile(r"[\w.+!~:-]{1,100}", re.ASCII)


def url_name(line):
    """The declared project name of a URL requirement, else an opaque id: a URL can carry secrets anywhere."""
    if len(line) <= MAX_LINE:
        head, at, _ = line.partition("@")
        named = at and head[-1:].isspace() and re.fullmatch(r"\s*([A-Za-z0-9][\w.-]*)(?:\s*\[[^\]]*\])?\s+", head)
        if named:
            return named.group(1)
        for item in line.partition("#")[2].split("&"):
            egg = re.match(r"egg=([A-Za-z0-9][\w.-]*)", item)
            if egg:
                return egg.group(1)
    return "url-requirement-" + hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()[:8]


def parse_lockfile(kind, text):
    """[(ecosystem, name, version or None)]"""
    out = []
    for eco, name, version in PARSERS[kind](text):
        version = str(version).removeprefix("v") if confirmed(version) else None
        if not (isinstance(name, str) and NAME.fullmatch(name)):
            name, version = "invalid-name", None
        if version and not VERSION.fullmatch(version):
            version = None
        out.append((eco, name, version))
    return sorted(set(out), key=lambda p: (p[0], p[1], p[2] or ""))


# ---------------------------------------------------------------- source reducers (what gets cached)

def _reduce_tree(data):
    return {"truncated": bool(data.get("truncated")),
            "files": [[t["path"], t["sha"]] for t in data["tree"] if t["type"] == "blob" and lock_kind(t["path"])]}


def _reduce_advisories(data):
    return [{"ids": sorted({a.get("ghsa_id"), a.get("cve_id"),
                            *[i.get("value") for i in a.get("identifiers") or []]} - {None}),
             "url": a.get("html_url"),
             "vulns": [[(v.get("package") or {}).get("ecosystem") or "", (v.get("package") or {}).get("name") or "",
                        v.get("vulnerable_version_range"),
                        v.get("first_patched_version") or v.get("patched_versions")]
                       for v in a.get("vulnerabilities") or []]}
            for a in data if not a.get("withdrawn_at")]


def _reduce_releases(data):
    out = []
    for r in data:
        if r.get("draft") or r.get("prerelease"):
            continue
        m = re.search(r"\d[\w.+-]*", r.get("tag_name") or "")
        if m:
            text = f"{r.get('name') or ''} {r.get('body') or ''}"
            ids = re.findall(r"CVE-\d{4}-\d+|GHSA(?:-[0-9a-z]{4}){3}", text)
            if ids:
                out.append([m.group(0), sorted(set(ids))])
    return out


def _reduce_osv(data):
    affected = []
    for a in data.get("affected") or []:
        pkg = a.get("package") or {}
        ranges = [[[k, str(v)] for e in r.get("events") or [] for k, v in e.items()]
                  for r in a.get("ranges") or [] if r.get("type") != "GIT"]
        affected.append([pkg.get("ecosystem") or "", pkg.get("name") or "", ranges])
    return {"ids": sorted({data["id"], *(data.get("aliases") or [])}), "withdrawn": bool(data.get("withdrawn")),
            "affected": affected}


def collapse(records):
    """Merge records sharing any GHSA/CVE/OSV alias into one finding each."""
    groups = []
    for rec in records:
        ids, fixes, url = set(rec["ids"]), set(rec["fixes"]), rec["url"]
        for g in [g for g in groups if g["ids"] & ids]:
            ids |= g["ids"]
            fixes |= g["fixes"]
            url = g["url"] or url
            groups.remove(g)
        groups.append({"ids": ids, "fixes": fixes, "url": url})
    return sorted(groups, key=lambda g: sorted(g["ids"]))


# ---------------------------------------------------------------- state

# bump when a lockfile parser or a source reducer changes what it derives: the caches below are then rebuilt
DERIVED_VERSION = 2


def new_state():
    return {"version": 1, "derived": DERIVED_VERSION, "targets": {}, "notified": {}, "outbox": {}, "cache": {}, "blobs": {}, "osv": {},
            "blocked": {}, "cursor": 0, "alerted_at": 0, "checked": False}


class PatchWatch:
    def __init__(self, load_repos, notifier, token, log, state_dir, dry_run=False, only_repo=None,
                 fetch=http_fetch, clock=time.time, budget=DEFAULT_BUDGET):
        self.load_repos, self.notifier, self.token, self.log = load_repos, notifier, token, log
        self.dir, self.dry_run, self.only_repo = state_dir, dry_run, only_repo
        self.fetch, self.clock, self.budget = fetch, clock, budget
        self.path = os.path.join(state_dir, "patch_watch.json")

    # ---- scheduling

    def run_once(self):
        try:
            self.run_cycle()
        except Exception as e:  # noqa: BLE001 - must never take the watcher down
            self.log(f"patch-watch: cycle failed, previous state kept: {type(e).__name__}: {str(e)[:300]}")
            error_reporting.report(e)
            self._report_failure(type(e).__name__)

    def _report_failure(self, kind):
        if self.dry_run:
            return
        try:
            os.makedirs(self.dir, exist_ok=True)
            with self._lock_file() as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)  # wait: a running check must not have its state overwritten
                state, _ = self._load()
                text = f"patch check failed ({kind}), nothing was checked; see the watcher log"
                if self.clock() - state["alerted_at"] >= 86400 and self._enqueue(state, "errors", [[text, None]]):
                    state["alerted_at"] = self.clock()
                self._save(state)
                self._deliver(state)
        except Exception as e:  # noqa: BLE001
            self.log(f"patch-watch: could not report the failure ({type(e).__name__})")
            error_reporting.report(e)

    def run_forever(self, stop):
        while not stop.is_set():
            started = self.clock()
            self.run_once()
            stop.wait(max(0, INTERVAL - (self.clock() - started)))

    def start(self):
        thread = threading.Thread(target=self.run_forever, args=(threading.Event(),), name="patch-watch", daemon=True)
        thread.start()
        return thread

    def run_cycle(self):
        """One check. Returns the plan, or None when another process is already checking."""
        if self.dry_run:
            return self._cycle()
        os.makedirs(self.dir, exist_ok=True)
        with self._lock_file() as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                self.log("patch-watch: skipped, another check is still running")
                return None
            return self._cycle()

    # ---- persistence

    def _lock_file(self):
        """Whoever writes the state holds an flock on this file."""
        return open(os.path.join(self.dir, "patch_watch.lock"), "a")

    def _load(self):
        """(state, note about a corrupt file or None). Other read errors abort the cycle."""
        self._saved = None
        try:
            with open(self.path, "rb") as f:
                raw = f.read()
        except FileNotFoundError:
            return new_state(), None
        try:
            state = json.loads(raw)
            template = new_state()
            if state["version"] != 1 or any(not isinstance(state[k], type(v)) for k, v in template.items()
                                            if k not in ("alerted_at", "derived")):
                raise ValueError("unexpected layout")
            if not all(isinstance(t, dict) and "findings" in t for t in state["targets"].values()):
                raise ValueError("unexpected target")
            self._saved = json.dumps(state, sort_keys=True)
            if state.get("derived") != DERIVED_VERSION:  # written by other parsers/reducers: only the caches go
                state.update(derived=DERIVED_VERSION, cache={}, blobs={}, osv={})
            return state, None
        except (ValueError, KeyError, TypeError):
            aside = f"{self.path}.corrupt-{int(self.clock())}"
            if not self.dry_run:
                os.replace(self.path, aside)
            note = f"patch-watch state was corrupt, kept as {os.path.basename(aside)}; starting a new one"
            self.log(f"patch-watch: {note}")
            return new_state(), note

    def _save(self, state):
        raw = json.dumps(state, sort_keys=True)
        if self.dry_run or raw == self._saved:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        self._saved = raw

    # ---- the check

    def _cycle(self):
        repos = self.load_repos()
        state, corrupt = self._load()
        if corrupt:
            self._enqueue(state, "errors", [[corrupt, None]])
            self._save(state)  # the report survives a crash later in this cycle
        client = Client(self.fetch, state, self.token, self.clock, self.budget, lambda: self._save(state))
        selected = [c for c in repos if not self.only_repo or c["repo"] == self.only_repo]
        active = [c for c in selected if c.get("patch_watch", True) is not False]
        shift = state["cursor"] % len(active) if active else 0
        errors, targets, complete_repos = [], {}, set()

        for cfg in active[shift:] + active[:shift]:  # rotate so a tight budget does not starve the last repo
            try:
                self._collect(client, state, cfg, targets, complete_repos, errors)
            except Exception as e:  # noqa: BLE001 - one repository must not stop the others
                error_reporting.report(e)
                repo, reason = cfg["repo"], f"cannot check ({type(e).__name__})"
                errors.append(f"{repo}: {reason}")
                for t in targets.values():
                    if t["repo"] == repo and t["status"] is None:
                        t["complete"] = False
                targets[f"{repo}|lockfiles"] = {"repo": repo, "key": f"{repo}|lockfiles", "name": "lockfiles",
                                                "version": "", "complete": False, "findings": [],
                                                "status": UNAVAILABLE, "reason": reason}
                complete_repos.discard(repo)
        self._check(client, state, targets, errors)

        processed = {c["repo"] for c in active}
        previous = state["targets"]
        for tid, t in targets.items():
            self._finish(t, previous.get(tid))
        for tid, old in previous.items():
            if tid in targets:
                continue
            if old["repo"] not in processed:
                if self.only_repo and old["repo"] != self.only_repo:
                    targets[tid] = old
            elif old["repo"] not in complete_repos:  # not seen because of an outage, not because it is gone
                targets[tid] = {**old, "complete": False, "status": old["status"] if old["findings"] else UNAVAILABLE}

        report_targets = {k: v for k, v in targets.items() if v["repo"] in processed}
        counts = {s: sum(t["status"] == s for t in report_targets.values())
                  for s in (FIX, NO_FIX, OK, UNKNOWN, UNAVAILABLE)}
        # first check cut short by budget/rate limit: wait for the rest, so it is one summary (max ~2 h)
        hold = client.deferred and not state["checked"] and state["cursor"] < FIRST_HOLD_CYCLES
        notify = [] if hold else self._plan_notifications(state, active, targets, complete_repos, counts)
        state["targets"] = targets

        errors = sorted(set(errors))
        if errors:
            state["cursor"] += 1
            if self.clock() - state["alerted_at"] >= 86400:
                text = f"patch check incomplete ({len(errors)} problem(s)): {errors[0]}"[:300]
                if self._enqueue(state, "errors", [[text, None]]):
                    state["alerted_at"] = self.clock()
        else:  # a full cycle: forget cache entries nothing asked for
            if not self.only_repo:
                state["cache"] = {u: v for u, v in state["cache"].items() if u in client.used_urls}
                used = {i for t in targets.values() for i in t.pop("_osv", [])}
                state["osv"] = {i: v for i, v in state["osv"].items() if i in used}
                shas = {s for t in targets.values() for s in t.get("blobs", [])}
                state["blobs"] = {s: v for s, v in state["blobs"].items() if s in shas}
        for t in targets.values():
            t.pop("_osv", None)
        # an outage with nothing to announce has not produced the first summary yet: keep it pending
        state["checked"] = state["checked"] or (not hold and bool(notify or not errors))
        self._save(state)

        self.log("patch-watch: " + ", ".join(f"{n} {s}" for s, n in counts.items())
                 + (" [dry-run]" if self.dry_run else ""))
        for t in sorted(report_targets.values(), key=lambda t: (t["repo"], t["name"])):
            if t["status"] in (UNKNOWN, UNAVAILABLE) and t.get("reason"):
                self.log(f"  {t['status']}: {t['repo']} {t['name']}: {t['reason']}")
        for text, _ in notify:
            self.log(f"  {'[dry-run] would notify' if self.dry_run else 'notify'}: {text}")
        for e in errors[:10]:
            self.log(f"  patch-watch problem: {e}")
        if not self.dry_run:
            self._deliver(state)
        return {"targets": report_targets, "counts": counts, "notify": notify, "errors": errors}

    def _collect(self, client, state, cfg, targets, complete_repos, errors):
        """Turn one repository into targets (packages from lockfiles + declared assets)."""
        repo = cfg["repo"]
        excluded = [os.path.normpath(p) for p in cfg.get("exclude_paths") or []]
        complete, found_lock = True, False

        def add(tid, **fields):
            t = targets.setdefault(tid, {"repo": repo, "complete": True, "findings": [], "status": None,
                                         "reason": "", **fields})
            return t

        def broken(name, status, reason):
            add(f"{repo}|{name}", key=f"{repo}|{name}", name=name, version="", complete=False,
                status=status, reason=reason)

        assets = cfg.get("assets") or []
        for a in assets:
            a = a if isinstance(a, dict) else {}
            name = str(a.get("name") or "?")
            key = f"{repo}|asset|{name}|{a.get('platform') or ''}"
            t = add(f"{key}|{a.get('version') or ''}|{a.get('digest') or ''}", key=key, name=name,
                    version=str(a.get("version") or "").removeprefix("v"))
            eco, package, source = a.get("ecosystem"), a.get("package"), str(a.get("source") or "")
            m = re.fullmatch(r"github:([\w.-]+/[\w.-]+)", source)
            if a.get("type") not in ("app", "module", "image") or name == "?":
                t.update(status=UNKNOWN, reason="asset needs a name and type app, module or image")
            elif not confirmed(a.get("version")):
                t.update(status=UNKNOWN, reason="no confirmed version")
            elif a["type"] == "image" and not re.fullmatch(r"(.*@)?sha256:[0-9a-f]{64}", str(a.get("digest") or "")):
                t.update(status=UNKNOWN, reason="no confirmed registry digest")
            elif source and not m:
                t.update(status=UNAVAILABLE, reason="unsupported source (use github:owner/repo)")
            elif bool(eco) != bool(package) or (eco and str(eco).split(":")[0].lower() not in ECOSYSTEMS) \
                    or (package and not NAME.fullmatch(str(package))) or not VERSION.fullmatch(t["version"]):
                t.update(status=UNAVAILABLE, reason="unsupported or incomplete ecosystem/package")
            elif not (package or m):
                t.update(status=UNAVAILABLE, reason="no source to check against (set ecosystem+package or source)")
            else:
                if package:
                    base, _, release = str(eco).partition(":")
                    osv_eco = ECOSYSTEMS[base.lower()] + (f":{release}" if release else "")
                    # these two registries are case-insensitive and OSV stores the canonical form
                    canonical = osv_eco in ("PyPI", "Packagist")
                    t.update(eco=osv_eco, package=norm_name(osv_eco, str(package)) if canonical else str(package))
                if m:
                    t["vendor"] = m.group(1)
                continue
            t["complete"] = False

        try:
            tree, _ = client.request("GET", f"{GITHUB}/repos/{repo}/git/trees/HEAD?recursive=1", reduce=_reduce_tree)
        except Unavailable as e:
            if e.status != 409:  # 409: the repository has no commit yet
                errors.append(f"{repo}: {e}")
                broken("lockfiles", UNAVAILABLE, str(e))
                return
            if not assets:
                broken("lockfiles", UNKNOWN, "empty repository")
            complete_repos.add(repo)
            return
        if tree["truncated"]:
            complete = False
            errors.append(f"{repo}: file list truncated by GitHub")
            broken("lockfiles", UNAVAILABLE, "file list truncated by GitHub")
        for path, sha in tree["files"]:
            if any(path == p or path.startswith(p + "/") for p in excluded):
                continue
            found_lock = True
            kind = lock_kind(path)
            if kind in UNSUPPORTED_LOCKS:
                broken(path, UNKNOWN, "unsupported lockfile format")
                continue
            key = f"{kind}:{sha}"
            packages = state["blobs"].get(key)
            if packages is None:
                try:
                    blob, _ = client.request("GET", f"{GITHUB}/repos/{repo}/git/blobs/{sha}")
                    text = base64.b64decode(blob["content"]).decode("utf-8-sig")
                    packages = state["blobs"][key] = parse_lockfile(kind, text)
                except Exception as e:  # noqa: BLE001 - a hostile file (e.g. deep nesting) costs only itself
                    complete = False
                    reason = str(e) if isinstance(e, Unavailable) else f"cannot parse ({type(e).__name__})"
                    errors.append(f"{repo} {path}: {reason}")
                    broken(path, UNAVAILABLE, reason)
                    continue
            for eco, name, version in packages:
                tid = f"{repo}|{eco}|{name}|{version or ''}"
                t = add(tid, key=f"{repo}|{eco}|{name}", name=name, version=version or "")
                t.setdefault("blobs", []).append(key)
                if version:
                    t.update(eco=eco, package=name)
                else:
                    t.update(status=UNKNOWN, complete=False, reason=f"no exact version in {path}")
        if not found_lock and not assets and not tree["truncated"]:
            broken("lockfiles", UNKNOWN, "no supported lockfile and no declared assets")
        if complete:
            complete_repos.add(repo)

    def _check(self, client, state, targets, errors):
        """Ask the sources about every checkable target; fills t['records'] / t['complete']."""
        checkable = [t for t in targets.values() if t["status"] is None]
        for t in checkable:
            t["records"] = []

        def failed(affected, reason):
            errors.append(reason)
            for t in affected:
                t["complete"] = False
                t["reason"] = reason

        packaged = [t for t in checkable if t.get("package")]
        self._check_osv(client, state, packaged, failed)
        self._check_ghsa(client, packaged, failed)
        for vendor in sorted({t["vendor"] for t in checkable if t.get("vendor")}):
            self._check_vendor(client, vendor, [t for t in checkable if t.get("vendor") == vendor], failed)

    def _check_osv(self, client, state, targets, failed):
        hits = {}  # id -> (modified, [targets])
        def ask(batch):
            pending = [(t, {"package": {"ecosystem": t["eco"], "name": t["package"]}, "version": t["version"]})
                       for t in batch]
            try:
                while pending:
                    body = json.dumps({"queries": [q for _, q in pending]}).encode()
                    data, _ = client.request("POST", f"{OSV}/v1/querybatch", body=body)
                    results = data.get("results") if isinstance(data, dict) else None
                    if not isinstance(results, list) or len(results) != len(pending):
                        raise Unavailable("OSV returned an incomplete batch")
                    more = []
                    for (t, q), res in zip(pending, results):
                        for v in res.get("vulns") or []:
                            hits.setdefault(v["id"], (v.get("modified"), []))[1].append(t)
                        if res.get("next_page_token"):
                            more.append((t, {**q, "page_token": res["next_page_token"]}))
                    pending = more
            except Unavailable as e:
                parts = _split_rejected(client, e, batch)
                if parts is None:
                    failed(batch, f"OSV: {e}")
                for part in parts or ():
                    ask(part)

        for start in range(0, len(targets), 500):
            ask(targets[start:start + 500])
        for vid, (modified, affected) in sorted(hits.items()):
            cached = state["osv"].get(vid)
            if not cached or cached["modified"] != modified:
                try:
                    record, _ = client.request("GET", f"{OSV}/v1/vulns/{urllib.parse.quote(vid, safe='')}")
                    cached = state["osv"][vid] = {"modified": modified, **_reduce_osv(record)}
                except (Unavailable, KeyError, TypeError, AttributeError) as e:
                    failed(affected, f"OSV detail: {e}")
                    for t in affected:
                        t["records"].append({"ids": [vid], "fixes": [], "url": f"https://osv.dev/vulnerability/{vid}"})
                    continue
            for t in affected:
                t.setdefault("_osv", []).append(vid)
                if not cached["withdrawn"]:
                    fix = osv_fix(cached, t["eco"], t["package"], t["version"])
                    t["records"].append({"ids": cached["ids"], "fixes": [fix] if fix else [],
                                         "url": f"https://osv.dev/vulnerability/{vid}"})

    def _check_ghsa(self, client, targets, failed):
        by_eco = {}
        for t in targets:
            eco = GHSA_ECOSYSTEMS.get(t["eco"])
            if eco:
                by_eco.setdefault(eco, []).append(t)
        def spec(t):
            return f"{t['package']}@{t['version']}"

        def ask(eco, members):
            specs = sorted({spec(t) for t in members})
            query = urllib.parse.urlencode({"ecosystem": eco, "affects": ",".join(specs), "per_page": 100})
            try:
                advisories = client.pages(f"{GITHUB}/advisories?{query}", _reduce_advisories)
            except Unavailable as e:
                parts = _split_rejected(client, e, members, key=spec)
                if parts is None:
                    failed(members, f"GHSA: {e}")
                for part in parts or ():
                    ask(eco, part)
                return
            for t in members:
                for adv in advisories:
                    ranges = [v for v in adv["vulns"] if v[0] == eco
                              and norm_name(t["eco"], v[1]) == norm_name(t["eco"], t["package"])]
                    try:
                        hit = [v for v in ranges if in_range(t["version"], v[2], v[3])]
                    except ValueError as e:
                        failed([t], f"GHSA {adv['ids'][0]}: {e}")
                        continue
                    if hit:
                        fixes = [lowest_newer([v[3]], t["version"]) for v in hit]
                        t["records"].append({"ids": adv["ids"], "fixes": [f for f in fixes if f], "url": adv["url"]})

        for eco, group in sorted(by_eco.items()):
            specs = sorted({spec(t) for t in group})
            for start in range(0, len(specs), 100):
                chunk = set(specs[start:start + 100])
                ask(eco, [t for t in group if spec(t) in chunk])

    def _check_vendor(self, client, vendor, targets, failed):
        base = f"{GITHUB}/repos/{vendor}"
        try:
            advisories = client.pages(f"{base}/security-advisories?state=published&per_page=100",
                                      _reduce_advisories)
            releases, _ = client.request("GET", f"{base}/releases?per_page=100", reduce=_reduce_releases)
        except Unavailable as e:
            failed(targets, f"{vendor}: {e}")
            return
        for t in targets:
            for adv in advisories:
                vulns = adv["vulns"]
                if t.get("package"):
                    name = norm_name(t["eco"], t["package"])
                    vulns = [v for v in vulns if norm_name(t["eco"], v[1]) == name] or vulns
                try:
                    if not vulns:
                        raise ValueError("no affected versions listed")
                    hit = [v for v in vulns if in_range(t["version"], v[2], v[3])]
                except ValueError as e:
                    failed([t], f"{vendor} {adv['ids'][0]}: {e}")
                    continue
                if hit:
                    patched = [x for v in hit for x in re.findall(r"\d[\w.+-]*", v[3] or "")]
                    fix = lowest_newer(patched, t["version"])
                    t["records"].append({"ids": adv["ids"], "fixes": [fix] if fix else [], "url": adv["url"]})
            # a newer vendor release naming the advisory is its fix, whichever source reported it
            for rec in t["records"]:
                if not rec["fixes"]:
                    fix = lowest_newer([tag for tag, ids in releases if set(ids) & set(rec["ids"])], t["version"])
                    rec["fixes"] = [fix] if fix else []

    @staticmethod
    def _finish(t, old):
        """Give the target its one status; an incomplete check never drops earlier findings."""
        records = t.pop("records", [])
        if not t["complete"] and old:
            records += [{"ids": f["ids"], "fixes": [f["fix"]] if f["fix"] else [], "url": f["url"]}
                        for f in old["findings"]]
        findings = []
        for g in collapse(records):
            fix = min(g["fixes"], key=vkey) if g["fixes"] else None
            findings.append({"ids": sorted(g["ids"]), "fix": fix, "url": g["url"]})
        t["findings"] = findings
        if any(f["fix"] for f in findings):
            t["status"] = FIX
        elif t["complete"]:
            t["status"] = NO_FIX if findings else OK
        elif t["status"] is None:
            t["status"] = old["status"] if old and old["findings"] else UNAVAILABLE

    # ---- notifications

    def _channels(self, event):
        n = self.notifier
        if event not in n.events:
            return []
        return [c for c, on in (("slack", n.slack), ("telegram", n.tg_token and n.tg_chat)) if on]

    def _enqueue(self, state, event, items):
        channels = self._channels(event)
        for channel in channels:
            state["outbox"].setdefault(channel, []).extend(items)
        return bool(channels)

    def _plan_notifications(self, state, active, targets, complete_repos, counts):
        processed = {c["repo"] for c in active}
        muted = {c["repo"] for c in active if c.get("notify") is False}
        sendable = bool(self._channels("new_findings"))
        by_key = {}
        for t in targets.values():
            if t["repo"] in processed:
                by_key.setdefault(t["key"], []).append(t)
        new = []
        for key, group in sorted(by_key.items()):
            seen = set(state["notified"].get(key, []))
            for t in group:
                for f in t["findings"]:
                    ids = set(f["ids"])
                    if not f["fix"] or t["repo"] in muted:
                        continue
                    if not ids & seen:
                        cves = [i for i in f["ids"] if i.startswith("CVE-")]
                        text = (f"{t['repo']}: {t['name']} {t['version']} → {f['fix']} "
                                f"({(cves or f['ids'])[0]})")[:200]
                        if not sendable:
                            continue  # nowhere to send it: keep it pending
                        new.append([text, f["url"]])
                    seen |= ids
            # forget advisories that are verifiably gone, so a regression is announced again
            if all(t["complete"] for t in group) and group[0]["repo"] in complete_repos:
                seen &= {i for t in group for f in t["findings"] for i in f["ids"]}
            if seen:
                state["notified"][key] = sorted(seen)
            else:
                state["notified"].pop(key, None)
        for key in [k for k in state["notified"] if k not in by_key and k.split("|")[0] in complete_repos]:
            del state["notified"][key]
        if new:
            items = list(new)
            if not state["checked"]:
                items.insert(0, [f"first check: {counts[FIX]} fix available, {counts[NO_FIX]} vulnerable without "
                                 f"fix, {counts[UNKNOWN]} unknown version, {counts[UNAVAILABLE]} source unavailable",
                                 None])
            self._enqueue(state, "new_findings", items)
        return new

    def _deliver(self, state):
        """Send what is waiting, one message per channel; keep it on failure."""
        for channel in [c for c, items in state["outbox"].items() if items]:
            items = state["outbox"][channel]
            n = self.notifier
            title = f"🩹 security-watch patch check ({len(items)})"
            shown, more = items[:10], max(0, len(items) - 10)
            if channel == "slack" and n.slack:
                url, payload = n.slack, {"text": n._slack(title, shown, more), "unfurl_links": False}
            elif channel == "telegram" and n.tg_token and n.tg_chat:
                url = f"{n.tg_api}/bot{n.tg_token}/sendMessage"
                payload = {"chat_id": n.tg_chat, "text": n._telegram(title, shown, more),
                           "parse_mode": "HTML", "disable_web_page_preview": True}
            else:
                continue
            try:
                status, _, _ = self.fetch("POST", url, {"Content-Type": "application/json",
                                                        "User-Agent": "security-watch"},
                                          json.dumps(payload).encode(), 30)
                if not 200 <= status < 300:
                    raise OSError(f"HTTP {status}")
            except Exception as e:  # noqa: BLE001 - retried next cycle
                # never log the URL or the exception text: both can carry the webhook secret
                self.log(f"patch-watch: {channel} notification failed ({type(e).__name__}), will retry")
                error_reporting.report(e)
                continue
            state["outbox"][channel] = []
            self._save(state)


def from_env(load_repos, notifier, token, log, state_dir, dry_run=False, only_repo=None):
    """None when switched off with PATCH_WATCH=false."""
    if (os.environ.get("PATCH_WATCH") or "").strip().lower() in ("0", "false", "off", "no"):
        log("patch-watch: disabled (PATCH_WATCH)")
        return None
    try:
        budget = int(os.environ.get("PATCH_WATCH_REQUEST_BUDGET") or DEFAULT_BUDGET)
    except ValueError:
        budget = DEFAULT_BUDGET
    return PatchWatch(load_repos, notifier, token, log, state_dir, dry_run=dry_run, only_repo=only_repo,
                      budget=budget, fetch=http_fetch)


def main(argv=None):
    error_reporting.init()
    ap = argparse.ArgumentParser(description="one patch-availability check")
    ap.add_argument("--dry-run", action="store_true", help="write and send nothing")
    ap.add_argument("--repo", help="only this repository (owner/name)")
    args = ap.parse_args(argv)
    import watch  # configuration and notification settings only
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        sys.exit("GITHUB_TOKEN is missing (see .env.example)")
    patch = from_env(watch.load_repos, watch.Notifier(args.dry_run), token, watch.log, watch.STATE_DIR,
                     args.dry_run, args.repo)
    if patch:
        patch.run_cycle()


if __name__ == "__main__":
    main()
