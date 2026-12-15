import gzip
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

from . import hostlists

LISTS = (
    ("ads", "AdGuard Base filter + EasyList", "https://filters.adtidy.org/extension/ublock/filters/2.txt"),
    ("tracking", "AdGuard Tracking Protection filter", "https://filters.adtidy.org/extension/ublock/filters/3.txt"),
)
CACHE_NAME = "web-filters.json.gz"
CACHE_VERSION = 1
MAX_URL = 8192
VERSION_PATTERN = re.compile(r"^! Version:\s*([\d.]+)\s*$", re.MULTILINE)
DOMAIN_PATH = re.compile(r"^\|\|([^/]+)(/.*)$")
SEPARATOR = r"(?:[^a-zA-Z0-9_.%\-]|$)"
PLAIN_MODIFIERS = frozenset({"match-case", "all", "important"})
COSMETIC_MARKERS = ("##", "#@#", "#?#", "#@?#", "#$#", "#@$#", "#%#", "#@%#", "#^#")


def url_parts(value):
    try:
        return urlsplit(value)
    except ValueError:
        return None


@lru_cache(maxsize=8192)
def domain_from_authority(authority):
    parts = url_parts("//" + (authority or ""))
    if parts and parts.hostname and parts.username is None:
        return hostlists.domain_name(parts.hostname)
    return None


def observed_domain(protocol, host, url):
    if protocol == "HTTP" and url and url.lower().startswith(("http://", "https://")):
        absolute = url_parts(url)
        if absolute and absolute.hostname:
            return domain_from_authority(absolute.netloc)
    return domain_from_authority(host)


@lru_cache(maxsize=8192)
def server_from_authority(authority):
    if not authority or len(authority) > 300:
        return None
    authority = authority.strip()
    try:
        return str(ip_address(authority))
    except ValueError:
        pass
    parts = url_parts("//" + authority)
    if not parts or not parts.hostname or parts.username is not None or parts.path or parts.query or parts.fragment:
        return None
    try:
        return str(ip_address(parts.hostname))
    except ValueError:
        return hostlists.domain_name(parts.hostname) or (
            parts.hostname if hostlists.LABEL.fullmatch(parts.hostname) else None
        )


def observed_server(host, url):
    if server := server_from_authority(host):
        return server
    if url and url.lower().startswith(("http://", "https://")):
        absolute = url_parts(url)
        if absolute:
            return server_from_authority(absolute.netloc)
    return None


@dataclass(frozen=True)
class UrlRule:
    text: str
    expression: re.Pattern
    path_only: bool

    def matches(self, full_url, target):
        return self.expression.search(target if self.path_only else full_url) is not None


@dataclass
class RuleIndex:
    exact: set
    suffix: set
    hosted: dict
    generic: dict

    def domain_match(self, domain, parents):
        if domain in self.exact:
            return f"|{domain}|"
        return next((f"||{parent}^" for parent in parents if parent in self.suffix), None)

    def url_match(self, full_url, target, parents):
        for host in parents:
            for rule in self.hosted.get(host, ()):
                if rule.matches(full_url, target):
                    return rule.text
        folded = full_url.lower()
        for token in dict.fromkeys(folded[i:i + 3] for i in range(len(folded) - 2)):
            for rule in self.generic.get(token, ()):
                if rule.matches(full_url, target):
                    return rule.text
        return None


@dataclass
class WebFeed:
    category: str
    name: str
    url: str
    version: str
    blocks: RuleIndex
    exceptions: RuleIndex
    unsupported: int

    def public(self):
        return {
            "category": self.category, "name": self.name, "url": self.url, "version": self.version,
            "domain_rules": len(self.blocks.exact) + len(self.blocks.suffix),
            "request_rules": sum(map(len, self.blocks.hosted.values())) + sum(map(len, self.blocks.generic.values())),
            "unsupported": self.unsupported,
        }


def put_rule(index, text, pattern, match_case):
    if pattern.startswith("/") and pattern.endswith("/"):
        return False  # Remote regular expressions are outside this passive matcher.
    kind, domain = hostlists.domain_rule(pattern)
    if domain:
        (index.suffix if kind == "suffix" else index.exact).add(domain)
        return True
    if pattern.count("*") > 1 or len(pattern) > 512:
        return False

    host = None
    if hosted := DOMAIN_PATH.fullmatch(pattern):
        host = hostlists.domain_name(hosted[1])
        if host is None:
            return False
        pattern = hosted[2]
    elif pattern.startswith("||") or not any(delimiter in pattern for delimiter in "/?"):
        return False

    anchored = host is not None or pattern.startswith("|")
    end = pattern.endswith("|")
    pattern = pattern.strip("|")
    if not anchored:
        pattern = pattern.removeprefix("*")
    if not end:
        pattern = pattern.removesuffix("*")
    if "|" in pattern:
        return False
    literal = max(re.split(r"[*^]", pattern), key=len)
    if len(literal) < 3:
        return False
    expression = "".join(".*" if char == "*" else SEPARATOR if char == "^" else re.escape(char) for char in pattern)
    flags = re.ASCII | (0 if match_case else re.IGNORECASE)
    rule = UrlRule(text, re.compile(("^" if anchored else "") + expression + ("$" if end else ""), flags), host is not None)
    if host is None:
        index.generic[literal[:3].lower()].append(rule)
    else:
        index.hosted[host].append(rule)
    return True


def build_feed(category, name, url, text):
    version = VERSION_PATTERN.search(text)
    if not version:
        raise ValueError("Web filter is missing a version")
    blocks = RuleIndex(set(), set(), defaultdict(list), defaultdict(list))
    allow = RuleIndex(set(), set(), defaultdict(list), defaultdict(list))
    lines = text.splitlines()
    disabled = {line.strip().removesuffix("$badfilter") for line in lines if line.rstrip().endswith("$badfilter")}
    unsupported = 0
    for line in lines:
        line = line.strip()
        if not line or line.startswith(("!", "[")) or any(marker in line for marker in COSMETIC_MARKERS):
            continue
        if line in disabled or line.endswith("$badfilter"):
            continue
        exception = line.startswith("@@")
        pattern, _, options = line.removeprefix("@@").partition("$")
        modifiers = set(options.split(",")) if options else set()
        # Ignore restrictions on representable exceptions so that absent browser
        # context cannot turn an allow rule into a positive classification.
        if (not exception and modifiers - PLAIN_MODIFIERS) or not put_rule(
            allow if exception else blocks, line, pattern, "match-case" in modifiers,
        ):
            unsupported += 1
    feed = WebFeed(category, name, url, version[1], blocks, allow, unsupported)
    if not (feed.public()["domain_rules"] and feed.public()["request_rules"]):
        raise ValueError("Web filter contains no supported rules for a match type")
    return feed


class Snapshot:
    def __init__(self, checked_at, texts):
        self.checked_at = checked_at
        self.feeds = [build_feed(*source, text) for source, text in zip(LISTS, texts, strict=True)]
        digest = sha256(str(CACHE_VERSION).encode())
        for feed, text in zip(self.feeds, texts, strict=True):
            digest.update(feed.url.encode())
            digest.update(sha256(text.encode()).digest())
        self.generation = digest.hexdigest()
        self.classify = lru_cache(maxsize=8192)(self.match)

    def match(self, protocol, method, host, url):
        target = ""
        scheme = "http"
        if protocol == "HTTP" and method and method not in ("CONNECT", "TLS") and url and len(url) <= MAX_URL:
            if url.startswith("/"):
                target = url.split("#", 1)[0]
            elif (absolute := url_parts(url)) and absolute.scheme in ("http", "https") and absolute.hostname:
                host = absolute.netloc
                scheme = absolute.scheme
                target = (absolute.path or "/") + (f"?{absolute.query}" if absolute.query else "")
        domain = domain_from_authority(host)
        if not domain:
            return [], []
        authority = url_parts("//" + (host or ""))
        try:
            port = authority.port
        except ValueError:
            port = None
        default_port = 443 if scheme == "https" else 80
        full_url = f"{scheme}://{domain}" + (f":{port}" if port and port != default_port else "") + target
        labels = domain.split(".")
        parents = [".".join(labels[i:]) for i in range(len(labels) - 1)]
        if any(feed.exceptions.domain_match(domain, parents) or (target and feed.exceptions.url_match(full_url, target, parents))
               for feed in self.feeds):
            return [], []

        def evidence(feed, rule):
            return dict(category=feed.category, name=feed.name, version=feed.version, url=feed.url, rule=rule)

        domain_hits = [evidence(feed, rule) for feed in self.feeds if (rule := feed.blocks.domain_match(domain, parents))]
        request_hits = [evidence(feed, rule) for feed in self.feeds if target and (rule := feed.blocks.url_match(full_url, target, parents))]
        return domain_hits, request_hits


def read_cache(directory):
    try:
        with gzip.open(Path(directory) / CACHE_NAME, "rt", encoding="utf-8") as handle:
            cached = json.load(handle)
    except FileNotFoundError:
        return None
    if cached["schema"] != CACHE_VERSION:
        return None
    return Snapshot(cached["checked_at"], cached["texts"])


def refresh(directory):
    texts = [hostlists.download(url, 32 * 1024**2) for _, _, url in LISTS]
    snapshot = Snapshot(datetime.now(timezone.utc).isoformat(), texts)
    hostlists.write_cache(Path(directory) / CACHE_NAME,
                          {"schema": CACHE_VERSION, "checked_at": snapshot.checked_at, "texts": texts})
    return snapshot
