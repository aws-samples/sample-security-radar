"""Network edge: direct HTTP (conditional GET), the egress relay (another AWS Region, IAM-invoked), the X data source.
Secrets come from Secrets Manager in Lambda or env vars locally — never from code or argv."""

from __future__ import annotations

import contextvars
import http.client
import ipaddress
import json
import math
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from radar.limits import Limits

UA = "security-radar/0.1 (+https://github.com/; contact: owner)"


def _ipv4_first_getaddrinfo(real):
    """Lambda outside a VPC has no IPv6 egress: every IPv6 address fails with Errno 99 (EADDRNOTAVAIL), and
    http.client raises the LAST address's error — so a site whose IPv4 addresses failed for a real reason (timeout,
    refusal) reported only the meaningless Errno 99 (live 2026-11-11, ubuntu_usn). Resolve to IPv4 when the host has
    it; a host with only AAAA records keeps them (the error then says so)."""
    def gai(host, port, family=0, type=0, proto=0, flags=0):
        res = real(host, port, family, type, proto, flags)
        v4 = [r for r in res if r[0] == socket.AF_INET]
        return v4 or res
    return gai


if os.environ.get("AWS_LAMBDA_FUNCTION_NAME") and not getattr(socket.getaddrinfo, "_radar_v4", False):
    socket.getaddrinfo = _ipv4_first_getaddrinfo(socket.getaddrinfo)
    socket.getaddrinfo._radar_v4 = True     # type: ignore[attr-defined]  # once per container (module reloads in tests)


class FetchError(Exception):
    """Machine code + human message + actual value (degradation-and-guards §5)."""

    def __init__(self, code: str, message: str, status: int | None = None, url: str = "") -> None:
        super().__init__(f"{code}: {message} (status={status}, url={url[:120]})")
        # reason = what the server / the stack said, without the URL (a rule that reads the text must not match the URL)
        self.code, self.status, self.url, self.reason = code, status, url, message
        self.retry_after_s: float | None = None     # a 429 / 503's Retry-After, in seconds (R2.5)


@dataclass
class Response:
    status: int
    body: str
    etag: str | None = None
    last_modified: str | None = None
    via: str | None = None          # the relay Region that served it (relay_get); None = fetched directly


def _on_allowlist(url: str, hosts: frozenset[str]) -> bool:
    """https and a host named exactly (no suffix match: raw.githubusercontent.com.evil.io is another host)."""
    p = urllib.parse.urlsplit(url)
    return p.scheme.lower() == "https" and (p.hostname or "").lower() in hosts


class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to https on the same allowlist (urllib's default follows http, https and ftp anywhere)."""

    def __init__(self, hosts: frozenset[str]) -> None:
        self.hosts = hosts

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any,
                         newurl: str) -> urllib.request.Request | None:
        if not _on_allowlist(newurl, self.hosts):
            raise FetchError("redirect_refused", f"redirect to {newurl[:120]} is off the allowlist {sorted(self.hosts)}",
                             code, req.full_url)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_INTERNAL_SUFFIXES = (".localhost", ".internal", ".local", ".localdomain")


# NAT64 (RFC 6052): Python counts 64:ff9b::/96 as global, yet on a NAT64 network 64:ff9b::a9fe:a9fe IS
# 169.254.169.254 (security review, 2026-11). Treated as internal, like the ranges ipaddress already knows.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def has_control(s: str) -> bool:
    """A space, CR / LF or any other control character: http.client refuses such a URL only at send time (InvalidURL),
    so every place that accepts a target checks it first (security review, 2026-11)."""
    return any(ord(c) <= 0x20 or 0x7F <= ord(c) <= 0x9F for c in s)


def _internal_host(host: str, *, unresolvable_is_internal: bool = False) -> bool:
    """A host a redirect must never reach from a collector: loopback (the Lambda runtime API is 127.0.0.1:9001),
    link-local (169.254.169.254 metadata), private / reserved ranges, NAT64, and the names that mean "this network".
    A name is resolved too, so `x.nip.io`-style names that map to 10.0.0.1 are caught; the open that follows resolves
    again (a rebinding race remains — the allowlist path is the strict one, for URLs taken from feed content).
    `unresolvable_is_internal`: the webhook path fails closed on a DNS error — a check that could not run is not a pass
    (degradation §1); the collector keeps False because its open fails with the real DNS error anyway."""
    h = host.strip("[]").lower().rstrip(".")
    if not h or h == "localhost" or h.endswith(_INTERNAL_SUFFIXES):
        return True
    def bad(a: str) -> bool:
        ip = ipaddress.ip_address(a.split("%")[0])
        return not ip.is_global or ip.is_multicast or (ip.version == 6 and ip in _NAT64)
    try:
        return bad(h)
    except ValueError:
        pass                                # a name, not an address literal
    try:
        return any(bad(r[4][0]) for r in socket.getaddrinfo(h, None))
    except (socket.gaierror, UnicodeError):
        return unresolvable_is_internal


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """The default for every fetch without an allowlist (roadmap R2.8). urllib follows any redirect: https → http
    (a downgrade a network attacker can then rewrite), and into the account's own network. Refused here, as a
    FetchError the source health ledger shows by name."""

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any,
                         newurl: str) -> urllib.request.Request | None:
        old, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        scheme = new.scheme.lower()
        why: str | None = None
        if scheme not in ("http", "https"):
            why = "non-http scheme"
        elif old.scheme.lower() == "https" and scheme == "http":
            why = "https → http downgrade"
        elif _internal_host(new.hostname or ""):
            why = "internal address"
        if why is not None:
            raise FetchError("redirect_refused", f"redirect to {newurl[:120]} refused: {why}", code, req.full_url)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# R2.5 per-source time budget. Socket timeouts bound one call, not a source: a direct read timeout (25 s) followed by
# the firecrawl fallback (60 s) held one batch thread 86 s (live 2026-11-13, ex_bit2me), and a source with follow-up
# fetches (60 CVE records) makes up to 60 calls. A contextvar, not a parameter: every call site in between keeps its
# signature, and a thread that never entered a budget (scripts, tests, the X profile pool) has none.
_DEADLINE: contextvars.ContextVar[float | None] = contextvars.ContextVar("radar_source_deadline", default=None)


@contextmanager
def source_budget(seconds: float) -> Iterator[None]:
    """Every urlopen inside shares `seconds` of wall time: each call's timeout is clamped to what is left, and a call
    with less than Limits.SOURCE_BUDGET_MIN_CALL_S left is refused as FetchError("source_budget")."""
    tok = _DEADLINE.set(time.monotonic() + seconds)
    try:
        yield
    finally:
        _DEADLINE.reset(tok)


def budget_spent(e: Exception) -> bool:
    """The source ran out of time — not this item's fault: a follow-up loop defers it without counting a miss."""
    return isinstance(e, FetchError) and e.code == "source_budget"


def _budget_left() -> float | None:
    d = _DEADLINE.get()
    return None if d is None else d - time.monotonic()


def _clamped(timeout: float, url: str) -> float:
    d = _DEADLINE.get()
    if d is None:
        return timeout
    left = d - time.monotonic()
    if left < Limits.SOURCE_BUDGET_MIN_CALL_S:
        raise FetchError("source_budget", f"the source's {Limits.SOURCE_BUDGET_S} s budget is spent "
                                          f"({max(0.0, left):.1f} s left)", None, url)
    return min(timeout, left)


def urlopen(req: urllib.request.Request | str, timeout: float, allow_hosts: frozenset[str] | None = None,
            connect_timeout: float | None = None) -> Any:
    """THE one place the radar opens a URL (bandit B310 / semgrep dynamic-urllib): http(s) only — a `file:` or custom
    scheme reaching here (a feed URL, a registry typo) is refused as a network error, never opened. Every module and
    script calls this instead of urllib.request.urlopen. `allow_hosts` (a URL taken from feed content) also confines
    every redirect hop to https on those hosts."""
    url = req.full_url if isinstance(req, urllib.request.Request) else req
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme not in ("https", "http"):
        raise urllib.error.URLError(f"refusing {scheme or 'relative'!r} URL (http/https only)")
    redirect = _GuardedRedirect(allow_hosts) if allow_hosts is not None else _SafeRedirect()
    left = _clamped(timeout, url)
    return _open(req, timeout=left, redirect=redirect,
                 connect_timeout=min(connect_timeout, left) if connect_timeout is not None else None)


class _FastConnect:
    """TCP connect + TLS handshake under their own (short) timeout, then the socket gets the caller's timeout for the
    reads. http.client uses one timeout for all three; a black-holed connection then held a whole HTTP_TIMEOUT_S."""
    connect_timeout: float | None = None

    def connect(self) -> None:
        read, short = self.timeout, self.connect_timeout     # type: ignore[attr-defined]
        if short is not None and (read is None or short < read):
            self.timeout = short                             # type: ignore[attr-defined]
        try:
            super().connect()                                # type: ignore[misc]
        finally:
            self.timeout = read                              # type: ignore[attr-defined]
        if self.sock is not None:                            # type: ignore[attr-defined]
            self.sock.settimeout(read)                       # type: ignore[attr-defined]


class _FastHTTPConnection(_FastConnect, http.client.HTTPConnection):
    pass


class _FastHTTPSConnection(_FastConnect, http.client.HTTPSConnection):
    pass


def _conn_class(base: type, connect_timeout: float | None) -> type:
    return type(base.__name__, (base,), {"connect_timeout": connect_timeout})


class _FastHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, connect_timeout: float | None) -> None:
        super().__init__()
        self._cls = _conn_class(_FastHTTPConnection, connect_timeout)

    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(self._cls, req)


class _FastHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, connect_timeout: float | None) -> None:
        super().__init__()
        self._cls = _conn_class(_FastHTTPSConnection, connect_timeout)

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(self._cls, req, context=self._context)    # type: ignore[attr-defined]


def _open(req: urllib.request.Request | str, timeout: float, redirect: urllib.request.HTTPRedirectHandler,
          connect_timeout: float | None = None) -> Any:
    """The socket seam (tests replace this one function). Every open carries a redirect policy — there is no path to
    urllib's follow-anything default. `connect_timeout`: connect + TLS handshake only (_FastConnect)."""
    return urllib.request.build_opener(redirect, _FastHTTPHandler(connect_timeout), _FastHTTPSHandler(connect_timeout)).open(  # nosec B310 # nosemgrep — scheme checked in urlopen
        req, timeout=timeout)


def _gunzip(raw: bytes, status: int, url: str, cap: int | None = None) -> bytes:
    """gzip body → bytes, never more than `cap` (default Limits.HTTP_MAX_BYTES, read at call time) out. Why (docs/research/action/05 §3.7): the cap was applied to
    the compressed body only, so a 20 MB gzip bomb could expand to GBs and OOM the Collect Lambda — failing every source
    of its batch. Every member is read, as gzip.decompress did. A member cut before its end-of-stream marker (a dropped
    connection) or corrupt data fails the fetch, as gzip.decompress did (EOFError / BadGzipFile): returning the partial
    output would hand a partial feed over as if the run had succeeded."""
    cap = cap or Limits.HTTP_MAX_BYTES
    out, rest = bytearray(), raw
    while rest:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            out += d.decompress(rest, cap + 1 - len(out))
        except zlib.error as e:
            raise FetchError("bad_gzip", f"corrupt gzip body: {e}", status, url) from e
        if len(out) > cap or d.unconsumed_tail:
            raise FetchError("too_large", f"gzip body expands past {cap} bytes", status, url)
        if not d.eof:
            raise FetchError("bad_gzip", f"gzip body truncated after {len(raw)} bytes in, {len(out)} out", status, url)
        rest = d.unused_data.lstrip(b"\0")     # next member; zero padding between members is allowed (gzip.decompress)
    return bytes(out)


def _open_retrying(req: urllib.request.Request, allow_hosts: frozenset[str] | None,
                   retry_connect_timeout: float | None = None) -> Any:
    """1st attempt: connect + TLS within HTTP_CONNECT_TIMEOUT_S. A connect-phase network failure (a socket error under
    URLError: connect, handshake, the status line) is tried once more on a fresh connection with the full timeouts —
    12-01 probe: a stalled connect never recovers, the next one usually answers at once. An HTTP status (HTTPError), a
    refused redirect (FetchError), a refused scheme and a body read are never retried here. `retry_connect_timeout`:
    the 2nd try's connect + TLS timeout (None = the full one) — a relay passes the short one: in a chain of Regions,
    handing over fast beats waiting (12-01 probe: 311 of 318 successes came within 2 short attempts)."""
    t0 = time.monotonic()
    try:
        return urlopen(req, timeout=Limits.HTTP_TIMEOUT_S, allow_hosts=allow_hosts,
                       connect_timeout=Limits.HTTP_CONNECT_TIMEOUT_S)
    except urllib.error.HTTPError:
        raise
    except urllib.error.URLError as first:
        left = _budget_left()
        in_connect = time.monotonic() - t0 <= Limits.HTTP_CONNECT_WINDOW_S   # later = the host answered, just slowly
        if not isinstance(first.reason, OSError) or not in_connect or (
                left is not None and left < Limits.SOURCE_BUDGET_MIN_CALL_S):
            raise
        return urlopen(req, timeout=Limits.HTTP_TIMEOUT_S, allow_hosts=allow_hosts,   # 2nd try: fresh connection
                       connect_timeout=retry_connect_timeout)


def http_get(url: str, headers: dict[str, str] | None = None, etag: str | None = None,
             last_modified: str | None = None, allow_hosts: frozenset[str] | None = None,
             post_json: str | None = None, retry_connect_timeout: float | None = None,
             max_bytes: int | None = None) -> Response:
    """`allow_hosts`: the URL came from feed content (collect.FOLLOWUP_HOSTS) — https on those hosts only, redirects
    included; anything else is refused before a request is made. `post_json`: the registry's body for an API that
    answers only to POST (registry.Source.post_json) — no conditional headers then (a POST is not cacheable).
    `max_bytes`: the body cap, compressed and expanded (default Limits.HTTP_MAX_BYTES; one caller raises it:
    Limits.CVE_DELTALOG_MAX_BYTES)."""
    max_bytes = max_bytes or Limits.HTTP_MAX_BYTES
    if allow_hosts is not None and not _on_allowlist(url, allow_hosts):
        raise FetchError("host_not_allowed", f"follow-up URL is off the allowlist {sorted(allow_hosts)}", None, url)
    h = {"User-Agent": UA, "Accept-Encoding": "gzip", **(headers or {})}
    if post_json is not None:
        h.update({"Content-Type": "application/json", "Accept": "application/json"})
    else:
        if etag:
            h["If-None-Match"] = etag
        if last_modified:
            h["If-Modified-Since"] = last_modified
    req = urllib.request.Request(url, headers=h, data=post_json.encode() if post_json is not None else None,  # noqa: S310 — fetch.urlopen refuses non-http(s) schemes
                                 method="POST" if post_json is not None else "GET")
    try:
        with _open_retrying(req, allow_hosts, retry_connect_timeout) as r:
            raw = r.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise FetchError("too_large", f"body exceeds {max_bytes} bytes", r.status, url)
            if r.headers.get("Content-Encoding") == "gzip":
                raw = _gunzip(raw, r.status, url, max_bytes)
            charset = r.headers.get_content_charset() or "utf-8"
            return Response(r.status, raw.decode(charset, "replace"), r.headers.get("ETag"), r.headers.get("Last-Modified"))
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return Response(304, "", etag, last_modified)
        err = FetchError("http_error", e.reason or "HTTP error", e.code, url)
        err.retry_after_s = retry_after(e.headers.get("Retry-After") if e.headers else None, time.time())
        raise err from e
    except (urllib.error.URLError, TimeoutError) as e:
        raise FetchError("network_error", str(getattr(e, "reason", e)), None, url) from e


def retry_after(value: str | None, now_s: float) -> float | None:
    """Retry-After as seconds from now: delta-seconds or an HTTP date (RFC 9110 §10.2.3); unparsable ⇒ None."""
    if not value:
        return None
    v = value.strip()
    if v.isdigit():
        return float(v)
    try:
        from email.utils import parsedate_to_datetime
        return max(0.0, parsedate_to_datetime(v).timestamp() - now_s)
    except (TypeError, ValueError):
        return None


@lru_cache(maxsize=1)
def secrets() -> dict[str, Any]:
    """Lambda: JSON secret at $SECRET_ARN. Local: env vars. Missing values surface as errors at use time."""
    arn = os.environ.get("SECRET_ARN")
    if arn:
        import boto3  # Lambda runtime provides boto3; keep import off the local hot path
        return json.loads(boto3.client("secretsmanager").get_secret_value(SecretId=arn)["SecretString"])
    return {"X_API_KEY": os.environ.get("X_API_KEY", "")}


# A relay answer that says "this Region could not reach the site" — the next relay may. Anything else (the site answered
# with an HTTP error, the relay refused the host, the body is too large) would be the same from every Region: stop.
_RELAY_NEXT = frozenset({"network_error", "source_budget", "relay_timeout", "relay_error"})


def relay_get(url: str) -> Response:
    """A feed fetched through the egress relays — Lambdas in other AWS Regions (env EGRESS_RELAY_ARNS, comma-separated,
    in the order to try; infra/relay_names.py), invoked through IAM, for sites the radar's own egress cannot reach.
    Replaces the scraping service (Neo 2026-11-30: AWS only). Each relay fetches only hosts of registered sources
    (radar.relay). A relay that could not reach the site hands over to the next one, all inside the source's budget:
    the invoke's read timeout and the relay's own fetch budget are both cut to what is left."""
    arns = [a for a in os.environ.get("EGRESS_RELAY_ARNS", "").split(",") if a.strip()]
    if not arns:
        raise FetchError("no_relay", "EGRESS_RELAY_ARNS not configured", None, url)
    last: FetchError | None = None
    for i, arn in enumerate(arns):
        left = _budget_left()
        # every Region still to try keeps a turn, but never one too short to succeed (then the later ones get less)
        share = None if left is None else max(left / (len(arns) - i), min(left, Limits.RELAY_MIN_SHARE_S))
        try:
            return _relay_invoke(arn.strip(), url, share)
        except FetchError as e:
            last = e
            if e.code not in _RELAY_NEXT:
                raise
            left = _budget_left()
            if left is not None and left < Limits.SOURCE_BUDGET_MIN_CALL_S:
                raise
    raise last or FetchError("no_relay", "no relay was tried", None, url)   # arns is non-empty: `last` is set here


def _relay_invoke(arn: str, url: str, share: float | None = None) -> Response:
    import base64

    import boto3  # Lambda runtime provides boto3; keep the import off the local hot path
    from botocore.config import Config
    region = arn.split(":")[3]
    # inside the source's time budget like any direct fetch (source_budget: a direct timeout and its fallback share it)
    timeout = _clamped(Limits.RELAY_TIMEOUT_S if share is None else min(Limits.RELAY_TIMEOUT_S, share), url)
    # connect + read together stay inside the slice (12-02 test stage: connect on top of read let three failing relays
    # take 80.8 s of a 60 s budget)
    connect = min(Limits.RELAY_INVOKE_CONNECT_S, timeout / 4)
    cfg = Config(connect_timeout=connect, read_timeout=max(1.0, timeout - connect), retries={"max_attempts": 1})
    budget_s = max(0.0, timeout - connect - Limits.RELAY_ANSWER_MARGIN_S)   # the relay's fetch ends before our read timeout
    try:
        r = boto3.client("lambda", region_name=region, config=cfg).invoke(
            FunctionName=arn, Payload=json.dumps({"url": url, "budget_s": round(budget_s, 1)}).encode())
        out = json.loads(r["Payload"].read() or b"{}")
    except Exception as e:
        raise FetchError("relay_error", f"relay {region} invoke failed: {type(e).__name__}", None, url) from e
    if r.get("FunctionError") or out.get("error"):
        raise FetchError(str(out.get("error") or "relay_error"),
                         f"relay {region}: " + str(out.get("message") or r.get("FunctionError"))[:200], out.get("status"), url)
    return Response(int(out.get("status") or 200), base64.b64decode(out.get("body_b64") or "").decode("utf-8", "replace"),
                    via=region)


def twitterapi_unavailable(e: FetchError) -> bool:
    """the X data source has no key / no credit / no quota left (429 after the retries): the X source pauses and says so
    (collect._x_paused) — there is no paid scraping fallback (removed 2026-11-30). Other failures are reported as usual."""
    return e.code == "no_credentials" or e.status in (401, 402, 429)


def twitterapi_search(handles: tuple[str, ...], cadence_min: int, max_pages: int = 2,
                      since_minutes: float | None = None) -> str:
    """One OR-query over all handles. Window = 2× cadence, or back to the last successful run when that is longer
    (R2.4, audit 01 #6: after a failed run the next window did not reach back, and the gap was lost silently), capped
    at Limits.X_WINDOW_MAX_H. Overlap is deduped by item id. Returns a body shaped like a single advanced_search page
    (tweets merged across pages) plus "truncated": true when the page limit ended the search with pages left."""
    key = secrets().get("X_API_KEY")
    if not key:
        raise FetchError("no_credentials", "X_API_KEY not configured")
    if not os.environ.get("X_SEARCH_URL"):
        raise FetchError("no_endpoint", "X_SEARCH_URL not configured (bring an X data source you are licensed to use)")
    minutes = max(2 * cadence_min, (since_minutes or 0) + cadence_min)
    hours = max(1, min(Limits.X_WINDOW_MAX_H, math.ceil(minutes / 60)))
    q = "(" + " OR ".join(f"from:{h}" for h in handles) + f") within_time:{hours}h"
    tweets: list[dict[str, Any]] = []
    cursor, truncated = "", False
    for page in range(max_pages):
        url = os.environ["X_SEARCH_URL"] + "?" + urllib.parse.urlencode(
            {"query": q, "queryType": "Latest", "cursor": cursor})
        d = json.loads(_twitterapi_get(url, key))
        tweets += d.get("tweets") or []
        if not d.get("has_next_page") or not d.get("next_cursor"):
            break
        if page == max_pages - 1:
            truncated = True                 # pages left: the oldest part of the window was not read
            break
        cursor = d["next_cursor"]
        time.sleep(Limits.TWITTERAPI_MIN_INTERVAL_S)  # stay under the per-key request rate between pages
    return json.dumps({"tweets": tweets, **({"truncated": True} if truncated else {})})


def _x_hosts(url: str) -> frozenset[str]:
    """The host of the operator's own X_SEARCH_URL, https only: the keyed request never goes anywhere else."""
    p = urllib.parse.urlsplit(url)
    if p.scheme != "https" or not p.hostname:
        raise FetchError("bad_endpoint", "X_SEARCH_URL must be an https URL", url=url)
    return frozenset({p.hostname})


def _twitterapi_get(url: str, key: str) -> str:
    for attempt in range(Limits.TWITTERAPI_RETRIES + 1):
        try:
            # the key goes to the X data source host only: a redirect is followed nowhere else (security review, 2026-11)
            return http_get(url, {"x-api-key": key}, allow_hosts=_x_hosts(url)).body
        except FetchError as e:
            if e.status != 429 or attempt == Limits.TWITTERAPI_RETRIES:
                raise
            time.sleep(Limits.TWITTERAPI_MIN_INTERVAL_S * (attempt + 1))  # documented: wait briefly, retry
    raise AssertionError("unreachable")
