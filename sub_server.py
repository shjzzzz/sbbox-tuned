#!/usr/bin/env python3
"""High-performance, bounded-concurrency subscription server for sbbox."""
import base64
import json
import os
import re
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 50934
WEB_DIR = sys.argv[2] if len(sys.argv) > 2 else "/root/sbbox/websub"
SB_HOME = os.path.dirname(WEB_DIR.rstrip("/"))
TLS_CERT = sys.argv[3] if len(sys.argv) > 3 else ""
TLS_KEY = sys.argv[4] if len(sys.argv) > 4 else ""

WEB_DIR_REAL = os.path.realpath(WEB_DIR)
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

# Rate limiter: O(1) hot path, monotonic clock, bounded memory
MAX_FAILURES_WINDOW = 60.0
MAX_FAILURES_ALLOWED = 10
MAX_TRACKED_IPS = 4096
PRUNE_INTERVAL = 10.0
MAX_CONCURRENT_CONNS = 64
TLS_RELOAD_CHECK_INTERVAL = 5.0

FORMAT_SUFFIXES = (
    "/clash", "/singbox", "/sb", "/json",
    "/b64", "/v2rayn", "/v2ray", "/shadowrocket", "/nowhere",
)
CLASH_UA_KEYWORDS = ("clash", "mihomo", "stash", "meta", "subconverter", "verge", "flclash")
SINGBOX_UA_KEYWORDS = ("sing-box", "sbox", "nekoray")
PLATFORM_HINTS = (
    ("android", "android"), ("sfa", "android"),
    ("iphone", "ios"), ("ios", "ios"), ("sfi", "ios"),
    ("darwin", "macos"), ("macos", "macos"), ("sfm", "macos"), ("mac", "macos"),
    ("windows", "windows"), ("win", "windows"),
    ("linux", "linux"),
)

NO_CACHE_HEADERS = (
    ("Cache-Control", "no-store, no-cache, must-revalidate"),
    ("Pragma", "no-cache"),
    ("Expires", "0"),
)


class _RateLimiter:
    __slots__ = ("_lock", "_attempts", "_last_prune")

    def __init__(self):
        self._lock = threading.Lock()
        self._attempts = {}
        self._last_prune = time.monotonic()

    def is_limited(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if now - self._last_prune >= PRUNE_INTERVAL:
                cutoff = now - MAX_FAILURES_WINDOW
                stale = [k for k, v in self._attempts.items() if not v or v[-1] <= cutoff]
                for k in stale:
                    del self._attempts[k]
                self._last_prune = now
            ts = self._attempts.get(ip)
            if not ts:
                return False
            cutoff = now - MAX_FAILURES_WINDOW
            fresh = [t for t in ts if t > cutoff]
            if not fresh:
                self._attempts.pop(ip, None)
                return False
            self._attempts[ip] = fresh
            return len(fresh) >= MAX_FAILURES_ALLOWED

    def record_failure(self, ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            if ip not in self._attempts and len(self._attempts) >= MAX_TRACKED_IPS:
                # Evict oldest inserted key (dict preserves insertion order)
                self._attempts.pop(next(iter(self._attempts)), None)
            self._attempts.setdefault(ip, []).append(now)


class _ResponseCache:
    """Thread-safe mtime-keyed cache with 1s stat throttle (zero syscall on hot path)."""
    __slots__ = ("_lock", "_entries")

    def __init__(self):
        self._lock = threading.Lock()
        self._entries = {}

    def get_or_build(self, key, watch_path: str, builder):
        now = time.monotonic()
        with self._lock:
            hit = self._entries.get(key)
            if hit is not None and now - hit[2] < 1.0:
                return hit[1]
        try:
            st = os.stat(watch_path)
            stamp = (st.st_mtime_ns, st.st_size)
        except OSError:
            return None
        with self._lock:
            hit = self._entries.get(key)
            if hit is not None and hit[0] == stamp:
                self._entries[key] = (stamp, hit[1], now)
                return hit[1]
        value = builder(watch_path)
        with self._lock:
            self._entries[key] = (stamp, value, now)
        return value


_limiter = _RateLimiter()
_cache = _ResponseCache()


def resolve_token_file(token_path: str):
    if not SAFE_TOKEN_RE.match(token_path) or token_path.startswith(".") or token_path in ("index.html", "sub_qr.png"):
        return None
    candidate = os.path.realpath(os.path.join(WEB_DIR_REAL, token_path))
    if candidate != WEB_DIR_REAL and not candidate.startswith(WEB_DIR_REAL + os.sep):
        return None
    return candidate if os.path.isfile(candidate) else None


def _insert_query_param(uri: str, param: str) -> str:
    """Insert a query parameter safely BEFORE any #fragment."""
    base, sep, frag = uri.partition("#")
    if "?" in base:
        updated = base.replace("?", f"?{param}&", 1)
    else:
        updated = f"{base}?{param}"
    return f"{updated}{sep}{frag}"


def ensure_node_security(link: str) -> str:
    if link.startswith("anytls://"):
        if "security=" not in link:
            link = _insert_query_param(link, "security=tls")
        if "udp=" not in link:
            link = _insert_query_param(link, "udp=1")
        if "allowInsecure=" not in link:
            link = _insert_query_param(link, "allowInsecure=0&allow_insecure=0")
    elif link.startswith("tuic://"):
        if "version=" not in link:
            link = _insert_query_param(link, "version=5")
    return link


def _render_singbox_client(path: str, plat: str) -> bytes:
    with open(path, "rb") as f:
        raw = f.read()
    try:
        cfg = json.loads(raw)
    except Exception:
        return raw
    for ib in cfg.get("inbounds", []):
        if ib.get("type") != "tun":
            continue
        ib["mtu"] = 1500
        if plat:
            ib["stack"] = "mixed"
            if plat == "windows":
                ib["strict_route"] = True
            elif plat == "linux":
                ib["strict_route"] = True
                ib["auto_redirect"] = True
            else:
                ib["strict_route"] = False
                ib.pop("auto_redirect", None)
    return json.dumps(cfg, indent=4, ensure_ascii=False).encode("utf-8")


def _load_links(source_path: str, is_b64_source: bool):
    if is_b64_source:
        with open(source_path, "rb") as f:
            b64 = f.read().strip()
        try:
            text = base64.b64decode(b64).decode("utf-8", errors="ignore")
        except Exception:
            return []
    else:
        with open(source_path, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]


def _render_b64_sub(source_path: str, is_b64_source: bool, is_nowhere: bool, is_sr: bool, no_anytls: bool) -> bytes:
    links = _load_links(source_path, is_b64_source)
    if is_nowhere:
        links = [l for l in links if l.startswith("nowhere://")]
    links = [ensure_node_security(l) for l in links]
    if is_sr:
        if no_anytls:
            links = [l for l in links if not l.startswith("anytls://")]
        links = [
            ("http3://" + l[len("naive+quic://"):]) if l.startswith("naive+quic://")
            else ("http2://" + l[len("naive+https://"):]) if l.startswith("naive+https://")
            else l
            for l in links
        ]
    if not links:
        return b""
    return base64.b64encode("\n".join(links).encode("utf-8"))


def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _qflag(params: dict, key: str, expected: str = "1") -> bool:
    return expected in params.get(key, ())


class SubHandler(BaseHTTPRequestHandler):
    timeout = 10

    def version_string(self):
        return "nginx"

    def log_request(self, code="-", size="-"):
        pass

    def log_message(self, format, *args):
        msg = re.sub(r"[^\x20-\x7e]", "?", format % args)
        msg = re.sub(r"/[A-Za-z0-9._-]{16,}", "/<redacted>", msg)
        sys.stderr.write("sbbox-sub: " + msg[:200] + "\n")

    def send_error(self, code, message=None, explain=None):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_bytes(self, content: bytes, content_type: str, extra_headers=(), head_only: bool = False):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        for k, v in NO_CACHE_HEADERS:
            self.send_header(k, v)
        for k, v in extra_headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        if not head_only and content:
            self.wfile.write(content)

    def do_HEAD(self):
        self._handle(head_only=True)

    def do_GET(self):
        self._handle(head_only=False)

    def _handle(self, head_only: bool):
        client_ip = self.client_address[0]
        if _limiter.is_limited(client_ip):
            self.send_error(429)
            return

        parsed = urlsplit(self.path)
        token_path = unquote(parsed.path).lstrip("/")
        if token_path in ("", "index.html"):
            self.send_error(404)
            return

        if token_path.endswith("/qr") and resolve_token_file(token_path[:-3]):
            qr_file = os.path.join(WEB_DIR_REAL, "sub_qr.png")
            if not os.path.isfile(qr_file):
                qr_file = os.path.join(SB_HOME, "sub_qr.png")
            content = _cache.get_or_build(("qr", qr_file), qr_file, _read_bytes)
            if content is not None:
                self._send_bytes(content, "image/png", head_only=head_only)
                return

        force_format = ""
        for suffix in FORMAT_SUFFIXES:
            if token_path.endswith(suffix):
                force_format = suffix[1:]
                token_path = token_path[:-len(suffix)]
                break

        token_file = resolve_token_file(token_path)
        if token_file is None:
            _limiter.record_failure(client_ip)
            self.send_error(404)
            return

        ua = self.headers.get("User-Agent", "").lower()
        params = parse_qs(parsed.query.lower(), keep_blank_values=False)
        fmt_param = params.get("format", ("",))[0]

        is_b64 = (
            force_format in ("b64", "v2rayn", "v2ray")
            or fmt_param == "b64"
            or _qflag(params, "b64")
            or _qflag(params, "v2rayn")
            or _qflag(params, "v2ray")
        )
        is_clash = not is_b64 and (
            force_format == "clash"
            or fmt_param == "clash"
            or _qflag(params, "clash")
            or any(k in ua for k in CLASH_UA_KEYWORDS)
        )
        is_singbox = not is_b64 and not is_clash and (
            force_format in ("singbox", "sb", "json")
            or fmt_param in ("singbox", "json")
            or _qflag(params, "singbox")
            or _qflag(params, "sb")
            or any(k in ua for k in SINGBOX_UA_KEYWORDS)
        )

        if is_clash:
            clash_file = os.path.join(SB_HOME, "clmi.yaml")
            content = _cache.get_or_build(("clash", clash_file), clash_file, _read_bytes)
            if content is not None:
                self._send_bytes(
                    content,
                    "text/yaml; charset=utf-8",
                    extra_headers=(
                        ("profile-update-interval", "24"),
                        ("content-disposition", 'attachment; filename="sbbox_clash.yaml"'),
                    ),
                    head_only=head_only,
                )
                return

        if is_singbox:
            sb_file = os.path.join(SB_HOME, "sbox_client.json")
            hint = params.get("os", ("",))[0] or ua
            plat = ""
            for key, name in PLATFORM_HINTS:
                if key in hint:
                    plat = name
                    break
            content = _cache.get_or_build(
                ("singbox", sb_file, plat),
                sb_file,
                lambda p, _plat=plat: _render_singbox_client(p, _plat),
            )
            if content is not None:
                self._send_bytes(
                    content,
                    "application/json; charset=utf-8",
                    extra_headers=(("content-disposition", 'attachment; filename="sbox_client.json"'),),
                    head_only=head_only,
                )
                return

        is_nowhere = force_format == "nowhere" or fmt_param == "nowhere" or _qflag(params, "nowhere")
        is_sr = (
            "shadowrocket" in ua
            or force_format == "shadowrocket"
            or fmt_param == "shadowrocket"
            or _qflag(params, "shadowrocket")
        )
        no_anytls = _qflag(params, "noanytls")

        nodes_txt = os.path.join(SB_HOME, "nodes.txt")
        if os.path.isfile(nodes_txt):
            src_path, is_b64_src = nodes_txt, False
        else:
            src_path, is_b64_src = token_file, True

        cache_key = ("sub", src_path, is_b64_src, is_nowhere, is_sr, no_anytls)
        body = _cache.get_or_build(
            cache_key,
            src_path,
            lambda p: _render_b64_sub(p, is_b64_src, is_nowhere, is_sr, no_anytls),
        )
        if not body:
            fallback = _cache.get_or_build(("raw", token_file), token_file, _read_bytes) or b""
            self._send_bytes(fallback, "text/plain; charset=utf-8", head_only=head_only)
            return

        self._send_bytes(
            body,
            "text/plain; charset=utf-8",
            extra_headers=(("Subscription-Userinfo", "upload=0; download=0; total=0"),),
            head_only=head_only,
        )


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, server_address, RequestHandlerClass):
        self._conn_sem = threading.BoundedSemaphore(MAX_CONCURRENT_CONNS)
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request, client_address):
        if not self._conn_sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


class TLSServer(BoundedThreadingHTTPServer):
    """Thread-safe atomic TLS context hot-reload with SNI validation."""

    def __init__(self, server_address, RequestHandlerClass):
        self._tls_lock = threading.Lock()
        self._ctx = None
        self._stamp = None
        self._last_check = 0.0
        self._build_context_locked(strict=True)
        super().__init__(server_address, RequestHandlerClass)

    def _build_context_locked(self, strict: bool = False):
        stamp = (os.stat(TLS_CERT).st_mtime_ns, os.stat(TLS_KEY).st_mtime_ns)
        if self._ctx is not None and stamp == self._stamp:
            return self._ctx
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(TLS_CERT, TLS_KEY)

            valid_domains = set()
            ym_file = os.path.join(SB_HOME, "ym")
            if os.path.isfile(ym_file):
                try:
                    with open(ym_file, "r", encoding="utf-8") as yf:
                        d = yf.read().strip().lower()
                        if d:
                            valid_domains.add(d)
                except OSError:
                    pass
            try:
                cert_dict = ssl._ssl._test_decode_cert(TLS_CERT)
                for k, v in cert_dict.get("subjectAltName", ()):
                    if k == "DNS":
                        valid_domains.add(v.lower())
                for sub in cert_dict.get("subject", ()):
                    for k, v in sub:
                        if k == "commonName":
                            valid_domains.add(v.lower())
            except Exception:
                pass

            def _sni_callback(sock, req_sni, cb_ctx):
                if not req_sni:
                    return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
                if valid_domains and req_sni.lower() not in valid_domains:
                    return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
                return None

            ctx.sni_callback = _sni_callback
            self._ctx, self._stamp = ctx, stamp
        except Exception:
            if strict or self._ctx is None:
                raise
            # Keep previous valid context if cert/key are mid-renewal
        return self._ctx

    def _get_context(self):
        now = time.monotonic()
        if self._ctx is not None and now - self._last_check < TLS_RELOAD_CHECK_INTERVAL:
            return self._ctx
        with self._tls_lock:
            if self._ctx is not None and now - self._last_check < TLS_RELOAD_CHECK_INTERVAL:
                return self._ctx
            self._last_check = now
            return self._build_context_locked(strict=False)

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(10)
            request = self._get_context().wrap_socket(request, server_side=True)
        except Exception:
            self.shutdown_request(request)
            self._conn_sem.release()
            return
        try:
            ThreadingHTTPServer.process_request_thread(self, request, client_address)
        finally:
            self._conn_sem.release()


def run():
    if TLS_CERT and TLS_KEY:
        httpd = TLSServer(("0.0.0.0", PORT), SubHandler)
    else:
        httpd = BoundedThreadingHTTPServer(("0.0.0.0", PORT), SubHandler)
    httpd.serve_forever()


if __name__ == "__main__":
    run()
