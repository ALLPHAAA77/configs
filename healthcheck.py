"""Real health test: run Xray-core and fetch a 204 page THROUGH each proxy.

Many configs share one Xray process (one local SOCKS port per config), so
thousands of configs can be tested in a few minutes. A config is "healthy"
only if it succeeds in ALL rounds. Result is sorted by median latency.
"""
import json, os, re, shutil, socket, statistics, subprocess, tempfile, time
import urllib.parse as up
from concurrent.futures import ThreadPoolExecutor

XRAY = os.getenv("XRAY_BIN") or shutil.which("xray")
ROUNDS = int(os.getenv("TEST_ROUNDS", "2"))
TIMEOUT = float(os.getenv("TEST_TIMEOUT", "6"))
BATCH = int(os.getenv("TEST_BATCH", "150"))
BASE_PORT = int(os.getenv("TEST_BASE_PORT", "20000"))
BUDGET = float(os.getenv("TEST_BUDGET", "1800"))     # seconds
MAX_TEST = int(os.getenv("TEST_MAX", "5000"))
T_HOST = os.getenv("TEST_HOST", "cp.cloudflare.com")
T_PORT = int(os.getenv("TEST_PORT", "80"))
T_PATH = os.getenv("TEST_PATH", "/generate_204")
DEBUG_PROBE = os.getenv("DEBUG_PROBE", "0") == "1"   # extra logging on probe failures
DEBUG_CONFIG = os.getenv("DEBUG_CONFIG", "0") == "1" # log first outbound config


def log(*a):
    print(*a, flush=True)


def _q(query):
    return {k: v[0] for k, v in up.parse_qs(query or "", keep_blank_values=True).items()}


def _flag(p, *names):
    return any(p.get(n) in ("1", "true", "True") for n in names)


def _stream(proto, p, host):
    net = p.get("type", "tcp") or "tcp"
    sec = p.get("security", "tls" if proto == "trojan" else "none") or "none"
    if net in ("kcp", "quic", "h2", "http", "mkcp"):
        return None
    if net == "tcp" and p.get("headerType", "none") not in ("none", ""):
        return None
    s = {"network": net, "security": sec}
    if sec == "tls":
        t = {"serverName": p.get("sni") or p.get("host") or host,
             "allowInsecure": _flag(p, "allowInsecure", "insecure")}
        if p.get("fp"):
            t["fingerprint"] = p["fp"]
        if p.get("alpn"):
            t["alpn"] = p["alpn"].split(",")
        s["tlsSettings"] = t
    elif sec == "reality":
        if not p.get("pbk"):
            return None
        s["realitySettings"] = {"serverName": p.get("sni", ""), "fingerprint": p.get("fp") or "chrome",
                                "publicKey": p["pbk"], "shortId": p.get("sid", ""),
                                "spiderX": p.get("spx", "")}
    elif sec != "none":
        return None
    path, hh = p.get("path", "/") or "/", p.get("host", "")
    if net == "ws":
        s["wsSettings"] = {"path": path, "headers": {"Host": hh} if hh else {}}
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": p.get("serviceName", ""), "multiMode": p.get("mode") == "multi"}
    elif net == "httpupgrade":
        s["httpupgradeSettings"] = {"path": path, "host": hh}
    elif net in ("xhttp", "splithttp"):
        s["network"] = "xhttp"
        s["xhttpSettings"] = {"path": path, "host": hh, "mode": p.get("mode", "auto")}
    elif net != "tcp":
        return None
    return s


def build_outbound(it, tag):
    p, proto, host, port = _q(it.get("query")), it["proto"], it["host"], it["port"]
    ui = it["userinfo"]
    if proto == "ss":
        if "plugin" in p or ":" not in ui:
            return None
        method, _, pw = ui.partition(":")
        return {"tag": tag, "protocol": "shadowsocks", "settings": {"servers": [
            {"address": host, "port": port, "method": method, "password": pw}]}}
    st = _stream(proto, p, host)
    if not st:
        return None
    ui = up.unquote(ui)
    if proto == "vless":
        user = {"id": ui, "encryption": p.get("encryption") or "none"}
        if p.get("flow"):
            user["flow"] = p["flow"]
        return {"tag": tag, "protocol": "vless", "streamSettings": st,
                "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]}}
    if proto == "trojan":
        return {"tag": tag, "protocol": "trojan", "streamSettings": st,
                "settings": {"servers": [{"address": host, "port": port, "password": ui}]}}
    return None


def _recvn(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise OSError("closed")
        buf += c
    return buf


def probe(port):
    """Latency in ms of one request through the SOCKS port, or None."""
    t0 = time.time()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT) as s:
            s.settimeout(TIMEOUT)

            # SOCKS5 greeting
            s.sendall(b"\x05\x01\x00")
            greet = _recvn(s, 2)
            if greet != b"\x05\x00":
                if DEBUG_PROBE:
                    log(f"    p{port}: bad greeting {greet!r}")
                return None

            # SOCKS5 CONNECT (domain)
            h = T_HOST.encode()
            if len(h) > 255:
                return None
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + T_PORT.to_bytes(2, "big"))

            head = _recvn(s, 4)
            if head[0] != 5 or head[1] != 0:
                if DEBUG_PROBE:
                    log(f"    p{port}: CONNECT rep={head[1] if len(head) > 1 else '?'} raw={head!r}")
                return None

            # Read SOCKS5 bound address
            if head[3] == 1:
                _recvn(s, 4 + 2)
            elif head[3] == 4:
                _recvn(s, 16 + 2)
            elif head[3] == 3:
                length = _recvn(s, 1)[0]
                _recvn(s, length + 2)
            else:
                if DEBUG_PROBE:
                    log(f"    p{port}: bad ATYP {head[3]}")
                return None

            # Send a valid HTTP request
            request = (
                f"GET {T_PATH} HTTP/1.1\r\n"
                f"Host: {T_HOST}\r\n"
                "User-Agent: v2ray-healthcheck/1.0\r\n"
                "Connection: close\r\n"
                "\r\n"
            )
            s.sendall(request.encode("ascii"))

            with s.makefile("rb") as response:
                status_line = response.readline(4096).strip()

            match = re.match(rb"^HTTP/1\.[01] ([0-9]{3})(?:\s|$)", status_line)
            if not match:
                if DEBUG_PROBE:
                    log(f"    p{port}: bad status line {status_line[:80]!r}")
                return None

            status = int(match.group(1))
            if status not in (200, 204):
                if DEBUG_PROBE:
                    log(f"    p{port}: HTTP {status}")
                return None

            return (time.time() - t0) * 1000

    except Exception as e:
        if DEBUG_PROBE:
            log(f"    p{port}: EXC {type(e).__name__}: {e}")
        return None


def _wait_ready(proc, port, limit=10):
    end = time.time() + limit
    while time.time() < end:
        if proc.poll() is not None:
            log(f"    xray EXITED code={proc.returncode}")
            return False
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.2)
    log(f"    xray NOT READY in {limit}s (port {port})")
    return False


def run_batch(batch, deadline):
    """batch: list of (item, outbound). Returns list of (item, [latencies])."""
    if not batch or time.time() > deadline:
        return []

    inb, outs, rules = [], [], []
    for n, (_, ob) in enumerate(batch):
        ob = dict(ob, tag=f"o{n}")
        outs.append(ob)
        inb.append({"tag": f"i{n}", "listen": "127.0.0.1", "port": BASE_PORT + n,
                    "protocol": "socks", "settings": {"auth": "noauth", "udp": False}})
        rules.append({"type": "field", "inboundTag": [f"i{n}"], "outboundTag": f"o{n}"})

    cfg = {"log": {"loglevel": "warning"}, "inbounds": inb,
           "outbounds": outs + [{"tag": "direct", "protocol": "freedom"}],
           "routing": {"domainStrategy": "AsIs", "rules": rules}}

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(cfg, f)
        cfg_path = f.name

    err_path = cfg_path + ".err"
    errf = open(err_path, "w")
    try:
        proc = subprocess.Popen([XRAY, "run", "-c", cfg_path],
                                stdout=subprocess.DEVNULL, stderr=errf)
    finally:
        errf.close()

    try:
        if not _wait_ready(proc, BASE_PORT + len(batch) - 1):
            proc.kill()
            proc.wait()
            err = ""
            try:
                with open(err_path, "rb") as f:
                    err = f.read().decode("utf-8", errors="ignore")[:500]
            except Exception:
                pass
            log(f"    bisect: batch of {len(batch)} failed to start; stderr={err!r}")
            if len(batch) == 1:
                return []
            mid = len(batch) // 2
            return run_batch(batch[:mid], deadline) + run_batch(batch[mid:], deadline)

        alive = list(range(len(batch)))
        lat = {i: [] for i in alive}
        for rnd in range(ROUNDS):
            with ThreadPoolExecutor(max(1, len(alive))) as ex:
                res = list(ex.map(lambda i: probe(BASE_PORT + i), alive))
            nxt = []
            for i, ms in zip(alive, res):
                if ms is not None:
                    lat[i].append(ms)
                    nxt.append(i)
            log(f"    round {rnd + 1}: {len(nxt)}/{len(res)} survived")
            alive = nxt
            if not alive:
                break
        return [(batch[i][0], lat[i]) for i in alive]

    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
        for p in (cfg_path, err_path):
            try:
                os.unlink(p)
            except OSError:
                pass


def run(items):
    if not XRAY or not os.path.exists(XRAY):
        raise SystemExit("REAL_TEST=1 but Xray binary not found (set XRAY_BIN)")

    cand = []
    for it in items:
        ob = build_outbound(it, "x")
        if ob:
            cand.append((it, ob))
    log(f"real test: {len(cand)}/{len(items)} convertible to Xray")

    if DEBUG_CONFIG and cand:
        log("first item: " + json.dumps({k: v for k, v in cand[0][0].items()
                                         if k != "base"}, default=str))
        log("first outbound: " + json.dumps(cand[0][1]))

    cand = cand[:MAX_TEST]
    deadline = time.time() + BUDGET
    healthy = []
    for k in range(0, len(cand), BATCH):
        if time.time() > deadline:
            log("real test: time budget reached, stopping")
            break
        got = run_batch(cand[k:k + BATCH], deadline)
        for it, lat in got:
            it["latency"] = round(statistics.median(lat))
            healthy.append(it)
        log(f"  batch {k // BATCH + 1}: +{len(got)} healthy (total {len(healthy)})")

    healthy.sort(key=lambda x: x["latency"])
    return healthy