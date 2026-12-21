#!/usr/bin/env python3
"""Aggregate free V2Ray configs -> split by protocol (vless/trojan/ss) and country."""
import base64, bisect, csv, gzip, hashlib, io, json, os, re, socket, sys
import urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
COUNTRIES = ["NL", "FI", "DE", "US", "NO"]      # edit to taste (ISO 3166-1 alpha-2)
PROTOCOLS = ["vless", "trojan", "ss"]
TCP_CHECK = os.getenv("TCP_CHECK", "1") == "1"  # drop servers whose port is closed
TCP_TIMEOUT = float(os.getenv("TCP_TIMEOUT", "3"))
WORKERS = int(os.getenv("WORKERS", "200"))
REAL_TEST = os.getenv("REAL_TEST", "0") == "1"   # needs Xray-core (see healthcheck.py)
MIN_TOTAL = int(os.getenv("MIN_TOTAL", "50"))   # abort (keep old files) if fewer survive
UA = {"User-Agent": "Mozilla/5.0 (v2ray-subs)"}
LINK_RE = re.compile(r"(?:vless|trojan|ss)://[^\s\"'<>]+")


def log(*a):
    print(*a, flush=True)


def fetch(url, timeout=40):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def b64decode(s):
    s = re.sub(r"\s+", "", s)
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s).decode("utf-8", errors="ignore")


def decode_blob(raw):
    text = raw.decode("utf-8", errors="ignore").strip()
    if "://" in text[:3000]:
        return text
    try:
        return b64decode(text)
    except Exception:
        return text


def split_hostport(hp):
    if hp.startswith("["):
        host, _, rest = hp[1:].partition("]")
        port = rest.lstrip(":")
    else:
        host, _, port = hp.rpartition(":")
    return host, int(port)


def parse(link):
    """Return dict(proto, host, port, key, base, remark) or None."""
    try:
        scheme, body = link.split("://", 1)
        main, _, frag = body.partition("#")
        remark = urllib.parse.unquote(frag)
        base = f"{scheme}://{main}"
        if scheme == "ss":
            core = main.split("?", 1)[0].split("/", 1)[0]
            if "@" not in core:
                dec = b64decode(core)
                userinfo, _, hostport = dec.rpartition("@")
            else:
                userinfo, _, hostport = core.rpartition("@")
                if ":" not in userinfo:            # base64(method:pass)@host:port
                    userinfo = b64decode(userinfo)
        else:
            core = main.split("?", 1)[0].split("/", 1)[0]
            userinfo, _, hostport = core.rpartition("@")
        host, port = split_hostport(hostport)
        if not host or not (0 < port < 65536) or not userinfo:
            return None
        if host.lower() in ("localhost", "0.0.0.0", "127.0.0.1", "::1"):
            return None
        query = main.split("?", 1)[1] if "?" in main else ""
        return dict(proto=scheme, host=host.lower(), port=port,
                    key=f"{scheme}|{userinfo}|{host.lower()}|{port}",
                    base=base, remark=remark, userinfo=userinfo, query=query)
    except Exception:
        return None


def is_ip(h):
    try:
        socket.inet_pton(socket.AF_INET, h)
        return True
    except OSError:
        return False


def flag(cc):
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc)


def cc_from_remark(r):
    m = re.search(r"([\U0001F1E6-\U0001F1FF]{2})", r)
    return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in m.group(1)) if m else None


class GeoDB:
    """DB-IP 'country lite' (free, no key). IPv4 only."""

    def __init__(self):
        self.s, self.e, self.c = [], [], []
        now = datetime.now(timezone.utc)
        for back in range(3):
            y, m = now.year, now.month - back
            while m <= 0:
                m, y = m + 12, y - 1
            url = f"https://download.db-ip.com/free/dbip-country-lite-{y}-{m:02d}.csv.gz"
            try:
                data = gzip.decompress(fetch(url, 120)).decode()
                break
            except Exception as ex:
                log("geo db miss:", url, ex)
        else:
            raise SystemExit("could not download GeoIP database")
        for row in csv.reader(io.StringIO(data)):
            if len(row) < 3 or ":" in row[0]:
                continue
            self.s.append(int.from_bytes(socket.inet_aton(row[0]), "big"))
            self.e.append(int.from_bytes(socket.inet_aton(row[1]), "big"))
            self.c.append(row[2])
        log(f"geo db: {len(self.s)} ranges")

    def lookup(self, ip):
        n = int.from_bytes(socket.inet_aton(ip), "big")
        i = bisect.bisect_right(self.s, n) - 1
        return self.c[i] if i >= 0 and n <= self.e[i] else None


def resolve(host):
    if is_ip(host):
        return host
    try:
        return socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
    except Exception:
        return None


def tcp_ok(addr):
    try:
        with socket.create_connection(addr, timeout=TCP_TIMEOUT):
            return True
    except Exception:
        return False


def write_pair(path, links):
    """Write plain + base64 versions; remove files when empty (404 > empty sub)."""
    plain, b64 = path.with_suffix(".txt"), path.with_name(path.stem + "_base64.txt")
    if not links:
        for p in (plain, b64):
            p.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(links) + "\n"
    plain.write_text(text, encoding="utf-8")
    b64.write_text(base64.b64encode(text.encode()).decode(), encoding="utf-8")


def main():
    urls = [l.strip() for l in (ROOT / "sources.txt").read_text().splitlines()
            if l.strip() and not l.startswith("#")]

    def grab(u):
        try:
            links = LINK_RE.findall(decode_blob(fetch(u)))
            log(f"ok   {len(links):6d}  {u}")
            return links
        except Exception as ex:
            log(f"FAIL {u}: {ex}")
            return []

    with ThreadPoolExecutor(8) as ex:
        raw = [l for part in ex.map(grab, urls) for l in part]

    items = {}
    for l in raw:
        p = parse(l)
        if p and p["proto"] in PROTOCOLS:
            items.setdefault(p["key"], p)
    items = list(items.values())
    log(f"raw {len(raw)} -> unique {len(items)}")

    geo = GeoDB()
    hosts = sorted({i["host"] for i in items})
    with ThreadPoolExecutor(WORKERS) as ex:
        ips = dict(zip(hosts, ex.map(resolve, hosts)))
    items = [i for i in items if ips.get(i["host"])]
    for i in items:
        i["ip"] = ips[i["host"]]

    if TCP_CHECK:
        addrs = sorted({(i["ip"], i["port"]) for i in items})
        with ThreadPoolExecutor(WORKERS) as ex:
            alive = {a for a, ok in zip(addrs, ex.map(tcp_ok, addrs)) if ok}
        items = [i for i in items if (i["ip"], i["port"]) in alive]
        log(f"alive after TCP check: {len(items)}")

    if REAL_TEST:
        import healthcheck
        items = healthcheck.run(items)
        log(f"healthy after real test: {len(items)}")

    if len(items) < MIN_TOTAL:
        raise SystemExit(f"only {len(items)} configs survived (< {MIN_TOTAL}); keeping old files")

    by_proto = {p: [] for p in PROTOCOLS}
    by_cc = {c: [] for c in COUNTRIES}
    everything = []
    for i in sorted(items, key=lambda x: (x.get("latency", 0), x["key"])):
        cc = geo.lookup(i["ip"]) or cc_from_remark(i["remark"]) or "XX"
        tag = hashlib.sha1(i["key"].encode()).hexdigest()[:6]
        name = f"{cc} {flag(cc) if cc != 'XX' else ''} | {i['proto'].upper()} | {tag}".replace("  ", " ")
        link = f"{i['base']}#{urllib.parse.quote(name)}"
        everything.append(link)
        by_proto[i["proto"]].append(link)
        if cc in by_cc:
            by_cc[cc].append(link)

    write_pair(ROOT / "all" / "all.txt", everything)
    for p, v in by_proto.items():
        write_pair(ROOT / "protocols" / f"{p}.txt", v)
    for c, v in by_cc.items():
        write_pair(ROOT / "countries" / f"{c}.txt", v)

    stats = {
        "updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
        "real_test": REAL_TEST,
        "total": len(everything),
        "protocols": {p: len(v) for p, v in by_proto.items()},
        "countries": {c: len(v) for c, v in by_cc.items()},
    }
    (ROOT / "stats.json").write_text(json.dumps(stats, indent=2))
    log(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
