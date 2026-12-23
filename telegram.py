"""Scrape configs from PUBLIC Telegram channels via the web preview (t.me/s/NAME).

No account, API key or token needed. Private channels / invite links (t.me/+xxxx)
have no web preview and are skipped.
"""
import html, os, re, urllib.request
from concurrent.futures import ThreadPoolExecutor

UA = {"User-Agent": "Mozilla/5.0 (v2ray-subs)"}
LINK_RE = re.compile(r"(?:vless|trojan|ss)://[^\s\"'<>]+")
USER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")
PAGES = int(os.getenv("TG_PAGES", "5"))          # ~20 messages per page


def log(*a):
    print(*a, flush=True)


def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="ignore")


def normalize(line):
    """'https://t.me/name', '@name', 't.me/s/name', 'name' -> 'name' (or None)."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    s = re.sub(r"^https?://", "", s)
    s = re.sub(r"^(t\.me|telegram\.me)/", "", s)
    s = re.sub(r"^s/", "", s).lstrip("@").split("?")[0].strip("/")
    if s.startswith("+") or s.startswith("joinchat"):
        log(f"tg skip (invite link has no web preview): {line.strip()}")
        return None
    return s if USER_RE.match(s) else None


def extract(page_html):
    """-> (links, message_ids) from one t.me/s page."""
    ids = [int(x) for x in re.findall(r'data-post="[^"/]+/(\d+)"', page_html)]
    text = re.sub(r"<br\s*/?>|</p>|</div>", "\n", page_html)
    text = html.unescape(re.sub(r"<[^>]+>", "\n", text))
    return LINK_RE.findall(text), ids


def scrape_channel(name, pages=PAGES):
    links, before = [], None
    for _ in range(pages):
        url = f"https://t.me/s/{name}" + (f"?before={before}" if before else "")
        try:
            page = fetch(url)
        except Exception as ex:
            log(f"tg FAIL {name}: {ex}")
            break
        found, ids = extract(page)
        links += found
        if not ids or min(ids) <= 1:
            break
        before = min(ids)
    log(f"tg ok   {len(links):5d}  @{name}")
    return links


def scrape_all(path):
    if not os.path.exists(path):
        return []
    names = []
    for line in open(path, encoding="utf-8"):
        n = normalize(line)
        if n and n not in names:
            names.append(n)
    with ThreadPoolExecutor(4) as ex:
        return [l for part in ex.map(scrape_channel, names) for l in part]
