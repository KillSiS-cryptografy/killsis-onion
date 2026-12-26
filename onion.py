#!/usr/bin/env python3
import argparse
import base64
import concurrent.futures
import gzip
import hashlib
import html
import json
import os
import re
import socket
import sqlite3
import ssl
import sys
import threading
import time
import urllib.parse
from html.parser import HTMLParser

DEFAULTS = {
    "tor_host": "127.0.0.1",
    "tor_port": 9050,
    "db_path": "killsis-onion.db",
    "seeds_file": "seeds.txt",
    "user_agent": "killsis-onion/1.0",
    "max_depth": 3,
    "pages_per_run": 200,
    "delay_seconds": 1.0,
    "per_host_delay": 2.0,
    "workers": 4,
    "timeout": 30,
    "max_bytes": 2097152,
    "stale_days": 14,
    "respect_robots": True,
    "onion_only": True,
    "filter_enabled": True,
    "blocklist": ["child porn", "csam", "child sexual", "preteen", "lolita", "underage sex", "hurtcore"],
    "allowed_types": ["text/html", "text/plain", "application/xhtml+xml"],
    "results_per_page": 10,
    "snippet_chars": 220,
    "demo_db_path": "killsis-onion-demo.db",
}

BANNER = r"""
  _    _ _ _     _  ____  _  ____
 | | _(_) | |___(_)/ ___|(_)___ \
 | |/ / | | / __| |\___ \| | __) |
 |   <| | | \__ \ | ___) | |/ __/
 |_|\_\_|_|_|___/_||____/|_|_____|
        O N I O N   S E A R C H
  own crawler - own index - no ahmia
"""


def load_cfg(path=None):
    cfg = dict(DEFAULTS)
    p = path or os.environ.get("KILLSIS_ONION_CONFIG") or "config.json"
    if p and os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            user = json.load(f)
        if not isinstance(user, dict):
            raise ValueError("config must be a json object")
        cfg.update(user)
    if os.environ.get("KILLSIS_ONION_DB"):
        cfg["db_path"] = os.environ["KILLSIS_ONION_DB"]
    return cfg


def valid_onion(host):
    if not host:
        return False
    host = host.strip().lower().rstrip(".")
    if host.endswith(".onion"):
        host = host[:-6]
    parts = host.split(".")
    label = parts[-1]
    if len(label) == 16:
        return bool(re.fullmatch(r"[a-z2-7]{16}", label))
    if len(label) != 56 or not re.fullmatch(r"[a-z2-7]{56}", label):
        return False
    try:
        raw = base64.b32decode(label.upper())
    except Exception:
        return False
    if len(raw) != 35 or raw[34] != 3:
        return False
    want = hashlib.sha3_256(b".onion checksum" + raw[:32] + bytes([3])).digest()[:2]
    return raw[32:34] == want


def norm_url(url, base=None):
    if base:
        url = urllib.parse.urljoin(base, url)
    url = url.strip()
    if not url or url.startswith(("javascript:", "mailto:", "tel:", "data:", "ftp:")):
        return None
    if "://" not in url:
        url = "http://" + url
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        return None
    host = p.hostname.lower()
    port = p.port
    netloc = host
    if port and not ((p.scheme == "http" and port == 80) or (p.scheme == "https" and port == 443)):
        netloc = "%s:%d" % (host, port)
    path = p.path or "/"
    path = re.sub(r"/{2,}", "/", path)
    return urllib.parse.urlunsplit((p.scheme, netloc, path, p.query, ""))


def url_host(url):
    return (urllib.parse.urlsplit(url).hostname or "").lower()


def url_hash(url):
    return hashlib.sha256(url.encode()).hexdigest()


class SocksError(Exception):
    pass


def socks5_connect(proxy_host, proxy_port, dest_host, dest_port, timeout=30):
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(bytes([5, 1, 0]))
        head = recv_exact(sock, 2)
        if head[0] != 5 or head[1] != 0:
            raise SocksError("tor proxy refused no-auth socks5")
        host_b = dest_host.encode()
        if len(host_b) > 255:
            raise SocksError("hostname too long")
        req = bytes([5, 1, 0, 3, len(host_b)]) + host_b + int(dest_port).to_bytes(2, "big")
        sock.sendall(req)
        head = recv_exact(sock, 4)
        if head[0] != 5:
            raise SocksError("bad socks5 reply")
        if head[1] != 0:
            raise SocksError("socks5 connect failed, code %d" % head[1])
        atyp = head[3]
        if atyp == 1:
            recv_exact(sock, 4)
        elif atyp == 3:
            ln = recv_exact(sock, 1)[0]
            recv_exact(sock, ln)
        elif atyp == 4:
            recv_exact(sock, 16)
        else:
            raise SocksError("bad socks5 address type")
        recv_exact(sock, 2)
        return sock
    except Exception:
        sock.close()
        raise


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise SocksError("connection closed early")
        buf += chunk
    return buf


def parse_http(raw):
    split_at = raw.find(b"\r\n\r\n")
    sep = 4
    if split_at < 0:
        split_at = raw.find(b"\n\n")
        sep = 2
    if split_at < 0:
        raise ValueError("no http header terminator")
    head = raw[:split_at].decode("iso-8859-1", "replace")
    body = raw[split_at + sep:]
    lines = head.splitlines()
    m = re.match(r"HTTP/\d\.\d\s+(\d+)", lines[0]) if lines else None
    status = int(m.group(1)) if m else 0
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = dechunk(body)
    if headers.get("content-encoding", "").lower() == "gzip" and body:
        try:
            body = gzip.decompress(body)
        except Exception:
            pass
    return status, headers, body


def dechunk(body):
    out = b""
    pos = 0
    while pos < len(body):
        end = body.find(b"\r\n", pos)
        if end < 0:
            break
        try:
            size = int(body[pos:end].split(b";")[0].strip(), 16)
        except ValueError:
            break
        if size == 0:
            break
        out += body[end + 2:end + 2 + size]
        pos = end + 2 + size + 2
    return out


def fetch(cfg, url):
    url = norm_url(url)
    if not url:
        raise ValueError("bad url")
    host = url_host(url)
    if cfg.get("onion_only", True) and not valid_onion(host):
        raise ValueError("refusing non-onion url: %s" % url)
    p = urllib.parse.urlsplit(url)
    port = p.port or (443 if p.scheme == "https" else 80)
    sock = socks5_connect(cfg["tor_host"], int(cfg["tor_port"]), host, port, float(cfg["timeout"]))
    try:
        if p.scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
        req = ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
               "Accept: text/html,text/plain\r\nAccept-Encoding: gzip\r\n"
               "Connection: close\r\n\r\n") % (path, host, cfg["user_agent"])
        sock.sendall(req.encode())
        cap = int(cfg["max_bytes"]) + 65536
        chunks = []
        total = 0
        while total < cap:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
            total += len(data)
        return parse_http(b"".join(chunks))
    finally:
        try:
            sock.close()
        except Exception:
            pass


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title_parts = []
        self.text_parts = []
        self.links = []
        self.lang = ""
        self.in_title = False
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == "html" and d.get("lang"):
            self.lang = d["lang"].split("-")[0].lower()
        if tag == "title":
            self.in_title = True
        if tag in ("script", "style", "noscript", "svg"):
            self.skip += 1
        if tag == "a" and d.get("href"):
            self.links.append(d["href"])

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        if tag in ("script", "style", "noscript", "svg") and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if self.skip:
            return
        t = data.strip()
        if not t:
            return
        if self.in_title:
            self.title_parts.append(t)
        else:
            self.text_parts.append(t)


def extract(body, ctype="text/html"):
    text_raw = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    if "html" not in ctype and "<html" not in text_raw[:2000].lower():
        lines = [x.strip() for x in text_raw.splitlines() if x.strip()]
        return (lines[0][:160] if lines else ""), "\n".join(lines), [], ""
    parser = PageParser()
    try:
        parser.feed(text_raw)
    except Exception:
        pass
    title = " ".join(parser.title_parts).strip()
    text = "\n".join(parser.text_parts)
    text = re.sub(r"[ \t]{2,}", " ", text)
    if not title and parser.text_parts:
        title = parser.text_parts[0][:160]
    return title, text, parser.links, parser.lang


def blocked(cfg, title, text, url):
    if not cfg.get("filter_enabled", True):
        return False
    hay = (title + " " + text[:20000] + " " + url).lower()
    for term in cfg.get("blocklist", []):
        if term and term.lower() in hay:
            return True
    return False


def robots_allowed(cfg, url, cache):
    if not cfg.get("respect_robots", True):
        return True
    host = url_host(url)
    if host not in cache:
        rules = []
        try:
            base = "%s://%s/robots.txt" % (urllib.parse.urlsplit(url).scheme, host)
            status, headers, body = fetch(cfg, base)
            if status == 200:
                agent = "*"
                for line in body.decode("utf-8", "replace").splitlines():
                    line = line.strip()
                    low = line.lower()
                    if low.startswith("user-agent:"):
                        agent = line.split(":", 1)[1].strip()
                    elif low.startswith("disallow:") and agent in ("*", cfg["user_agent"].split("/")[0]):
                        rules.append(line.split(":", 1)[1].strip())
        except Exception:
            rules = []
        cache[host] = rules
    path = urllib.parse.urlsplit(url).path or "/"
    for rule in cache[host]:
        if rule and path.startswith(rule):
            return False
    return True


SCHEMA = """
create table if not exists pages(
  id integer primary key,
  url text unique not null,
  host text not null,
  title text,
  body text,
  lang text,
  status integer,
  fetched_at real,
  depth integer
);
create virtual table if not exists pages_fts using fts5(title, body, url, content='pages', content_rowid='id');
create table if not exists frontier(
  url text primary key,
  host text,
  depth integer,
  added_at real,
  done integer default 0,
  tries integer default 0
);
create table if not exists seeds(url text primary key, added_at real);
create table if not exists meta(k text primary key, v text);
"""


def open_db(path):
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


class Index:
    def __init__(self, cfg, path=None):
        self.cfg = cfg
        self.path = path or cfg["db_path"]
        self.conn = open_db(self.path)
        self.lock = threading.Lock()

    def close(self):
        with self.lock:
            self.conn.close()

    def add_seed(self, url):
        url = norm_url(url)
        if not url or not valid_onion(url_host(url)):
            raise ValueError("seed must be a valid .onion url")
        with self.lock:
            self.conn.execute("insert or ignore into seeds values(?,?)", (url, time.time()))
            self.enqueue(url, 0)
            self.conn.commit()
        return url

    def enqueue(self, url, depth):
        url = norm_url(url)
        if not url or depth > int(self.cfg["max_depth"]):
            return False
        if self.cfg.get("onion_only", True) and not valid_onion(url_host(url)):
            return False
        cur = self.conn.execute(
            "insert or ignore into frontier(url,host,depth,added_at) values(?,?,?,?)",
            (url, url_host(url), depth, time.time()))
        return cur.rowcount > 0

    def next_batch(self, limit):
        stale = time.time() - float(self.cfg["stale_days"]) * 86400
        rows = self.conn.execute(
            "select f.url,f.depth from frontier f left join pages p on p.url=f.url "
            "where f.done=0 or p.fetched_at is null or p.fetched_at<? "
            "order by f.depth, f.added_at limit ?", (stale, limit)).fetchall()
        return [(r["url"], r["depth"]) for r in rows]

    def mark_done(self, url):
        with self.lock:
            self.conn.execute("update frontier set done=1, tries=tries+1 where url=?", (url,))
            self.conn.commit()

    def store(self, url, title, body, lang, status, depth, links):
        with self.lock:
            old = self.conn.execute("select id,title,body,url from pages where url=?", (url,)).fetchone()
            if old:
                self.conn.execute(
                    "insert into pages_fts(pages_fts,rowid,title,body,url) values('delete',?,?,?,?)",
                    (old["id"], old["title"] or "", old["body"] or "", old["url"]))
                self.conn.execute(
                    "update pages set host=?,title=?,body=?,lang=?,status=?,fetched_at=?,depth=? where id=?",
                    (url_host(url), title, body, lang, status, time.time(), depth, old["id"]))
                pid = old["id"]
            else:
                cur = self.conn.execute(
                    "insert into pages(url,host,title,body,lang,status,fetched_at,depth) values(?,?,?,?,?,?,?,?)",
                    (url, url_host(url), title, body, lang, status, time.time(), depth))
                pid = cur.lastrowid
            self.conn.execute("insert into pages_fts(rowid,title,body,url) values(?,?,?,?)",
                              (pid, title, body, url))
            added = 0
            for link in links:
                nu = norm_url(link, url)
                if nu and self.enqueue(nu, depth + 1):
                    added += 1
            self.conn.commit()
            return added

    def search(self, query, limit=10, offset=0):
        q = fts_query(query)
        if not q:
            return []
        rows = self.conn.execute(
            "select p.url,p.title,p.host,p.fetched_at, bm25(pages_fts) as rank, "
            "snippet(pages_fts,1,'[',']',' ... ',24) as snip "
            "from pages_fts join pages p on p.id=pages_fts.rowid "
            "where pages_fts match ? order by rank limit ? offset ?",
            (q, limit, offset)).fetchall()
        return [dict(r) for r in rows]

    def stats(self):
        one = lambda sql: self.conn.execute(sql).fetchone()[0]
        return {
            "pages": one("select count(*) from pages"),
            "hosts": one("select count(distinct host) from pages"),
            "frontier": one("select count(*) from frontier where done=0"),
            "frontier_total": one("select count(*) from frontier"),
            "seeds": one("select count(*) from seeds"),
            "db_path": self.path,
            "db_bytes": os.path.getsize(self.path) if os.path.exists(self.path) else 0,
        }

    def recent(self, limit=15):
        rows = self.conn.execute(
            "select url,title,host,fetched_at from pages order by fetched_at desc limit ?",
            (limit,)).fetchall()
        return [dict(r) for r in rows]

    def top_domains(self, limit=15):
        rows = self.conn.execute(
            "select host,count(*) as n from pages group by host order by n desc limit ?",
            (limit,)).fetchall()
        return [dict(r) for r in rows]

    def get_page(self, url):
        row = self.conn.execute("select * from pages where url=?", (url,)).fetchone()
        return dict(row) if row else None

    def export(self, path):
        rows = self.conn.execute("select url,title,body,lang,fetched_at from pages").fetchall()
        with open(path, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(dict(r), ensure_ascii=False) + "\n")
        return len(rows)

    def import_file(self, path):
        n = 0
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                d = json.loads(line)
                if blocked(self.cfg, d.get("title", ""), d.get("body", ""), d["url"]):
                    continue
                self.store(d["url"], d.get("title", ""), d.get("body", ""),
                           d.get("lang", ""), 200, 0, [])
                n += 1
        return n

    def purge(self):
        with self.lock:
            self.conn.executescript(
                "delete from pages; delete from pages_fts; delete from frontier; delete from seeds;")
            self.conn.commit()


def fts_query(query):
    terms = re.findall(r"[A-Za-z0-9_]+", query.lower())
    if not terms:
        return ""
    return " ".join('"%s"' % t for t in terms)


def load_seeds(cfg, index):
    path = cfg.get("seeds_file", "seeds.txt")
    added = 0
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    index.add_seed(line.split()[0])
                    added += 1
                except ValueError:
                    pass
    return added


def crawl(cfg, index, limit=None, log=print):
    limit = int(limit or cfg["pages_per_run"])
    load_seeds(cfg, index)
    batch = index.next_batch(limit)
    if not batch:
        log("frontier empty - add a seed first")
        return {"fetched": 0, "indexed": 0, "skipped": 0, "errors": 0, "discovered": 0}
    robots_cache = {}
    host_last = {}
    host_lock = threading.Lock()
    counts = {"fetched": 0, "indexed": 0, "skipped": 0, "errors": 0, "discovered": 0}
    clock = threading.Lock()

    def bump(k, n=1):
        with clock:
            counts[k] += n

    def work(item):
        url, depth = item
        host = url_host(url)
        with host_lock:
            wait = host_last.get(host, 0) + float(cfg["per_host_delay"]) - time.time()
            host_last[host] = time.time() + max(0, wait)
        if wait > 0:
            time.sleep(wait)
        try:
            if not robots_allowed(cfg, url, robots_cache):
                bump("skipped")
                log("robots skip %s" % url)
                return
            status, headers, body = fetch(cfg, url)
            bump("fetched")
            ctype = headers.get("content-type", "text/html").split(";")[0].strip().lower()
            if status in (301, 302, 303, 307, 308) and headers.get("location"):
                nu = norm_url(headers["location"], url)
                if nu:
                    with index.lock:
                        index.enqueue(nu, depth)
                        index.conn.commit()
                bump("skipped")
                return
            if status != 200 or ctype not in cfg["allowed_types"]:
                bump("skipped")
                log("skip %s [%s %s]" % (url, status, ctype))
                return
            body = body[:int(cfg["max_bytes"])]
            title, text, links, lang = extract(body, ctype)
            if blocked(cfg, title, text, url):
                bump("skipped")
                log("blocked by filter %s" % url)
                return
            added = index.store(url, title, text, lang, status, depth, links)
            bump("indexed")
            bump("discovered", added)
            log("indexed %s - %s (+%d links)" % (host, title[:60] or "(no title)", added))
        except Exception as e:
            bump("errors")
            log("error %s: %s" % (url, e))
        finally:
            index.mark_done(url)
            if float(cfg["delay_seconds"]) > 0:
                time.sleep(float(cfg["delay_seconds"]) / max(1, int(cfg["workers"])))

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, int(cfg["workers"]))) as pool:
        list(pool.map(work, batch))
    return counts


def tor_check(cfg):
    try:
        sock = socks5_connect(cfg["tor_host"], int(cfg["tor_port"]),
                              "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
                              80, min(15, float(cfg["timeout"])))
        sock.close()
        return True, "tor socks5 reachable at %s:%s" % (cfg["tor_host"], cfg["tor_port"])
    except Exception as e:
        return False, str(e)


DOCTOR_HELP = """tor is not reachable. killsis-onion needs a local tor client:
  linux:   sudo apt install tor && sudo systemctl start tor
  macos:   brew install tor && brew services start tor
  windows: install tor expert bundle or tor browser, run tor.exe
default socks5 is 127.0.0.1:9050 (tor browser uses 9150 - set tor_port in config.json)"""


DEMO_PAGES = [
    ("http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/",
     "The Tor Project [demo]",
     "Demo data. Tor is free software for anonymous communication. "
     "Privacy, censorship resistance and onion services explained."),
    ("http://bbcnewsd73hkzno2ini43t4gblxvycyac5aw4gnv7t2rccijh7745uqd.onion/",
     "BBC News [demo]",
     "Demo data. World news, politics, technology and science headlines "
     "from the BBC onion mirror for readers who need privacy."),
    ("http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/",
     "DuckDuckGo [demo]",
     "Demo data. A private search engine that does not track you. "
     "Search the web without a filter bubble."),
    ("http://facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion/",
     "Facebook onion [demo]",
     "Demo data. Social network onion address for users connecting "
     "through Tor for privacy and access."),
]


def make_demo(cfg):
    path = cfg["demo_db_path"]
    if os.path.exists(path):
        os.remove(path)
    index = Index(cfg, path)
    for url, title, body in DEMO_PAGES:
        index.store(url, title, body, "en", 200, 0, [])
    return index


def paint(text, code):
    if sys.stdout.isatty():
        return "\033[%sm%s\033[0m" % (code, text)
    return text


def show_results(cfg, rows, query):
    if not rows:
        print("no results in your index. crawl more or try other words.")
        return
    for i, r in enumerate(rows, 1):
        when = time.strftime("%Y-%m-%d", time.localtime(r["fetched_at"] or 0))
        print("%s %s" % (paint(str(i) + ".", "1;31"), paint(r["title"] or "(no title)", "1")))
        print("   %s  [%s]" % (paint(r["url"], "36"), when))
        snip = (r.get("snip") or "").replace("\n", " ")
        snip = re.sub(r"\[(.+?)\]", lambda m: paint(m.group(1), "1;33"), snip)
        print("   %s" % snip[:int(cfg["snippet_chars"])])
        print()


def pager(text):
    lines = text.splitlines()
    size = 30
    for i in range(0, len(lines), size):
        print("\n".join(lines[i:i + size]))
        if i + size < len(lines):
            try:
                if input("-- more (enter/q) -- ").strip().lower() == "q":
                    break
            except EOFError:
                break


def open_result(cfg, index, row):
    page = index.get_page(row["url"])
    if page and page.get("body"):
        print(paint(page["title"] or row["url"], "1"))
        print(row["url"])
        print()
        pager(page["body"])
        return
    print("fetching through tor...")
    status, headers, body = fetch(cfg, row["url"])
    title, text, links, lang = extract(body, headers.get("content-type", "text/html"))
    print(paint(title or row["url"], "1"))
    pager(text)


def copy_text(text):
    cmds = [["pbcopy"], ["wl-copy"], ["xclip", "-selection", "clipboard"], ["clip"]]
    import shutil
    import subprocess
    for cmd in cmds:
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text.encode(), timeout=5)
                return True
            except Exception:
                pass
    return False


def menu(cfg, index):
    print(BANNER)
    st = index.stats()
    print("index: %d pages, %d hosts, %d queued" % (st["pages"], st["hosts"], st["frontier"]))
    while True:
        print()
        print("  1  search")
        print("  2  crawl now")
        print("  3  add seed")
        print("  4  index stats")
        print("  5  recent pages")
        print("  6  top domains")
        print("  7  settings")
        print("  8  doctor (tor check)")
        print("  0  quit")
        try:
            pick = input("killsis-onion> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        try:
            if pick == "0" or pick.lower() in ("q", "quit", "exit"):
                return
            elif pick == "1":
                query = input("search> ").strip()
                if query:
                    rows = index.search(query, int(cfg["results_per_page"]))
                    show_results(cfg, rows, query)
                    if rows:
                        sel = input("open number / c<number> copy / enter back> ").strip()
                        if sel.isdigit() and 1 <= int(sel) <= len(rows):
                            open_result(cfg, index, rows[int(sel) - 1])
                        elif sel.startswith("c") and sel[1:].isdigit():
                            url = rows[int(sel[1:]) - 1]["url"]
                            print("copied" if copy_text(url) else url)
            elif pick == "2":
                ok, msg = tor_check(cfg)
                if not ok:
                    print(msg)
                    print(DOCTOR_HELP)
                else:
                    print(crawl(cfg, index))
            elif pick == "3":
                url = input("onion url> ").strip()
                print("added", index.add_seed(url))
            elif pick == "4":
                for k, v in index.stats().items():
                    print("%s: %s" % (k, v))
            elif pick == "5":
                for r in index.recent():
                    print("%s  %s" % (r["title"] or "(no title)", r["url"]))
            elif pick == "6":
                for r in index.top_domains():
                    print("%5d  %s" % (r["n"], r["host"]))
            elif pick == "7":
                for k in sorted(cfg):
                    print("%s: %s" % (k, cfg[k]))
            elif pick == "8":
                ok, msg = tor_check(cfg)
                print(msg)
                if not ok:
                    print(DOCTOR_HELP)
            else:
                print("pick 0-8")
        except Exception as e:
            print("error:", e)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="killsis-onion")
    ap.add_argument("--config")
    ap.add_argument("--db")
    ap.add_argument("--demo", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("search")
    s.add_argument("query", nargs="+")
    s.add_argument("--limit", type=int)
    c = sub.add_parser("crawl")
    c.add_argument("--limit", type=int)
    a = sub.add_parser("add-seed")
    a.add_argument("url")
    sub.add_parser("stats")
    sub.add_parser("doctor")
    sub.add_parser("demo")
    e = sub.add_parser("export")
    e.add_argument("path")
    i = sub.add_parser("import")
    i.add_argument("path")
    p = sub.add_parser("purge")
    p.add_argument("--yes", action="store_true")
    args = ap.parse_args(argv)
    cfg = load_cfg(args.config)
    if args.db:
        cfg["db_path"] = args.db
    if args.demo or args.cmd == "demo":
        index = make_demo(cfg)
        print("demo index ready (sample data, not real crawl results)")
        if args.cmd == "demo" or not args.cmd:
            menu(cfg, index)
            return 0
    else:
        index = Index(cfg)
    if not args.cmd:
        menu(cfg, index)
        return 0
    if args.cmd == "search":
        q = " ".join(args.query)
        show_results(cfg, index.search(q, args.limit or int(cfg["results_per_page"])), q)
    elif args.cmd == "crawl":
        ok, msg = tor_check(cfg)
        if not ok:
            print(msg)
            print(DOCTOR_HELP)
            return 2
        print(crawl(cfg, index, args.limit))
    elif args.cmd == "add-seed":
        print("added", index.add_seed(args.url))
    elif args.cmd == "stats":
        for k, v in index.stats().items():
            print("%s: %s" % (k, v))
    elif args.cmd == "doctor":
        ok, msg = tor_check(cfg)
        print(msg)
        if not ok:
            print(DOCTOR_HELP)
            return 2
    elif args.cmd == "export":
        print("exported %d pages to %s" % (index.export(args.path), args.path))
    elif args.cmd == "import":
        print("imported %d pages" % index.import_file(args.path))
    elif args.cmd == "purge":
        if not args.yes:
            print("refusing without --yes")
            return 2
        index.purge()
        print("index purged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
