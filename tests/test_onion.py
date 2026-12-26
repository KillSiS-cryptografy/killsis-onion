#!/usr/bin/env python3
import os
import socket
import sys
import tempfile
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import onion

GOOD = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"
TOR = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"
passed = 0


def check(name, cond):
    global passed
    assert cond, name
    passed += 1
    print("ok", name)


def tmp_cfg(tmp):
    cfg = dict(onion.DEFAULTS)
    cfg["db_path"] = os.path.join(tmp, "t.db")
    cfg["demo_db_path"] = os.path.join(tmp, "demo.db")
    cfg["seeds_file"] = os.path.join(tmp, "seeds.txt")
    cfg["delay_seconds"] = 0
    cfg["per_host_delay"] = 0
    return cfg


def fake_socks():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    seen = {}

    def serve():
        conn, _ = srv.accept()
        seen["greet"] = onion.recv_exact(conn, 3)
        conn.sendall(bytes([5, 0]))
        head = onion.recv_exact(conn, 4)
        ln = onion.recv_exact(conn, 1)[0]
        seen["host"] = onion.recv_exact(conn, ln).decode()
        seen["port"] = int.from_bytes(onion.recv_exact(conn, 2), "big")
        conn.sendall(bytes([5, 0, 0, 1, 127, 0, 0, 1, 0, 80]))
        seen["payload"] = conn.recv(64)
        conn.sendall(b"pong")
        conn.close()
        srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return port, seen


def main():
    check("v3 valid", onion.valid_onion(GOOD))
    check("v3 subdomain valid", onion.valid_onion("www." + GOOD))
    bad = "a" + GOOD[1:]
    check("v3 bad checksum rejected", not onion.valid_onion(bad))
    check("clearnet not onion", not onion.valid_onion("example.com"))
    check("norm adds scheme", onion.norm_url(GOOD) == "http://" + GOOD + "/")
    check("norm strips fragment", onion.norm_url("http://" + GOOD + "/x#y") == "http://" + GOOD + "/x")
    check("norm rejects mailto", onion.norm_url("mailto:a@b.c") is None)

    port, seen = fake_socks()
    sock = onion.socks5_connect("127.0.0.1", port, GOOD, 80, 5)
    sock.sendall(b"ping")
    reply = sock.recv(16)
    sock.close()
    check("socks5 greeting", seen["greet"] == bytes([5, 1, 0]))
    check("socks5 remote dns host", seen["host"] == GOOD and seen["port"] == 80)
    check("socks5 payload roundtrip", reply == b"pong")

    raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    status, headers, body = onion.parse_http(raw)
    check("http parse chunked", status == 200 and body == b"hello")

    html_doc = ("<html lang='en'><head><title>Test Page</title><style>x{}</style></head>"
                "<body><h1>Privacy news</h1><p>Tor onion privacy guide</p>"
                "<a href='/about'>about</a><a href='http://" + TOR + "/'>tor</a>"
                "<script>evil()</script></body></html>")
    title, text, links, lang = onion.extract(html_doc.encode(), "text/html")
    check("html title", title == "Test Page")
    check("html text no script", "Privacy news" in text and "evil" not in text)
    check("html links", "/about" in links and len(links) == 2)
    check("html lang", lang == "en")

    with tempfile.TemporaryDirectory() as tmp:
        cfg = tmp_cfg(tmp)
        index = onion.Index(cfg)
        url1 = "http://" + GOOD + "/"
        url2 = "http://" + TOR + "/"
        index.store(url1, "Privacy search", "privacy privacy privacy search engine", "en", 200, 0,
                    ["/about", "http://" + TOR + "/", "https://example.com/x"])
        index.store(url2, "Tor guide", "privacy once", "en", 200, 0, [])
        rows = index.search("privacy")
        check("fts finds both", len(rows) == 2)
        check("fts ranking denser first", rows[0]["url"] == url1)
        check("frontier dedupe and onion only", index.stats()["frontier_total"] == 2)
        check("enqueue depth cap", not index.enqueue("http://" + GOOD + "/deep", 99))
        index.store(url1, "Privacy search v2", "completely different zebra", "en", 200, 0, [])
        check("fts update replaces", len(index.search("zebra")) == 1 and len(index.search("engine")) == 0)
        check("stats pages", index.stats()["pages"] == 2)
        exp = os.path.join(tmp, "out.jsonl")
        check("export count", index.export(exp) == 2)
        cfg2 = tmp_cfg(tmp)
        cfg2["db_path"] = os.path.join(tmp, "t2.db")
        index2 = onion.Index(cfg2)
        check("import count", index2.import_file(exp) == 2 and len(index2.search("zebra")) == 1)
        check("blocklist hits", onion.blocked(cfg, "x", "this mentions csam stuff", url1))
        check("blocklist clean passes", not onion.blocked(cfg, "news", "privacy guide", url1))
        try:
            onion.fetch(cfg, "https://example.com/")
            check("clearnet refused", False)
        except ValueError:
            check("clearnet refused", True)
        try:
            index.add_seed("https://example.com/")
            check("clearnet seed refused", False)
        except ValueError:
            check("clearnet seed refused", True)
        demo = onion.make_demo(cfg)
        drows = demo.search("privacy")
        check("demo search works", len(drows) >= 2)
        check("demo labeled", all("[demo]" in (r["title"] or "") for r in demo.recent()))
        index.close()
        index2.close()
        demo.close()
    print("%d passed" % passed)


if __name__ == "__main__":
    main()
