# killsis-onion

Terminal search engine for .onion sites that runs on its own crawler and
its own index. No Ahmia, no third-party search API, no clearnet fallback.
It talks to Tor over SOCKS5 (hand-written client, remote DNS so onion
names never resolve locally), crawls pages, follows onion links it finds,
and stores everything in a local SQLite FTS5 index you search from the
terminal.

Python stdlib only. Nothing to pip install.

## You need Tor running

The crawler connects to a local Tor SOCKS5 proxy, default 127.0.0.1:9050.

- Linux: `sudo apt install tor && sudo systemctl start tor`
- macOS: `brew install tor && brew services start tor`
- Windows: Tor Expert Bundle (run tor.exe) or Tor Browser. Tor Browser
  listens on 9150 instead of 9050, so set `tor_port` in config.json.

Check it with:

```
python3 onion.py doctor
```

## Use

Interactive menu (search, crawl, seeds, stats, recent, top domains):

```
python3 onion.py
```

Or straight from the CLI:

```
python3 onion.py crawl --limit 200
python3 onion.py search privacy tools
python3 onion.py add-seed http://exampleonionaddress.onion/
python3 onion.py stats
python3 onion.py export index.jsonl
python3 onion.py purge --yes
```

No Tor handy and want to see the UI first? Demo mode builds a tiny
sample index (clearly labeled demo data, not real crawl results):

```
python3 onion.py demo
python3 onion.py --demo search privacy
```

## How the index grows

`seeds.txt` ships with a few well-known legitimate onion services
(Tor Project, BBC, DuckDuckGo, Facebook) as starting points. Edit it,
add your own seeds, then crawl. Every onion link found on a crawled page
goes into the frontier queue, so the index expands on its own from
there. Depth, pages per run, delays, workers, timeout, size cap and
revisit age all live in config.json (copy config.example.json).

Be honest with yourself about scale: the first crawl indexes a handful
of pages. Big engines have years of crawling behind them. This one is
yours, it grows every run, and nobody else sees your queries because
search never leaves your machine.

## Safety defaults

- GET requests only. No forms, no logins, no downloads of files.
- Only .onion URLs are fetched (onion_only), clearnet links are dropped.
- robots.txt respected unless you turn it off.
- Per-host rate limiting so you do not hammer small onion services.
- A configurable blocklist filter refuses to index pages matching
  illegal-content keywords. It is on by default; keep it on.
- v3 onion addresses are checksum-verified before use.

This is a research tool. What you crawl and keep is your responsibility;
follow the laws where you live.

## Windows exe

GitHub Actions builds killsis-onion.exe on every push (artifact) and
attaches it to releases on version tags. Locally on Windows: build.bat.
You still need Tor running next to it, same as above.

## Limits

Coverage is whatever you crawl, speed is Tor speed, and a lot of onion
services are slow or down at any given moment. Pages are re-crawled
after stale_days. HTTPS onions work but certificates are not verified
(onion addresses are self-authenticating; the address is the identity).
