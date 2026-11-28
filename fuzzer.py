#!/usr/bin/env python3
"""
HTTP path fuzzer with calibration, concurrency, recursion, and smart filtering.

Usage examples:
  python3 fuzzer.py -u http://10.10.11.161 -w small.txt
  python3 fuzzer.py -u http://10.10.11.161/FUZZ -w small.txt -c 30
  python3 fuzzer.py -u http://10.10.11.161 -w small.txt --recursive -e .php,.bak
  python3 fuzzer.py -u http://10.10.11.161 -w small.txt --calibrate --hide-size 1234
  python3 fuzzer.py -u https://self-signed.lab/FUZZ -w small.txt -k
  python3 fuzzer.py -u 'http://10.10.11.161/?q=FUZZ' -w small.txt --calibrate
"""

import argparse
import hashlib
import random
import string
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from queue import Queue
from urllib.parse import urljoin, urlparse

import requests
import urllib3
from requests.exceptions import (
    RequestException,
    ConnectTimeout,
    ReadTimeout,
    ConnectionError as RequestsConnectionError,
    JSONDecodeError,
)


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
def parse_args():
    p = argparse.ArgumentParser(
        description="HTTP path fuzzer with calibration and concurrency",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("-u", "--url", required=True,
                   help="Target URL. Use 'FUZZ' as placeholder, e.g. http://host/FUZZ")
    p.add_argument("-w", "--wordlist", required=True,
                   help="Path to wordlist file (one entry per line).")
    p.add_argument("-m", "--method", default="GET",
                   choices=["GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS"],
                   help="HTTP method.")
    p.add_argument("-t", "--timeout", type=float, default=5.0,
                   help="Per-request timeout in seconds.")
    p.add_argument("-d", "--delay", type=float, default=0.0,
                   help="Delay between requests per thread (seconds).")
    p.add_argument("-c", "--concurrency", type=int, default=20,
                   help="Number of concurrent workers.")
    p.add_argument("-k", "--insecure", action="store_true",
                   help="Disable TLS certificate verification (self-signed labs).")
    p.add_argument("--hide", default="404",
                   help="Comma-separated status codes to suppress.")
    p.add_argument("--hide-size", type=int, default=None,
                   help="Suppress responses with this exact byte length.")
    p.add_argument("--hide-words", type=int, default=None,
                   help="Suppress responses with this exact word count.")
    p.add_argument("--hide-lines", type=int, default=None,
                   help="Suppress responses with this exact line count.")
    p.add_argument("--allow-redirects", action="store_true",
                   help="Follow redirects (default: off, but record Location).")
    p.add_argument("--max-failures", type=int, default=5,
                   help="Abort after N consecutive connection failures.")
    p.add_argument("--user-agent",
                   default="Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0",
                   help="User-Agent header.")
    p.add_argument("--calibrate", action="store_true",
                   help="Auto-calibrate against soft-404 noise before scanning.")
    p.add_argument("--calibrate-count", type=int, default=3,
                   help="Number of random probes for calibration.")
    p.add_argument("--recursive", action="store_true",
                   help="Recurse into discovered directories.")
    p.add_argument("--max-depth", type=int, default=2,
                   help="Maximum recursion depth (with --recursive).")
    p.add_argument("-e", "--extensions", default="",
                   help="Comma-separated extensions to append, e.g. .php,.bak")
    return p.parse_args()


# ---------------------------------------------------------------------------
# Wordlist loading
# ---------------------------------------------------------------------------
def load_wordlist(path):
    """
    Load one entry per line, skipping comments and entries that normalise
    to empty (e.g. a bare '/').

    Normalisation (strip + lstrip('/')) happens first, so a bare '/' becomes
    '' and is dropped by the outer filter rather than becoming an empty
    string that later breaks body.replace().
    """
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            words = [
                w for w in (
                    line.strip().lstrip("/")
                    for line in f
                    if not line.lstrip().startswith("#")
                )
                if w
            ]
    except FileNotFoundError:
        print(f"[!] Wordlist not found: {path}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"[!] Could not read wordlist: {e}", file=sys.stderr)
        sys.exit(1)
    return words


def expand_extensions(words, ext_arg):
    if not ext_arg:
        return words
    exts = [e.strip() for e in ext_arg.split(",") if e.strip()]
    expanded = list(words)
    for w in words:
        for e in exts:
            if not w.endswith(e):
                expanded.append(w + e)
    return expanded


# ---------------------------------------------------------------------------
# URL construction
# ---------------------------------------------------------------------------
def build_url(base, word, placeholder_present):
    if placeholder_present:
        return base.replace("FUZZ", word)
    return f"{base.rstrip('/')}/{word.lstrip('/')}"


# ---------------------------------------------------------------------------
# Response formatting helpers
# ---------------------------------------------------------------------------
def body_preview(res, limit=200):
    try:
        return str(res.json())[:limit]
    except JSONDecodeError:
        text = res.text.strip().replace("\n", " ")
        return text[:limit] + ("..." if len(text) > limit else "")


def word_count(text):
    return len(text.split())


def line_count(text):
    return len(text.splitlines())


# ---------------------------------------------------------------------------
# Calibration signatures
# ---------------------------------------------------------------------------
def _normalise_body(body, request_url, word):
    """
    Replace the meaningful parts of the request that may be echoed in the
    body with stable markers.

    Order matters:
      1. Replace the fuzzed word (covers query-string fuzzing, where path
         replacement would mangle every '/' in the page).
      2. Replace the request path, but only if it is not just '/'
         (otherwise body.replace('/', ...) corrupts the body).
    """
    if word:
        body = body.replace(word, "{FUZZ}")
    path = urlparse(request_url).path or "/"
    if path != "/":
        body = body.replace(path, "{PATH}")
    return body


def _normalise_location(location, request_url, word):
    """Normalise a redirect Location the same way the body is normalised."""
    if not location:
        return ""
    loc = urljoin(request_url, location)
    if word:
        loc = loc.replace(word, "{FUZZ}")
    path = urlparse(loc).path or "/"
    if path != "/":
        loc = loc.replace(path, "{PATH}")
    return loc


def response_signatures(res, request_url, word):
    """
    Return a set of signatures for a response.

    Two signatures are produced so that the noise filter tolerates both
    static and dynamic soft-404s:

      ('hash', status, sha256(normalised_body + normalised_location))
          -- exact match, robust to path- and query-echoing, and to
             redirect-based soft-404s whose Location differs from real
             empty-body redirects.

      ('words', status, word_count)
          -- fallback that tolerates per-request junk (timestamps, CSRF
             tokens, request IDs) which would change the hash every time.
    """
    body = _normalise_body(res.text, request_url, word)
    location = _normalise_location(res.headers.get("Location", ""), request_url, word)
    payload = body + "\x00" + location
    body_hash = hashlib.sha256(payload.encode("utf-8", "ignore")).hexdigest()
    return {
        ("hash",  res.status_code, body_hash),
        ("words", res.status_code, word_count(res.text)),
    }


def calibrate(session, base, placeholder_present, method, timeout, count):
    signatures = set()
    for _ in range(count):
        rand = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
        url = build_url(base, rand, placeholder_present)
        try:
            r = session.request(method=method, url=url,
                                timeout=timeout, allow_redirects=False)
            signatures |= response_signatures(r, url, rand)
            print(f"[*] Calibration probe {rand}: {r.status_code}, {len(r.content)}B")
        except RequestException as e:
            print(f"[!] Calibration probe failed: {e.__class__.__name__}")
    return signatures


# ---------------------------------------------------------------------------
# Fuzzer
# ---------------------------------------------------------------------------
class Fuzzer:
    def __init__(self, args):
        self.args = args
        self.base = args.url.rstrip("/")
        self.placeholder_present = "FUZZ" in args.url
        self.hide_codes = {int(c) for c in args.hide.split(",") if c.strip().isdigit()}
        self.noise_signatures = set()

        self.lock = threading.Lock()
        self.print_lock = threading.Lock()
        self.failures_lock = threading.Lock()
        self.stop_event = threading.Event()

        self.visited = set()
        self.found = []
        self.consecutive_failures = 0

        self.words = expand_extensions(load_wordlist(args.wordlist), args.extensions)

        if args.insecure:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        self.session = requests.Session()
        self.session.verify = not args.insecure
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=args.concurrency,
            pool_maxsize=args.concurrency,
            max_retries=0,
        )
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        self.session.headers["User-Agent"] = args.user_agent

        self.task_queue = Queue()

    # --- helpers ----------------------------------------------------------
    def log(self, *lines):
        """Print a block atomically so thread output cannot interleave."""
        with self.print_lock:
            for ln in lines:
                print(ln)

    def enqueue(self, url, word, depth):
        """Guard every enqueue with visited to prevent re-queueing."""
        with self.lock:
            if url in self.visited:
                return
            self.visited.add(url)
        self.task_queue.put((url, word, depth))

    def enqueue_initial(self):
        for w in self.words:
            self.enqueue(build_url(self.base, w, self.placeholder_present), w, 0)

    # --- classification ---------------------------------------------------
    def is_noise(self, res, url, word):
        if res.status_code in self.hide_codes:
            return True
        if self.args.hide_size is not None and len(res.content) == self.args.hide_size:
            return True
        text = res.text
        if self.args.hide_words is not None and word_count(text) == self.args.hide_words:
            return True
        if self.args.hide_lines is not None and line_count(text) == self.args.hide_lines:
            return True
        if self.noise_signatures:
            if response_signatures(res, url, word) & self.noise_signatures:
                return True
        return False

    # --- recursion detection ----------------------------------------------
    def is_directory(self, url, res):
        """
        A URL is treated as a directory only when:
          - the URL itself ends with '/', OR
          - the response is a redirect whose Location, resolved against the
            request URL, is the same path plus a trailing slash.

        Redirects to '/' or to a different host/path (e.g. login pages,
        http->https upgrades to the site root) do NOT count.
        """
        if url.endswith("/"):
            return True
        if res.status_code in (301, 302, 307, 308):
            loc = urljoin(url, res.headers.get("Location", ""))
            return loc.rstrip("/") == url.rstrip("/") and loc.endswith("/")
        return False

    def enqueue_children(self, parent_url, depth):
        base_child = parent_url.rstrip("/") + "/"
        for w in self.words:
            child = urljoin(base_child, w.lstrip("/"))
            self.enqueue(child, w, depth)

    # --- single request ---------------------------------------------------
    def fetch(self, url, word, depth):
        if self.stop_event.is_set():
            return
        if self.args.delay > 0:
            time.sleep(self.args.delay)

        try:
            res = self.session.request(
                method=self.args.method,
                url=url,
                timeout=self.args.timeout,
                allow_redirects=self.args.allow_redirects,
            )
        except (ConnectTimeout, RequestsConnectionError) as e:
            with self.failures_lock:
                self.consecutive_failures += 1
                n = self.consecutive_failures
            self.log(f"[!] {word}: {e.__class__.__name__}")
            if n >= self.args.max_failures:
                self.log(f"\n[!] {n} consecutive connection failures — aborting.")
                self.stop_event.set()
            return
        except ReadTimeout:
            self.log(f"[!] {word}: read timeout")
            return
        except RequestException as e:
            self.log(f"[!] {word}: {e.__class__.__name__}")
            return

        with self.failures_lock:
            self.consecutive_failures = 0

        if self.is_noise(res, url, word):
            return

        location = res.headers.get("Location", "")
        size = len(res.content)
        wc = word_count(res.text)
        lc = line_count(res.text)
        preview = body_preview(res)

        block = [f"[+] [{res.status_code}] {url}",
                 f"    size={size}B  words={wc}  lines={lc}"
                 + (f"  -> {location}" if location else "")]
        if preview:
            block.append(f"    {preview}")
        block.append("-" * 60)
        self.log(*block)

        with self.lock:
            self.found.append({"url": url, "status": res.status_code, "size": size})

        if (self.args.recursive
                and depth < self.args.max_depth
                and res.status_code in (200, 301, 302, 307, 308, 403)
                and self.is_directory(url, res)):
            self.enqueue_children(url, depth + 1)

    # --- driver -----------------------------------------------------------
    def run(self):
        print(f"[*] Target       : {self.base}")
        print(f"[*] Method       : {self.args.method}")
        print(f"[*] Wordlist     : {self.args.wordlist} "
              f"({len(self.words)} entries after extension expansion)")
        print(f"[*] Concurrency  : {self.args.concurrency}")
        print(f"[*] Timeout      : {self.args.timeout}s  Delay: {self.args.delay}s")
        print(f"[*] TLS verify   : {'off (-k)' if self.args.insecure else 'on'}")
        print(f"[*] Hide codes   : {sorted(self.hide_codes) or 'none'}")
        print(f"[*] Hide size/words/lines: "
              f"{self.args.hide_size}/{self.args.hide_words}/{self.args.hide_lines}")
        print(f"[*] Recursive    : {self.args.recursive} (max depth {self.args.max_depth})")
        print("-" * 60)

        if self.args.calibrate:
            print("[*] Running calibration probes...")
            self.noise_signatures = calibrate(
                self.session, self.base, self.placeholder_present,
                self.args.method, self.args.timeout, self.args.calibrate_count,
            )
            if self.noise_signatures:
                hash_sigs = sum(1 for s in self.noise_signatures if s[0] == "hash")
                word_sigs = sum(1 for s in self.noise_signatures if s[0] == "words")
                print(f"[*] Noise signatures: {hash_sigs} hash, {word_sigs} word-count")
            print("-" * 60)

        self.enqueue_initial()

        while not self.stop_event.is_set():
            batch = []
            while not self.task_queue.empty():
                batch.append(self.task_queue.get())
            if not batch:
                break

            with ThreadPoolExecutor(max_workers=self.args.concurrency) as pool:
                futures = [pool.submit(self.fetch, url, word, depth)
                           for url, word, depth in batch]
                try:
                    for _ in as_completed(futures):
                        pass
                except KeyboardInterrupt:
                    # Stop workers and cancel whatever is still queued.
                    # wait=False returns as soon as running tasks finish
                    # (at most -c of them), not after every queued task.
                    self.stop_event.set()
                    pool.shutdown(wait=False, cancel_futures=True)
                    raise

        print(f"\n[*] Done. {len(self.found)} interesting responses found.")
        return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main():
    args = parse_args()
    fuzzer = Fuzzer(args)
    try:
        sys.exit(fuzzer.run())
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    main()
