# api-fuzzer

A small, dependency-light HTTP path fuzzer for API endpoint discovery.
Written in Python, built around `requests`, with calibration, concurrency,
recursion, and multi-dimensional response filtering.

It is designed for **authorized testing only** — lab boxes, CTF targets,
OWASP Juice Shop, DVWA, or systems you own or have explicit written
permission to test.

## Why this exists

Most small fuzzers filter only on `status != 404`. That fails on modern
targets, where non-existent paths often return `200 OK` with a generic
error page (soft-404s), or `500` with a fixed error body. A naive filter
either reports everything or reports nothing.

This tool sends a few random probes first to learn the target's "not found"
signature, then suppresses anything matching it. On OWASP Juice Shop, that
distinction is the difference between 12 reported hits (all noise) and 11
genuine endpoints, including three auth-protected routes and one endpoint
returning a malformed internal error.

## Features

- **Calibration** against soft-404s, using both an exact body hash
  (normalized for path- and query-echoing) and a word-count fallback for
  dynamic pages.
- **Concurrency** with a shared connection pool (`-c`, default 20).
- **Multi-dimensional filtering**: status code, byte size, word count,
  line count (`--hide`, `--hide-size`, `--hide-words`, `--hide-lines`).
- **Recursion** into discovered directories (`--recursive`,
  `--max-depth`), with redirect-based directory confirmation that
  ignores login-page and http→https redirects.
- **Extension expansion** (`-e .php,.bak`).
- **TLS verification toggle** for self-signed lab targets (`-k`).
- **Placeholder fuzzing** anywhere in the URL (`FUZZ`), including query
  strings (`?q=FUZZ`).
- **Clean interrupt handling** — Ctrl+C stops within a few in-flight
  requests, not after the whole wordlist drains.
- **Graceful abort** after N consecutive connection failures
  (`--max-failures`, default 5).

## Install

```bash
git clone https://github.com/<your-user>/api-fuzzer.git
cd api-fuzzer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
