#!/usr/bin/env python3
"""CodeDrop storage server v2.0.0

Stores one encrypted blob. The browser does all encryption; this server never
sees the password or the plain text. Standard library only, no dependencies.

  GET /drop   -> the stored blob (needs the auth key)
  PUT /drop   -> replace the blob (needs the auth key; the first PUT claims it)
  GET /health -> "ok"
"""
import hashlib
import hmac
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "2.0.0"
HOST, PORT = "127.0.0.1", int(os.environ.get("CODEDROP_PORT", "8377"))
ORIGIN = os.environ.get("CODEDROP_ORIGIN", "https://brandonshev.github.io")
DATA = os.environ.get("STATE_DIRECTORY", "/var/lib/codedrop")
HASH_FILE = os.path.join(DATA, "auth.sha256")
DROP_FILE = os.path.join(DATA, "drop.json")
MAX_BODY = 200_000            # bytes
MAX_FAILS, FAIL_WINDOW = 10, 300   # wrong passwords per IP per 5 minutes
KEY_RE = re.compile(r"^[0-9a-f]{64}$")
BLOB_KEYS = {"v", "salt", "iv", "ct", "at"}

fails = {}   # ip -> [timestamps]


def read(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None


def write(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


class Handler(BaseHTTPRequestHandler):
    server_version = "CodeDrop/" + VERSION
    timeout = 15

    def log_message(self, *a):   # keep the journal quiet
        pass

    def send(self, code, obj=None):
        body = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Access-Control-Allow-Origin", ORIGIN)
        self.send_header("Vary", "Origin")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def ip(self):
        return self.headers.get("CF-Connecting-IP") or self.client_address[0]

    def blocked(self):
        now = time.time()
        recent = [t for t in fails.get(self.ip(), []) if now - t < FAIL_WINDOW]
        fails[self.ip()] = recent
        if len(fails) > 5000:
            fails.clear()
        return len(recent) >= MAX_FAILS

    def key(self):
        """The auth key from the request, or None if missing/malformed."""
        h = self.headers.get("Authorization", "")
        k = h[7:] if h.startswith("Bearer ") else ""
        return k if KEY_RE.match(k) else None

    def check(self, key):
        """True/False against the stored hash; None when nothing is claimed yet."""
        stored = read(HASH_FILE)
        if stored is None:
            return None
        ok = hmac.compare_digest(stored.strip(), hashlib.sha256(key.encode()).hexdigest())
        if not ok:
            fails.setdefault(self.ip(), []).append(time.time())
        return ok

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", ORIGIN)
        self.send_header("Access-Control-Allow-Methods", "GET, PUT, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Max-Age", "86400")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if self.path == "/health":
            return self.send(200, {"ok": True, "version": VERSION})
        if self.path != "/drop":
            return self.send(404, {"error": "not found"})
        key = self.key()
        if key is None:
            return self.send(400, {"error": "bad key"})
        if self.blocked():
            return self.send(429, {"error": "too many attempts"})
        ok = self.check(key)
        if ok is None:
            return self.send(404, {"state": "unclaimed"})
        if not ok:
            return self.send(401, {"error": "wrong password"})
        blob = read(DROP_FILE)
        self.send(200, json.loads(blob) if blob else {"empty": True})

    def do_PUT(self):
        if self.path != "/drop":
            return self.send(404, {"error": "not found"})
        key = self.key()
        if key is None:
            return self.send(400, {"error": "bad key"})
        if self.blocked():
            return self.send(429, {"error": "too many attempts"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if n <= 0 or n > MAX_BODY:
            return self.send(413, {"error": "too large"})
        try:
            blob = json.loads(self.rfile.read(n))
            assert isinstance(blob, dict) and set(blob) == BLOB_KEYS
            assert all(isinstance(blob[k], str) for k in ("salt", "iv", "ct", "at"))
        except Exception:
            return self.send(400, {"error": "bad body"})
        ok = self.check(key)
        if ok is False:
            return self.send(401, {"error": "wrong password"})
        if ok is None:   # first save sets the password
            write(HASH_FILE, hashlib.sha256(key.encode()).hexdigest())
        write(DROP_FILE, json.dumps(blob))
        self.send(200, {"saved": True})


if __name__ == "__main__":
    os.makedirs(DATA, exist_ok=True)
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
