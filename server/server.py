#!/usr/bin/env python3
"""CodeDrop storage server v4.0.0

Each password has its own drop. The browser turns a password into an auth key
and does all the encryption; this server never sees a password or plain text.
Standard library only, no dependencies.

  GET    /drop   -> the drop for this auth key (404 if there is none)
  POST   /drop   -> create a new drop for this auth key
  PUT    /drop   -> replace the drop for this auth key
  DELETE /drop   -> remove the drop for this auth key
  GET    /health -> "ok"
"""
import hashlib
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "4.0.0"
HOST, PORT = "127.0.0.1", int(os.environ.get("CODEDROP_PORT", "8377"))
ORIGIN = os.environ.get("CODEDROP_ORIGIN", "https://brandonshev.github.io")
DATA = os.environ.get("STATE_DIRECTORY", "/var/lib/codedrop")
DROPS = os.path.join(DATA, "drops")
MAX_BODY = 200_000                  # bytes per drop
MAX_DROPS = 50                      # hard cap, so this can never fill the disk
MAX_FAILS, FAIL_WINDOW = 10, 300    # wrong passwords per IP per 5 minutes
MAX_CREATES, CREATE_WINDOW = 10, 3600   # new drops per IP per hour
KEY_RE = re.compile(r"^[0-9a-f]{64}$")
BLOB_KEYS = {"v", "salt", "iv", "ct", "at"}

fails, creates = {}, {}   # ip -> [timestamps]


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


def migrate():
    """v2/v3 kept one drop as auth.sha256 + drop.json. Move it into drops/."""
    old_hash, old_drop = os.path.join(DATA, "auth.sha256"), os.path.join(DATA, "drop.json")
    h, blob = read(old_hash), read(old_drop)
    if h and KEY_RE.match(h.strip()):
        if blob:
            write(os.path.join(DROPS, h.strip() + ".json"), blob)
        for p in (old_hash, old_drop):   # keep the originals as a backup
            if os.path.exists(p):
                os.replace(p, p + ".migrated")


def recent(table, ip, window):
    now = time.time()
    table[ip] = [t for t in table.get(ip, []) if now - t < window]
    if len(table) > 5000:
        table.clear()
    return table.get(ip, [])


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

    def path_for_key(self):
        """File for this request's auth key, or None after answering with an error."""
        if self.path != "/drop":
            self.send(404, {"error": "not found"})
            return None
        h = self.headers.get("Authorization", "")
        key = h[7:] if h.startswith("Bearer ") else ""
        if not KEY_RE.match(key):
            self.send(400, {"error": "bad key"})
            return None
        if len(recent(fails, self.ip(), FAIL_WINDOW)) >= MAX_FAILS:
            self.send(429, {"error": "too many attempts"})
            return None
        # The file name is a hash of the key, so the files alone cannot be used to log in.
        return os.path.join(DROPS, hashlib.sha256(key.encode()).hexdigest() + ".json")

    def missing(self):
        fails.setdefault(self.ip(), []).append(time.time())
        self.send(404, {"state": "none"})

    def body(self):
        """The posted blob as text, or None after answering with an error."""
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if n <= 0 or n > MAX_BODY:
            self.send(413, {"error": "too large"})
            return None
        try:
            blob = json.loads(self.rfile.read(n))
            assert isinstance(blob, dict) and set(blob) == BLOB_KEYS
            assert all(isinstance(blob[k], str) for k in ("salt", "iv", "ct", "at"))
        except Exception:
            self.send(400, {"error": "bad body"})
            return None
        return json.dumps(blob)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", ORIGIN)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if self.path == "/health":
            return self.send(200, {"ok": True, "version": VERSION})
        p = self.path_for_key()
        if not p:
            return
        blob = read(p)
        if blob is None:
            return self.missing()
        self.send(200, json.loads(blob))

    def do_POST(self):   # create
        p = self.path_for_key()
        if not p:
            return
        blob = self.body()
        if blob is None:
            return
        if os.path.exists(p):
            return self.send(409, {"error": "exists"})
        if len(recent(creates, self.ip(), CREATE_WINDOW)) >= MAX_CREATES:
            return self.send(429, {"error": "too many new drops"})
        if len([f for f in os.listdir(DROPS) if f.endswith(".json")]) >= MAX_DROPS:
            return self.send(507, {"error": "full"})
        creates.setdefault(self.ip(), []).append(time.time())
        write(p, blob)
        self.send(200, {"created": True})

    def do_PUT(self):    # update
        p = self.path_for_key()
        if not p:
            return
        blob = self.body()
        if blob is None:
            return
        if not os.path.exists(p):
            return self.missing()
        write(p, blob)
        self.send(200, {"saved": True})

    def do_DELETE(self):
        p = self.path_for_key()
        if not p:
            return
        if not os.path.exists(p):
            return self.missing()
        os.remove(p)
        self.send(200, {"deleted": True})


if __name__ == "__main__":
    os.makedirs(DROPS, exist_ok=True)
    migrate()
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
