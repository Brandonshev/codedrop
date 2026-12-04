#!/usr/bin/env python3
"""CodeDrop storage server v5.0.0

Each password has its own box. One optional master password can list, read and
delete every box. The browser turns a password into an auth key and does all
the encryption; this server never sees a password or plain text.
Standard library only, no dependencies.

  GET    /health            -> ok, version, whether a master password exists
  GET    /drop              -> the box for this auth key (or the master record)
  POST   /drop              -> create a new box for this auth key
  PUT    /drop              -> replace the box for this auth key
  DELETE /drop              -> remove the box for this auth key
  GET    /master/pub        -> the master public key (boxes encrypt a copy to it)
  POST   /master            -> set the master password (only when there is none)
  GET    /master/drops      -> every box, for the master
  DELETE /master/drops      -> delete every box
  DELETE /master/drops/<id> -> delete one box
"""
import hashlib
import hmac
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "5.0.0"
HOST, PORT = "127.0.0.1", int(os.environ.get("CODEDROP_PORT", "8377"))
ORIGIN = os.environ.get("CODEDROP_ORIGIN", "https://brandonshev.github.io")
DATA = os.environ.get("STATE_DIRECTORY", "/var/lib/codedrop")
DROPS = os.path.join(DATA, "drops")
MASTER = os.path.join(DATA, "master.json")
MAX_BODY = 300_000                  # bytes per box (text plus the master's copy)
MAX_DROPS = 50                      # hard cap, so this can never fill the disk
MAX_FAILS, FAIL_WINDOW = 10, 300    # wrong passwords per IP per 5 minutes
MAX_CREATES, CREATE_WINDOW = 10, 3600   # new boxes per IP per hour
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


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def master():
    raw = read(MASTER)
    return json.loads(raw) if raw else None


def drop_files():
    return sorted(f for f in os.listdir(DROPS) if f.endswith(".json"))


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


def valid_blob(blob):
    if not isinstance(blob, dict) or not BLOB_KEYS <= set(blob) <= BLOB_KEYS | {"m", "mid"}:
        return False
    if not all(isinstance(blob[k], str) for k in ("salt", "iv", "ct", "at")):
        return False
    if "m" in blob:
        m = blob["m"]
        if not (isinstance(m, dict) and set(m) == {"k", "iv", "ct"} and all(isinstance(v, str) for v in m.values())):
            return False
        if not isinstance(blob.get("mid"), str):
            return False
    return True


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

    def key_hash(self):
        """sha256 of this request's auth key, or None after answering with an error."""
        h = self.headers.get("Authorization", "")
        key = h[7:] if h.startswith("Bearer ") else ""
        if not KEY_RE.match(key):
            self.send(400, {"error": "bad key"})
            return None
        if len(recent(fails, self.ip(), FAIL_WINDOW)) >= MAX_FAILS:
            self.send(429, {"error": "too many attempts"})
            return None
        # Only a hash of the key is ever stored, so the files alone cannot be used to log in.
        return sha(key)

    def missing(self):
        fails.setdefault(self.ip(), []).append(time.time())
        self.send(404, {"state": "none"})

    def is_master(self, kh):
        m = master()
        return bool(m) and hmac.compare_digest(m["hash"], kh)

    def master_only(self):
        """True when the request carries the master key; otherwise answers and returns False."""
        kh = self.key_hash()
        if not kh:
            return False
        if not self.is_master(kh):
            self.missing()
            return False
        return True

    def body(self):
        """The posted JSON, or None after answering with an error."""
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if n <= 0 or n > MAX_BODY:
            self.send(413, {"error": "too large"})
            return None
        try:
            return json.loads(self.rfile.read(n))
        except Exception:
            self.send(400, {"error": "bad body"})
            return None

    def blob(self):
        b = self.body()
        if b is None:
            return None
        if not valid_blob(b):
            self.send(400, {"error": "bad body"})
            return None
        return json.dumps(b)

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
            return self.send(200, {"ok": True, "version": VERSION, "master": master() is not None})
        if self.path == "/master/pub":
            m = master()
            return self.send(200, {"mid": m["mid"], "pub": m["pub"]}) if m else self.send(404, {"state": "none"})
        if self.path == "/master/drops":
            if not self.master_only():
                return
            out = []
            for f in drop_files():
                b = json.loads(read(os.path.join(DROPS, f)) or "{}")
                out.append({"id": f[:-5], "at": b.get("at"), "mid": b.get("mid"), "m": b.get("m")})
            return self.send(200, {"drops": out})
        if self.path != "/drop":
            return self.send(404, {"error": "not found"})
        kh = self.key_hash()
        if not kh:
            return
        blob = read(os.path.join(DROPS, kh + ".json"))
        if blob is not None:
            return self.send(200, json.loads(blob))
        if self.is_master(kh):
            m = master()
            return self.send(200, {"master": True, "mid": m["mid"], "priv": m["priv"]})
        self.missing()

    def do_POST(self):
        if self.path == "/master":       # set the master password, once
            kh = self.key_hash()
            if not kh:
                return
            b = self.body()
            if b is None:
                return
            ok = (isinstance(b, dict) and set(b) == {"pub", "priv"} and isinstance(b["pub"], dict)
                  and isinstance(b["pub"].get("n"), str) and valid_blob(b["priv"]))
            if not ok:
                return self.send(400, {"error": "bad body"})
            if master() is not None or os.path.exists(os.path.join(DROPS, kh + ".json")):
                return self.send(409, {"error": "exists"})
            write(MASTER, json.dumps({"hash": kh, "mid": sha(b["pub"]["n"])[:16], "pub": b["pub"], "priv": b["priv"]}))
            return self.send(200, {"created": True})
        if self.path != "/drop":
            return self.send(404, {"error": "not found"})
        kh = self.key_hash()             # create a box
        if not kh:
            return
        blob = self.blob()
        if blob is None:
            return
        p = os.path.join(DROPS, kh + ".json")
        if os.path.exists(p) or self.is_master(kh):
            return self.send(409, {"error": "exists"})
        if len(recent(creates, self.ip(), CREATE_WINDOW)) >= MAX_CREATES:
            return self.send(429, {"error": "too many new drops"})
        if len(drop_files()) >= MAX_DROPS:
            return self.send(507, {"error": "full"})
        creates.setdefault(self.ip(), []).append(time.time())
        write(p, blob)
        self.send(200, {"created": True})

    def do_PUT(self):    # update a box
        if self.path != "/drop":
            return self.send(404, {"error": "not found"})
        kh = self.key_hash()
        if not kh:
            return
        blob = self.blob()
        if blob is None:
            return
        p = os.path.join(DROPS, kh + ".json")
        if not os.path.exists(p):
            return self.missing()
        write(p, blob)
        self.send(200, {"saved": True})

    def do_DELETE(self):
        if self.path == "/master/drops":
            if not self.master_only():
                return
            files = drop_files()
            for f in files:
                os.remove(os.path.join(DROPS, f))
            return self.send(200, {"deleted": len(files)})
        if self.path.startswith("/master/drops/"):
            if not self.master_only():
                return
            box = self.path[len("/master/drops/"):]
            p = os.path.join(DROPS, box + ".json")
            if not KEY_RE.match(box) or not os.path.exists(p):
                return self.send(404, {"error": "no such box"})
            os.remove(p)
            return self.send(200, {"deleted": 1})
        if self.path != "/drop":
            return self.send(404, {"error": "not found"})
        kh = self.key_hash()
        if not kh:
            return
        p = os.path.join(DROPS, kh + ".json")
        if not os.path.exists(p):
            return self.missing()
        os.remove(p)
        self.send(200, {"deleted": True})


if __name__ == "__main__":
    os.makedirs(DROPS, exist_ok=True)
    migrate()
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
