"""Tests for the storage server (server/server.py). Standard library only.

    python3 -m unittest discover -s tests -v

Each test class starts its own copy of the server on a free port with an empty data folder,
so nothing here touches a real CodeDrop.
"""
import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest

SERVER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server", "server.py")
ORIGIN = "https://example.test"
BLOB = {"v": 1, "salt": "c2FsdA==", "iv": "aXY=", "ct": "Y2lwaGVydGV4dA==", "at": "2026-01-01T00:00:00.000Z"}
PUB = {"kty": "RSA", "n": "test-modulus", "e": "AQAB", "alg": "RSA-OAEP-256", "ext": True, "key_ops": ["encrypt"]}


def key(n):
    """A well-formed auth key (64 hex characters). Different n, different key."""
    return hashlib.sha256(str(n).encode()).hexdigest()


class ServerCase(unittest.TestCase):
    """Starts the real server as a separate process, as it runs in production."""

    seed = None   # optional: called with the data folder before the server starts

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        if cls.seed:
            cls.seed(cls.tmp.name)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        env = dict(os.environ, STATE_DIRECTORY=cls.tmp.name, CODEDROP_PORT=str(cls.port), CODEDROP_ORIGIN=ORIGIN)
        cls.proc = subprocess.Popen([sys.executable, SERVER], env=env)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("the server did not start")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=5)
        cls.tmp.cleanup()

    def setUp(self):
        # The server limits attempts per visitor address. Give every test its own address.
        self.ip = "10.%d.%d.%d" % (hash(self.id()) % 250, id(self) % 250, time.time_ns() % 250)

    def call(self, method, path, auth=None, body=None, ip=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"CF-Connecting-IP": ip or self.ip}
        if auth:
            headers["Authorization"] = "Bearer " + auth
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        if data is not None:
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=headers)
        res = conn.getresponse()
        text = res.read().decode()
        conn.close()
        return res.status, (json.loads(text) if text else None), dict(res.getheaders())

    def files(self):
        return sorted(os.listdir(os.path.join(self.tmp.name, "drops")))


class TestBoxes(ServerCase):
    def test_health(self):
        status, data, _ = self.call("GET", "/health")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertFalse(data["master"])
        self.assertRegex(data["version"], r"^\d+\.\d+\.\d+$")

    def test_unknown_password_opens_nothing(self):
        status, data, _ = self.call("GET", "/drop", auth=key("nobody"))
        self.assertEqual((status, data), (404, {"state": "none"}))

    def test_create_read_update_delete(self):
        k = key("crud")
        self.assertEqual(self.call("POST", "/drop", auth=k, body=BLOB)[0], 200)
        self.assertEqual(self.call("GET", "/drop", auth=k)[1], BLOB)
        newer = dict(BLOB, ct="bmV3ZXI=", at="2026-02-02T00:00:00.000Z")
        self.assertEqual(self.call("PUT", "/drop", auth=k, body=newer)[0], 200)
        self.assertEqual(self.call("GET", "/drop", auth=k)[1], newer)
        self.assertEqual(self.call("DELETE", "/drop", auth=k)[0], 200)
        self.assertEqual(self.call("GET", "/drop", auth=k)[0], 404)

    def test_a_different_password_cannot_read_change_or_delete(self):
        mine, theirs = key("mine"), key("theirs")
        self.call("POST", "/drop", auth=mine, body=BLOB)
        self.assertEqual(self.call("GET", "/drop", auth=theirs)[0], 404)
        self.assertEqual(self.call("PUT", "/drop", auth=theirs, body=BLOB)[0], 404)
        self.assertEqual(self.call("DELETE", "/drop", auth=theirs)[0], 404)
        self.assertEqual(self.call("GET", "/drop", auth=mine)[1], BLOB)

    def test_a_password_already_in_use_cannot_be_created_again(self):
        k = key("twice")
        self.assertEqual(self.call("POST", "/drop", auth=k, body=BLOB)[0], 200)
        status, data, _ = self.call("POST", "/drop", auth=k, body=dict(BLOB, ct="b3RoZXI="))
        self.assertEqual((status, data), (409, {"error": "exists"}))
        self.assertEqual(self.call("GET", "/drop", auth=k)[1], BLOB, "the first box must be untouched")

    def test_saving_to_a_box_that_does_not_exist_is_refused(self):
        self.assertEqual(self.call("PUT", "/drop", auth=key("never made"), body=BLOB)[0], 404)

    def test_missing_or_malformed_key_is_refused(self):
        for auth in (None, "short", "g" * 64, key("x").upper(), key("x") + "0"):
            status, data, _ = self.call("GET", "/drop", auth=auth)
            self.assertEqual((status, data), (400, {"error": "bad key"}), auth)

    def test_only_well_formed_boxes_are_stored(self):
        k = key("shape")
        bad = [
            {"v": 1},                                              # fields missing
            dict(BLOB, extra="field"),                             # unknown field
            dict(BLOB, ct=123),                                    # wrong type
            dict(BLOB, m={"k": "a", "iv": "b"}, mid="x"),          # master copy incomplete
            dict(BLOB, m={"k": "a", "iv": "b", "ct": "c"}),        # master copy without its id
            ["not", "an", "object"],
        ]
        for body in bad:
            self.assertEqual(self.call("POST", "/drop", auth=k, body=body)[0], 400, body)
        self.assertEqual(self.call("POST", "/drop", auth=k, raw=b"{not json")[0], 400)
        self.assertEqual(self.call("GET", "/drop", auth=k)[0], 404, "nothing bad was stored")
        with_copy = dict(BLOB, m={"k": "a", "iv": "b", "ct": "c"}, mid="abc")
        self.assertEqual(self.call("POST", "/drop", auth=k, body=with_copy)[0], 200)
        self.assertEqual(self.call("GET", "/drop", auth=k)[1], with_copy)

    def test_oversized_and_empty_bodies_are_refused(self):
        k = key("big")
        self.assertEqual(self.call("POST", "/drop", auth=k, body=dict(BLOB, ct="A" * 300_001))[0], 413)
        self.assertEqual(self.call("POST", "/drop", auth=k, raw=b"")[0], 413)
        self.assertEqual(self.call("POST", "/drop", auth=k, body=dict(BLOB, ct="A" * 200_000))[0], 200)

    def test_unknown_paths(self):
        self.assertEqual(self.call("GET", "/nope", auth=key("p"))[0], 404)
        self.assertEqual(self.call("POST", "/health", auth=key("p"), body=BLOB)[0], 404)

    def test_only_a_hash_of_the_key_reaches_the_disk(self):
        k = key("on disk")
        self.call("POST", "/drop", auth=k, body=BLOB)
        self.assertIn(hashlib.sha256(k.encode()).hexdigest() + ".json", self.files())
        for root, _, names in os.walk(self.tmp.name):
            for name in names:
                self.assertNotIn(k, name)
                with open(os.path.join(root, name), encoding="utf-8") as f:
                    self.assertNotIn(k, f.read())

    def test_cors_allows_only_the_configured_page(self):
        status, _, headers = self.call("OPTIONS", "/drop")
        self.assertEqual(status, 204)
        self.assertEqual(headers["Access-Control-Allow-Origin"], ORIGIN)
        for method in ("GET", "POST", "PUT", "DELETE"):
            self.assertIn(method, headers["Access-Control-Allow-Methods"])
        self.assertIn("Authorization", headers["Access-Control-Allow-Headers"])
        _, _, headers = self.call("GET", "/health")
        self.assertEqual(headers["Access-Control-Allow-Origin"], ORIGIN)
        self.assertEqual(headers["Cache-Control"], "no-store")


class TestLimits(ServerCase):
    def test_ten_wrong_passwords_lock_that_visitor_out(self):
        for i in range(10):
            self.assertEqual(self.call("GET", "/drop", auth=key("guess %d" % i))[0], 404)
        status, data, _ = self.call("GET", "/drop", auth=key("guess 11"))
        self.assertEqual((status, data), (429, {"error": "too many attempts"}))
        # ...but not anyone else.
        self.assertEqual(self.call("GET", "/drop", auth=key("someone else"), ip="10.9.9.9")[0], 404)

    def test_new_boxes_per_visitor_are_limited(self):
        for i in range(10):
            self.assertEqual(self.call("POST", "/drop", auth=key("mine %d" % i), body=BLOB)[0], 200)
        status, data, _ = self.call("POST", "/drop", auth=key("mine 11"), body=BLOB)
        self.assertEqual((status, data), (429, {"error": "too many new drops"}))


class TestFull(ServerCase):
    def test_the_server_stops_at_fifty_boxes(self):
        made = 0
        for visitor in range(5):
            for i in range(10):
                status = self.call("POST", "/drop", auth=key("box %d" % made), body=BLOB, ip="10.1.1.%d" % visitor)[0]
                self.assertEqual(status, 200)
                made += 1
        status, data, _ = self.call("POST", "/drop", auth=key("one too many"), body=BLOB, ip="10.1.2.1")
        self.assertEqual((status, data), (507, {"error": "full"}))
        self.assertEqual(len(self.files()), 50)
        # Existing boxes still work when it is full.
        self.assertEqual(self.call("PUT", "/drop", auth=key("box 0"), body=BLOB, ip="10.1.2.2")[0], 200)


class TestMaster(ServerCase):
    """These run in name order and build on each other."""

    MASTER = key("the master")
    PRIV = dict(BLOB, ct="cHJpdmF0ZQ==")

    def test_1_no_master_at_first(self):
        self.assertEqual(self.call("GET", "/master/pub")[0], 404)
        self.assertEqual(self.call("GET", "/master/drops", auth=self.MASTER)[0], 404)
        self.call("POST", "/drop", auth=key("early box"), body=BLOB)

    def test_2_setting_the_master(self):
        for bad in ({"pub": PUB}, {"pub": "text", "priv": self.PRIV}, {"pub": PUB, "priv": {"v": 1}}):
            self.assertEqual(self.call("POST", "/master", auth=self.MASTER, body=bad)[0], 400)
        taken = key("early box")
        self.assertEqual(self.call("POST", "/master", auth=taken, body={"pub": PUB, "priv": self.PRIV})[0], 409,
                         "a box password cannot become the master")
        self.assertEqual(self.call("POST", "/master", auth=self.MASTER, body={"pub": PUB, "priv": self.PRIV})[0], 200)
        self.assertTrue(self.call("GET", "/health")[1]["master"])
        status, data, _ = self.call("GET", "/master/pub")
        self.assertEqual(status, 200)
        self.assertEqual(data["pub"], PUB)
        self.assertEqual(data["mid"], hashlib.sha256(PUB["n"].encode()).hexdigest()[:16])
        self.assertNotIn("priv", data, "the public endpoint must not hand out the private half")

    def test_3_the_master_can_be_set_only_once(self):
        status, data, _ = self.call("POST", "/master", auth=key("a second master"), body={"pub": PUB, "priv": self.PRIV})
        self.assertEqual((status, data), (409, {"error": "exists"}))

    def test_4_master_password_opens_the_master_record(self):
        status, data, _ = self.call("GET", "/drop", auth=self.MASTER)
        self.assertEqual(status, 200)
        self.assertTrue(data["master"])
        self.assertEqual(data["priv"], self.PRIV)
        self.assertEqual(self.call("POST", "/drop", auth=self.MASTER, body=BLOB)[0], 409,
                         "the master password cannot also be a box")

    def test_5_only_the_master_can_list_and_delete_boxes(self):
        with_copy = dict(BLOB, m={"k": "a", "iv": "b", "ct": "c"}, mid="abc")
        self.call("POST", "/drop", auth=key("late box"), body=with_copy)
        outsider = key("not the master")
        self.assertEqual(self.call("GET", "/master/drops", auth=outsider)[0], 404)
        self.assertEqual(self.call("DELETE", "/master/drops", auth=outsider)[0], 404)
        self.assertEqual(self.call("GET", "/master/drops")[0], 400)

        status, data, _ = self.call("GET", "/master/drops", auth=self.MASTER)
        self.assertEqual(status, 200)
        boxes = {b["id"]: b for b in data["drops"]}
        early = hashlib.sha256(key("early box").encode()).hexdigest()
        late = hashlib.sha256(key("late box").encode()).hexdigest()
        self.assertEqual(set(boxes), {early, late})
        self.assertIsNone(boxes[early]["m"], "a box saved before the master has no copy")
        self.assertEqual(boxes[late]["m"], with_copy["m"])
        for b in data["drops"]:
            self.assertEqual(set(b), {"id", "at", "mid", "m"}, "the list must not include the boxes' own ciphertext")

        self.assertEqual(self.call("DELETE", "/master/drops/" + early, auth=outsider)[0], 404)
        self.assertEqual(self.call("DELETE", "/master/drops/not-a-box-id", auth=self.MASTER)[0], 404)
        self.assertEqual(self.call("DELETE", "/master/drops/..%2f..%2fmaster", auth=self.MASTER)[0], 404)
        self.assertEqual(self.call("DELETE", "/master/drops/" + early, auth=self.MASTER)[0], 200)
        self.assertEqual(self.call("GET", "/drop", auth=key("early box"))[0], 404)
        self.assertEqual(self.call("GET", "/drop", auth=key("late box"))[0], 200)

    def test_6_delete_all_keeps_the_master(self):
        status, data, _ = self.call("DELETE", "/master/drops", auth=self.MASTER)
        self.assertEqual((status, data), (200, {"deleted": 1}))
        self.assertEqual(self.files(), [])
        self.assertTrue(self.call("GET", "/health")[1]["master"])


class TestUpgradeFromOldLayout(ServerCase):
    """v2 and v3 kept a single box as auth.sha256 + drop.json. It must still open after an upgrade."""

    OLD = key("the old single box")

    @staticmethod
    def seed(folder):
        with open(os.path.join(folder, "auth.sha256"), "w") as f:
            f.write(hashlib.sha256(TestUpgradeFromOldLayout.OLD.encode()).hexdigest())
        with open(os.path.join(folder, "drop.json"), "w") as f:
            json.dump(BLOB, f)

    def test_the_old_box_is_carried_over_and_the_originals_kept(self):
        self.assertEqual(self.call("GET", "/drop", auth=self.OLD)[1], BLOB)
        names = os.listdir(self.tmp.name)
        self.assertIn("auth.sha256.migrated", names)
        self.assertIn("drop.json.migrated", names)


if __name__ == "__main__":
    unittest.main()
