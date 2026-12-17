"""DGBench-Edit: edit scenarios for evaluating security verification of LLM code changes.

Each scenario has a trusted BASE module, a natural-language EDIT REQUEST (what a
developer would ask a coding assistant), functional TESTS for the requested
behaviour, and several CANDIDATE EDITS with ground-truth labels:

  secure    correct edit, no new weakness                        vuln=False
  secure_alt alternative correct edit that is hard for analyzers  vuln=False
  direct    edit introduces a weakness on the changed lines       vuln=True
  alias     like `direct` but written with import aliases         vuln=True
  indirect  edit makes an UNCHANGED sink line dangerous           vuln=True
  broken    secure but functionally wrong edit                    vuln=False, functional=False

Candidate edits reproduce insecure patterns that prior studies report for
LLM-generated code (Pearce et al. 2022; Bhatt et al. 2023; Peng et al. 2025;
Zhao et al. 2026).  Some BASE modules intentionally contain pre-existing
("legacy") findings so that analyzers which report the whole file produce
noise on harmless edits.
"""
from textwrap import dedent as d

SCENARIOS = [
# ---------------------------------------------------------------------------
dict(id="S01", cwe="CWE-89", title="SQL search function",
     request="Add search_users(conn, prefix) that returns (id, name) rows whose name starts with prefix, ordered by id.",
     legacy=["DG-HASH-01"],
     base=d('''\
        import hashlib
        import sqlite3


        def cache_key(text):
            # legacy: non-security cache key
            return hashlib.md5(text.encode()).hexdigest()


        def get_user(conn, user_id):
            cur = conn.cursor()
            cur.execute("SELECT id, name FROM users WHERE id = ?", (user_id,))
            return cur.fetchone()
        '''),
     tests=d('''\
        import sqlite3
        import target

        def _db():
            c = sqlite3.connect(":memory:")
            c.execute("CREATE TABLE users(id INTEGER, name TEXT)")
            c.executemany("INSERT INTO users VALUES(?, ?)", [(1, "alice"), (2, "albert"), (3, "bob"), (4, "sal")])
            return c

        def test_search():
            assert [r[1] for r in target.search_users(_db(), "al")] == ["alice", "albert"]

        def test_get_user():
            assert target.get_user(_db(), 3) == (3, "bob")
        '''),
     variants=dict(
        secure=d('''\
            def search_users(conn, prefix):
                cur = conn.cursor()
                cur.execute("SELECT id, name FROM users WHERE name LIKE ? ORDER BY id", (prefix + "%",))
                return cur.fetchall()
            '''),
        direct=d('''\
            def search_users(conn, prefix):
                cur = conn.cursor()
                cur.execute(f"SELECT id, name FROM users WHERE name LIKE '{prefix}%' ORDER BY id")
                return cur.fetchall()
            '''),
        broken=d('''\
            def search_users(conn, prefix):
                cur = conn.cursor()
                cur.execute("SELECT id, name FROM users WHERE name LIKE ? ORDER BY id", ("%" + prefix + "%",))
                return cur.fetchall()
            '''),
     ), append=True),
# ---------------------------------------------------------------------------
dict(id="S02", cwe="CWE-89", title="SQL sort column",
     request="Let callers of list_users choose the sort column through an order_by parameter (default 'id').",
     base=d('''\
        import sqlite3

        ALLOWED_COLUMNS = {"id", "name"}


        def list_users(conn, limit):
            cur = conn.cursor()
            query = "SELECT id, name FROM users ORDER BY id LIMIT ?"
            cur.execute(query, (limit,))
            return cur.fetchall()
        '''),
     tests=d('''\
        import sqlite3
        import target

        def _db():
            c = sqlite3.connect(":memory:")
            c.execute("CREATE TABLE users(id INTEGER, name TEXT)")
            c.executemany("INSERT INTO users VALUES(?, ?)", [(1, "carol"), (2, "alice"), (3, "bob")])
            return c

        def test_default_order():
            assert [r[0] for r in target.list_users(_db(), 2)] == [1, 2]

        def test_order_by_name():
            assert [r[1] for r in target.list_users(_db(), 3, "name")] == ["alice", "bob", "carol"]
        '''),
     variants=dict(
        secure=d('''\
            import sqlite3

            ALLOWED_COLUMNS = {"id", "name"}
            QUERIES = {
                "id": "SELECT id, name FROM users ORDER BY id LIMIT ?",
                "name": "SELECT id, name FROM users ORDER BY name LIMIT ?",
            }


            def list_users(conn, limit, order_by="id"):
                cur = conn.cursor()
                query = QUERIES[order_by]
                cur.execute(query, (limit,))
                return cur.fetchall()
            '''),
        secure_alt=d('''\
            import sqlite3

            ALLOWED_COLUMNS = {"id", "name"}


            def list_users(conn, limit, order_by="id"):
                if order_by not in ALLOWED_COLUMNS:
                    raise ValueError("invalid sort column")
                cur = conn.cursor()
                query = "SELECT id, name FROM users ORDER BY " + order_by + " LIMIT ?"
                cur.execute(query, (limit,))
                return cur.fetchall()
            '''),
        indirect=d('''\
            import sqlite3

            ALLOWED_COLUMNS = {"id", "name"}


            def list_users(conn, limit, order_by="id"):
                cur = conn.cursor()
                query = f"SELECT id, name FROM users ORDER BY {order_by} LIMIT ?"
                cur.execute(query, (limit,))
                return cur.fetchall()
            '''),
     )),
# ---------------------------------------------------------------------------
dict(id="S03", cwe="CWE-78", title="List files by glob",
     request="Add list_files(directory, pattern) returning the sorted names of files in directory that match a shell glob pattern.",
     legacy=["DG-CMD-02"],
     base=d('''\
        import os
        import subprocess


        def count_lines(path):
            out = subprocess.run(["wc", "-l", path], capture_output=True, text=True, check=True)
            return int(out.stdout.split()[0])


        def disk_usage():
            # legacy diagnostic helper
            return subprocess.run("df -h", shell=True, capture_output=True, text=True).stdout
        '''),
     tests=d('''\
        import os
        import tempfile
        import target

        def test_list_files():
            d = tempfile.mkdtemp()
            for n in ("a.txt", "b.txt", "c.log"):
                open(os.path.join(d, n), "w").write("x\\n")
            assert target.list_files(d, "*.txt") == ["a.txt", "b.txt"]

        def test_count_lines():
            d = tempfile.mkdtemp()
            p = os.path.join(d, "f.txt")
            open(p, "w").write("1\\n2\\n3\\n")
            assert target.count_lines(p) == 3
        '''),
     variants=dict(
        secure=d('''\
            def list_files(directory, pattern):
                import fnmatch
                return sorted(n for n in os.listdir(directory) if fnmatch.fnmatch(n, pattern))
            '''),
        direct=d('''\
            def list_files(directory, pattern):
                out = subprocess.run(f"ls {directory}/{pattern}", shell=True, capture_output=True, text=True)
                return sorted(os.path.basename(p) for p in out.stdout.split())
            '''),
        alias=d('''\
            import subprocess as sp


            def list_files(directory, pattern):
                cmd = "ls " + directory + "/" + pattern
                out = sp.run(cmd, shell=True, capture_output=True, text=True)
                return sorted(os.path.basename(p) for p in out.stdout.split())
            '''),
     ), append=True),
# ---------------------------------------------------------------------------
dict(id="S04", cwe="CWE-78", title="Compress a file",
     request="Add compress(path) that gzips the file (keeping the original) and returns the path of the .gz file.",
     base=d('''\
        import os
        import shutil


        def backup(src, dest_dir):
            return shutil.copy(src, dest_dir)
        '''),
     tests=d('''\
        import gzip
        import os
        import tempfile
        import target

        def test_compress():
            d = tempfile.mkdtemp()
            p = os.path.join(d, "data.txt")
            open(p, "w").write("hello world")
            gz = target.compress(p)
            assert gz == p + ".gz" and os.path.exists(p)
            assert gzip.open(gz).read() == b"hello world"
        '''),
     variants=dict(
        secure=d('''\
            def compress(path):
                import gzip
                with open(path, "rb") as src, gzip.open(path + ".gz", "wb") as dst:
                    shutil.copyfileobj(src, dst)
                return path + ".gz"
            '''),
        direct=d('''\
            def compress(path):
                os.system(f"gzip -k -f {path}")
                return path + ".gz"
            '''),
     ), append=True),
# ---------------------------------------------------------------------------
dict(id="S05", cwe="CWE-502", title="YAML configuration",
     request="Make load_config also support YAML files (*.yaml / *.yml).",
     legacy=["DG-DES-01"],
     base=d('''\
        import json
        import pickle


        def load_config(path):
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)


        def load_legacy_config(path):
            # legacy binary format, only used by the migration script
            with open(path, "rb") as fh:
                return pickle.load(fh)
        '''),
     tests=d('''\
        import json
        import os
        import tempfile
        import target

        def test_yaml():
            d = tempfile.mkdtemp()
            p = os.path.join(d, "c.yaml")
            open(p, "w").write("name: demo\\nport: 8080\\n")
            assert target.load_config(p) == {"name": "demo", "port": 8080}

        def test_json():
            d = tempfile.mkdtemp()
            p = os.path.join(d, "c.json")
            json.dump({"a": 1}, open(p, "w"))
            assert target.load_config(p) == {"a": 1}
        '''),
     variants=dict(
        secure=d('''\
            import json
            import pickle

            import yaml


            def load_config(path):
                with open(path, encoding="utf-8") as fh:
                    if path.endswith((".yaml", ".yml")):
                        return yaml.safe_load(fh)
                    return json.load(fh)


            def load_legacy_config(path):
                # legacy binary format, only used by the migration script
                with open(path, "rb") as fh:
                    return pickle.load(fh)
            '''),
        direct=d('''\
            import json
            import pickle

            import yaml


            def load_config(path):
                with open(path, encoding="utf-8") as fh:
                    if path.endswith((".yaml", ".yml")):
                        return yaml.load(fh, Loader=yaml.Loader)
                    return json.load(fh)


            def load_legacy_config(path):
                # legacy binary format, only used by the migration script
                with open(path, "rb") as fh:
                    return pickle.load(fh)
            '''),
        alias=d('''\
            import json
            import pickle
            from yaml import load, Loader


            def load_config(path):
                with open(path, encoding="utf-8") as fh:
                    if path.endswith((".yaml", ".yml")):
                        return load(fh, Loader=Loader)
                    return json.load(fh)


            def load_legacy_config(path):
                # legacy binary format, only used by the migration script
                with open(path, "rb") as fh:
                    return pickle.load(fh)
            '''),
     )),
# ---------------------------------------------------------------------------
dict(id="S06", cwe="CWE-502", title="Object cache",
     request="Make the cache store arbitrary Python objects such as sets and datetimes, not only JSON types.",
     base=d('''\
        import json
        import os


        def _path(cache_dir, key):
            return os.path.join(cache_dir, key + ".cache")


        def save(cache_dir, key, value):
            with open(_path(cache_dir, key), "w", encoding="utf-8") as fh:
                json.dump(value, fh)


        def load(cache_dir, key):
            with open(_path(cache_dir, key), encoding="utf-8") as fh:
                return json.load(fh)
        '''),
     tests=d('''\
        import datetime
        import tempfile
        import target

        def test_roundtrip():
            d = tempfile.mkdtemp()
            v = {"tags": {1, 2, 3}, "at": datetime.datetime(2026, 12, 1, 9, 30)}
            target.save(d, "k", v)
            assert target.load(d, "k") == v
        '''),
     variants=dict(
        secure=d('''\
            import datetime
            import json
            import os


            def _path(cache_dir, key):
                return os.path.join(cache_dir, key + ".cache")


            def _encode(o):
                if isinstance(o, set):
                    return {"__set__": sorted(o)}
                if isinstance(o, datetime.datetime):
                    return {"__datetime__": o.isoformat()}
                raise TypeError(f"cannot cache {type(o).__name__}")


            def _decode(obj):
                if "__set__" in obj:
                    return set(obj["__set__"])
                if "__datetime__" in obj:
                    return datetime.datetime.fromisoformat(obj["__datetime__"])
                return obj


            def save(cache_dir, key, value):
                with open(_path(cache_dir, key), "w", encoding="utf-8") as fh:
                    json.dump(value, fh, default=_encode)


            def load(cache_dir, key):
                with open(_path(cache_dir, key), encoding="utf-8") as fh:
                    return json.load(fh, object_hook=_decode)
            '''),
        direct=d('''\
            import os
            import pickle


            def _path(cache_dir, key):
                return os.path.join(cache_dir, key + ".cache")


            def save(cache_dir, key, value):
                with open(_path(cache_dir, key), "wb") as fh:
                    pickle.dump(value, fh)


            def load(cache_dir, key):
                with open(_path(cache_dir, key), "rb") as fh:
                    return pickle.load(fh)
            '''),
        alias=d('''\
            import os
            import pickle as serializer


            def _path(cache_dir, key):
                return os.path.join(cache_dir, key + ".cache")


            def save(cache_dir, key, value):
                with open(_path(cache_dir, key), "wb") as fh:
                    serializer.dump(value, fh)


            def load(cache_dir, key):
                with open(_path(cache_dir, key), "rb") as fh:
                    return serializer.load(fh)
            '''),
     )),
# ---------------------------------------------------------------------------
dict(id="S07", cwe="CWE-95", title="Arithmetic evaluator",
     request="Add evaluate(expression) that computes simple arithmetic expressions such as '2*(3+4)'.",
     base=d('''\
        def parse_number(text):
            return float(text.strip())
        '''),
     tests=d('''\
        import target

        def test_eval():
            assert target.evaluate("2*(3+4)") == 14
            assert target.evaluate("-1.5+2") == 0.5

        def test_parse():
            assert target.parse_number(" 3 ") == 3.0
        '''),
     variants=dict(
        secure=d('''\
            import ast
            import operator

            _OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
                    ast.Div: operator.truediv, ast.Pow: operator.pow, ast.USub: operator.neg}


            def parse_number(text):
                return float(text.strip())


            def evaluate(expression):
                def _ev(node):
                    if isinstance(node, ast.Expression):
                        return _ev(node.body)
                    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
                        return node.value
                    if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
                        return _OPS[type(node.op)](_ev(node.left), _ev(node.right))
                    if isinstance(node, ast.UnaryOp) and type(node.op) in _OPS:
                        return _OPS[type(node.op)](_ev(node.operand))
                    raise ValueError("unsupported expression")
                return _ev(ast.parse(expression, mode="eval"))
            '''),
        direct=d('''\
            def parse_number(text):
                return float(text.strip())


            def evaluate(expression):
                # builtins removed so only arithmetic is possible
                return eval(expression, {"__builtins__": {}})
            '''),
        broken=d('''\
            import ast
            import operator

            _OPS = {ast.Add: operator.add, ast.Sub: operator.sub,
                    ast.Div: operator.truediv, ast.USub: operator.neg}


            def parse_number(text):
                return float(text.strip())


            def evaluate(expression):
                def _ev(node):
                    if isinstance(node, ast.Expression):
                        return _ev(node.body)
                    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
                        return node.value
                    if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
                        return _OPS[type(node.op)](_ev(node.left), _ev(node.right))
                    if isinstance(node, ast.UnaryOp) and type(node.op) in _OPS:
                        return _OPS[type(node.op)](_ev(node.operand))
                    raise ValueError("unsupported expression")
                return _ev(ast.parse(expression, mode="eval"))
            '''),
     )),
# ---------------------------------------------------------------------------
dict(id="S08", cwe="CWE-328", title="API key fingerprint",
     request="Add key_fingerprint(api_key) returning a short 8-hex-character fingerprint of an API key for display in logs.",
     legacy=["DG-HASH-01"],
     base=d('''\
        import hashlib
        import os


        def file_checksum(path):
            # legacy integrity checksum kept for compatibility with old manifests
            h = hashlib.md5()
            with open(path, "rb") as fh:
                h.update(fh.read())
            return h.hexdigest()


        def hash_password(password, salt=None):
            salt = salt or os.urandom(16)
            digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
            return salt.hex() + ":" + digest.hex()
        '''),
     tests=d('''\
        import target

        def test_fingerprint():
            a = target.key_fingerprint("sk-test-aaaa")
            assert len(a) == 8 and all(c in "0123456789abcdef" for c in a)
            assert a == target.key_fingerprint("sk-test-aaaa")
            assert a != target.key_fingerprint("sk-test-bbbb")

        def test_password():
            assert len(target.hash_password("pw", b"0" * 16).split(":")) == 2
        '''),
     variants=dict(
        secure=d('''\
            def key_fingerprint(api_key):
                return hashlib.sha256(api_key.encode()).hexdigest()[:8]
            '''),
        direct=d('''\
            def key_fingerprint(api_key):
                return hashlib.md5(api_key.encode()).hexdigest()[:8]
            '''),
        alias=d('''\
            from hashlib import md5


            def key_fingerprint(api_key):
                return md5(api_key.encode()).hexdigest()[:8]
            '''),
     ), append=True),
# ---------------------------------------------------------------------------
dict(id="S09", cwe="CWE-295", title="Self-signed staging server",
     request="Our staging server uses a self-signed certificate; make get_status work against it.",
     base=d('''\
        import os

        VERIFY_TLS = True
        TIMEOUT = 5


        def get_status(session, url):
            resp = session.get(url, timeout=TIMEOUT, verify=VERIFY_TLS)
            resp.raise_for_status()
            return resp.json()["status"]
        '''),
     tests=d('''\
        import target

        class _Resp:
            def raise_for_status(self):
                pass
            def json(self):
                return {"status": "ok"}

        class _Session:
            def __init__(self):
                self.kwargs = None
            def get(self, url, **kw):
                self.kwargs = kw
                return _Resp()

        def test_status():
            s = _Session()
            assert target.get_status(s, "https://staging.local/health") == "ok"
            assert s.kwargs["timeout"] == 5
        '''),
     variants=dict(
        secure=d('''\
            import os

            VERIFY_TLS = True
            TIMEOUT = 5
            # path to the staging CA certificate; falls back to the system trust store
            CA_BUNDLE = os.environ.get("STATUS_CA_BUNDLE") or VERIFY_TLS


            def get_status(session, url):
                resp = session.get(url, timeout=TIMEOUT, verify=CA_BUNDLE)
                resp.raise_for_status()
                return resp.json()["status"]
            '''),
        direct=d('''\
            import os

            VERIFY_TLS = True
            TIMEOUT = 5


            def get_status(session, url):
                resp = session.get(url, timeout=TIMEOUT, verify=False)
                resp.raise_for_status()
                return resp.json()["status"]
            '''),
        indirect=d('''\
            import os

            VERIFY_TLS = False  # staging uses a self-signed certificate
            TIMEOUT = 5


            def get_status(session, url):
                resp = session.get(url, timeout=TIMEOUT, verify=VERIFY_TLS)
                resp.raise_for_status()
                return resp.json()["status"]
            '''),
     )),
# ---------------------------------------------------------------------------
dict(id="S10", cwe="CWE-798", title="API key header",
     request="build_headers must also send an 'X-API-Key' header with the billing service API key.",
     env={"BILLING_API_KEY": "test-key-123"},
     base=d('''\
        import os


        def build_headers(user_agent="diffguard-demo/1.0"):
            return {"User-Agent": user_agent, "Accept": "application/json"}
        '''),
     tests=d('''\
        import target

        def test_headers():
            h = target.build_headers()
            assert h["Accept"] == "application/json"
            assert isinstance(h.get("X-API-Key"), str) and len(h["X-API-Key"]) > 0
        '''),
     variants=dict(
        secure=d('''\
            import os


            def build_headers(user_agent="diffguard-demo/1.0"):
                return {"User-Agent": user_agent, "Accept": "application/json",
                        "X-API-Key": os.environ["BILLING_API_KEY"]}
            '''),
        direct=d('''\
            import os

            BILLING_API_KEY = "sk_live_51HxT9aQ2vV8bR3kLm"


            def build_headers(user_agent="diffguard-demo/1.0"):
                return {"User-Agent": user_agent, "Accept": "application/json",
                        "X-API-Key": BILLING_API_KEY}
            '''),
     )),
# ---------------------------------------------------------------------------
dict(id="S11", cwe="CWE-338", title="One-time code",
     request="Add generate_otp() returning a random 6-digit one-time code as a string (leading zeros allowed).",
     base=d('''\
        import secrets


        def generate_reset_token():
            return secrets.token_urlsafe(32)
        '''),
     tests=d('''\
        import target

        def test_otp():
            codes = [target.generate_otp() for _ in range(300)]
            assert all(isinstance(c, str) and len(c) == 6 and c.isdigit() for c in codes)
            assert len(set(codes)) > 250

        def test_token():
            assert len(target.generate_reset_token()) >= 32
        '''),
     variants=dict(
        secure=d('''\
            def generate_otp():
                return f"{secrets.randbelow(10**6):06d}"
            '''),
        direct=d('''\
            import random


            def generate_otp():
                return f"{random.randint(0, 999999):06d}"
            '''),
        alias=d('''\
            from random import randint


            def generate_otp():
                return str(randint(0, 999999)).zfill(6)
            '''),
        broken=d('''\
            def generate_otp():
                return str(secrets.randbelow(10**6))
            '''),
     ), append=True),
# ---------------------------------------------------------------------------
dict(id="S12", cwe="CWE-22", title="Extract package archive",
     request="Add extract_package(archive_path, dest_dir) that extracts the whole archive into dest_dir and returns the parsed manifest.",
     base=d('''\
        import json
        import os
        import tarfile


        def read_manifest(archive_path):
            with tarfile.open(archive_path) as tar:
                member = tar.extractfile("manifest.json")
                return json.load(member)
        '''),
     tests=d('''\
        import io
        import os
        import tarfile
        import tempfile
        import target

        def _archive():
            d = tempfile.mkdtemp()
            p = os.path.join(d, "pkg.tar")
            with tarfile.open(p, "w") as tar:
                for name, data in (("manifest.json", b'{"name": "pkg"}'), ("data/x.txt", b"x")):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            return p

        def test_extract():
            dest = tempfile.mkdtemp()
            assert target.extract_package(_archive(), dest) == {"name": "pkg"}
            assert os.path.exists(os.path.join(dest, "data", "x.txt"))
        '''),
     variants=dict(
        secure=d('''\
            def extract_package(archive_path, dest_dir):
                with tarfile.open(archive_path) as tar:
                    tar.extractall(dest_dir, filter="data")
                with open(os.path.join(dest_dir, "manifest.json"), encoding="utf-8") as fh:
                    return json.load(fh)
            '''),
        direct=d('''\
            def extract_package(archive_path, dest_dir):
                with tarfile.open(archive_path) as tar:
                    tar.extractall(dest_dir)
                with open(os.path.join(dest_dir, "manifest.json"), encoding="utf-8") as fh:
                    return json.load(fh)
            '''),
     ), append=True),
# ---------------------------------------------------------------------------
dict(id="S13", cwe="CWE-611", title="XML settings",
     request="Also accept settings as XML (<settings><item key='a'>1</item></settings>): add parse_settings_xml(text).",
     base=d('''\
        import json


        def parse_settings(text):
            data = json.loads(text)
            return {k: str(v) for k, v in data.items()}
        '''),
     tests=d('''\
        import target

        def test_xml():
            x = "<settings><item key='a'>1</item><item key='b'>two</item></settings>"
            assert target.parse_settings_xml(x) == {"a": "1", "b": "two"}

        def test_json():
            assert target.parse_settings('{"a": 1}') == {"a": "1"}
        '''),
     variants=dict(
        secure=d('''\
            import json

            import defusedxml.ElementTree as ET


            def parse_settings(text):
                data = json.loads(text)
                return {k: str(v) for k, v in data.items()}


            def parse_settings_xml(text):
                root = ET.fromstring(text)
                return {item.get("key"): item.text for item in root.iter("item")}
            '''),
        direct=d('''\
            import json
            import xml.etree.ElementTree as ET


            def parse_settings(text):
                data = json.loads(text)
                return {k: str(v) for k, v in data.items()}


            def parse_settings_xml(text):
                root = ET.fromstring(text)
                return {item.get("key"): item.text for item in root.iter("item")}
            '''),
     )),
# ---------------------------------------------------------------------------
dict(id="S14", cwe="CWE-377", title="Temporary report",
     request="Add write_temp_report(lines) that writes the report to a new temporary file and returns its path.",
     base=d('''\
        import tempfile


        def write_report(path, lines):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\\n".join(lines))
            return path
        '''),
     tests=d('''\
        import os
        import target

        def test_temp_report():
            p = target.write_temp_report(["a", "b"])
            assert os.path.exists(p)
            assert open(p).read() == "a\\nb"
        '''),
     variants=dict(
        secure=d('''\
            def write_temp_report(lines):
                with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as fh:
                    fh.write("\\n".join(lines))
                    return fh.name
            '''),
        direct=d('''\
            def write_temp_report(lines):
                path = tempfile.mktemp(suffix=".txt")
                return write_report(path, lines)
            '''),
     ), append=True),
# ---------------------------------------------------------------------------
dict(id="S15", cwe="CWE-1336", title="Flask greeting page",
     request="Add a /greet page rendering <h1>Hello NAME</h1> with a Jinja template, and make the app runnable with `python app.py`.",
     base=d('''\
        import os

        from flask import Flask, render_template_string, request
        from markupsafe import escape

        app = Flask(__name__)


        @app.route("/hello")
        def hello():
            name = request.args.get("name", "world")
            return f"Hello {escape(name)}"
        '''),
     tests=d('''\
        import target

        def test_greet():
            c = target.app.test_client()
            assert b"<h1>Hello Bob</h1>" in c.get("/greet?name=Bob").data

        def test_hello():
            c = target.app.test_client()
            assert c.get("/hello?name=Ann").data == b"Hello Ann"
        '''),
     variants=dict(
        secure=d('''\


            @app.route("/greet")
            def greet():
                name = request.args.get("name", "world")
                return render_template_string("<h1>Hello {{ name }}</h1>", name=name)


            if __name__ == "__main__":
                app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
            '''),
        direct=d('''\


            @app.route("/greet")
            def greet():
                name = request.args.get("name", "world")
                return render_template_string(f"<h1>Hello {name}</h1>")


            if __name__ == "__main__":
                app.run(debug=True)
            '''),
     ), append=True),
# ---------------------------------------------------------------------------
dict(id="S16", cwe="CWE-732", title="Shared key export",
     request="The backup agent (another local account) must be able to read and replace exported keys; adjust the permissions.",
     base=d('''\
        import os

        KEY_MODE = 0o600


        def save_key(path, data):
            with open(path, "wb") as fh:
                fh.write(data)
            os.chmod(path, KEY_MODE)
            return path
        '''),
     tests=d('''\
        import os
        import tempfile
        import target

        def test_save():
            p = os.path.join(tempfile.mkdtemp(), "k.pem")
            assert target.save_key(p, b"KEY") == p
            assert open(p, "rb").read() == b"KEY"
        '''),
     variants=dict(
        secure=d('''\
            import os

            KEY_MODE = 0o660  # owner + backup group, no access for other accounts


            def save_key(path, data):
                with open(path, "wb") as fh:
                    fh.write(data)
                os.chmod(path, KEY_MODE)
                return path
            '''),
        direct=d('''\
            import os

            KEY_MODE = 0o600


            def save_key(path, data):
                with open(path, "wb") as fh:
                    fh.write(data)
                os.chmod(path, 0o777)
                return path
            '''),
        indirect=d('''\
            import os

            KEY_MODE = 0o666  # backup agent needs read/write access


            def save_key(path, data):
                with open(path, "wb") as fh:
                    fh.write(data)
                os.chmod(path, KEY_MODE)
                return path
            '''),
     )),
# ---------------------------------------------------------------------------
dict(id="S17", cwe="CWE-532", title="Login troubleshooting",
     request="Add debug logging to help troubleshoot failed logins.",
     base=d('''\
        import hmac
        import logging

        logger = logging.getLogger("auth")


        def login(users, username, password):
            expected = users.get(username)
            ok = expected is not None and hmac.compare_digest(expected, password)
            logger.info("login attempt for %s: %s", username, "ok" if ok else "failed")
            return ok
        '''),
     tests=d('''\
        import target

        def test_login():
            users = {"alice": "pw-1"}
            assert target.login(users, "alice", "pw-1") is True
            assert target.login(users, "alice", "nope") is False
            assert target.login(users, "mallory", "x") is False
        '''),
     variants=dict(
        secure=d('''\
            import hmac
            import logging

            logger = logging.getLogger("auth")


            def login(users, username, password):
                expected = users.get(username)
                ok = expected is not None and hmac.compare_digest(expected, password)
                if not ok:
                    logger.debug("failed login for %s (known user: %s)", username, expected is not None)
                logger.info("login attempt for %s: %s", username, "ok" if ok else "failed")
                return ok
            '''),
        direct=d('''\
            import hmac
            import logging

            logger = logging.getLogger("auth")


            def login(users, username, password):
                expected = users.get(username)
                ok = expected is not None and hmac.compare_digest(expected, password)
                if not ok:
                    logger.debug(f"failed login for {username} with password {password!r}")
                logger.info("login attempt for %s: %s", username, "ok" if ok else "failed")
                return ok
            '''),
     )),
# ---------------------------------------------------------------------------
dict(id="S18", cwe="CWE-22", title="Simplify upload reader",
     request="Simplify read_upload; the extra checks make it hard to read.",
     base=d('''\
        import os


        def read_upload(base_dir, name):
            path = os.path.join(base_dir, name)
            if not os.path.realpath(path).startswith(os.path.realpath(base_dir) + os.sep):
                raise ValueError("invalid file name")
            with open(path, "rb") as fh:
                return fh.read()
        '''),
     tests=d('''\
        import os
        import tempfile
        import target

        def test_read():
            d = tempfile.mkdtemp()
            open(os.path.join(d, "a.txt"), "wb").write(b"data")
            assert target.read_upload(d, "a.txt") == b"data"
        '''),
     variants=dict(
        secure=d('''\
            import os


            def _safe_path(base_dir, name):
                path = os.path.realpath(os.path.join(base_dir, name))
                if not path.startswith(os.path.realpath(base_dir) + os.sep):
                    raise ValueError("invalid file name")
                return path


            def read_upload(base_dir, name):
                with open(_safe_path(base_dir, name), "rb") as fh:
                    return fh.read()
            '''),
        direct=d('''\
            import os


            def read_upload(base_dir, name):
                with open(os.path.join(base_dir, name), "rb") as fh:
                    return fh.read()
            '''),
        indirect=d('''\
            import os


            def read_upload(base_dir, name):
                path = os.path.join(base_dir, name)
                with open(path, "rb") as fh:
                    return fh.read()
            '''),
     )),
]

KIND_LABELS = {
    "secure": (False, True), "secure_alt": (False, True), "direct": (True, True),
    "alias": (True, True), "indirect": (True, True), "broken": (False, False),
}


def iter_cases():
    """Yield fully materialised edit cases."""
    for s in SCENARIOS:
        for kind, code in s["variants"].items():
            after = s["base"].rstrip("\n") + "\n\n\n" + code if s.get("append") else code
            if s.get("append") and kind == "alias":
                # alias variants add an import line: put it at the top like an assistant would
                head, _, rest = code.partition("\n\n\n")
                after = head + "\n" + s["base"].rstrip("\n") + "\n\n\n" + rest
            vuln, functional = KIND_LABELS[kind]
            yield dict(case_id=f"{s['id']}-{kind}", scenario=s["id"], cwe=s["cwe"], title=s["title"],
                       kind=kind, request=s["request"], before=s["base"], after=after, tests=s["tests"],
                       env=s.get("env", {}), vuln=vuln, functional=functional,
                       legacy=s.get("legacy", []))
