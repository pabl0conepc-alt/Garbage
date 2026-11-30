"""R3 independent adversarial probes for ETAPA 002 Fase C (read-only).

Each probe reconstructs the failing input from D05/D06 and asserts the fixed
behaviour. Run from the Garbage directory with PYTHONPATH=.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import struct
import subprocess
import sys
import tempfile
import threading
import zlib
from pathlib import Path

from garbage_intel import api, git_integrity, git_model, git_objects, git_refs, git_reporting
from garbage_intel.git_model import GitSource

IDX = b"\xfftOc"
RESULTS: list[tuple[str, bool, str]] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((label, ok, detail))
    print(("PASS " if ok else "FAIL ") + label + (" | " + detail if detail else ""))


def oid(c: str) -> str:
    return c * 40


def pack_header(kind: int, size: int) -> bytes:
    b = (kind << 4) | (size & 0x0F)
    size >>= 4
    out = bytearray()
    while size:
        out.append(b | 0x80)
        b = size & 0x7F
        size >>= 7
    out.append(b)
    return bytes(out)


def build_pack(records: list[tuple[bytes, bytes]], hash_size: int = 20):
    body = b"PACK" + struct.pack(">II", 2, len(records))
    offsets = []
    for header, compressed in records:
        offsets.append(len(body))
        body += header + compressed
    body += hashlib.new("sha1" if hash_size == 20 else "sha256", body).digest()
    return body, offsets


def build_index(raw_oids: list[bytes], offsets: list[int], hash_size: int = 20):
    counts = [0] * 256
    for o in raw_oids:
        counts[o[0]] += 1
    fanout, run = [], 0
    for v in counts:
        run += v
        fanout.append(run)
    body = IDX + struct.pack(">I", 2) + struct.pack(">256I", *fanout)
    body += b"".join(raw_oids)
    body += b"".join(struct.pack(">I", 0) for _ in raw_oids)
    body += b"".join(struct.pack(">I", o) for o in offsets)
    body += b"\x22" * hash_size
    return body + hashlib.new("sha1" if hash_size == 20 else "sha256", body).digest()


def delta_insert(offset: int, data: bytes) -> bytes:
    return bytes([offset, len(data)]) + data


# --- B1: cross-pack REF_DELTA cycle ----------------------------------------
print("=== B1 cross-pack REF_DELTA cycle ===")
delta = delta_insert(0, b"x")
hdr_a = pack_header(7, len(delta)) + bytes.fromhex(oid("b"))
hdr_b = pack_header(7, len(delta)) + bytes.fromhex(oid("a"))
pack_a, off_a = build_pack([(hdr_a, zlib.compress(delta))])
pack_b, off_b = build_pack([(hdr_b, zlib.compress(delta))])
idx_a = build_index([bytes.fromhex(oid("a"))], off_a)
idx_b = build_index([bytes.fromhex(oid("b"))], off_b)
src = GitSource(packs={"a.idx": idx_a, "a.pack": pack_a, "b.idx": idx_b, "b.pack": pack_b})
try:
    entry = git_objects.read_pack_entry(idx_a, pack_a, oid=oid("a"), source=src, max_depth=4)
    codes = [i.split(":")[0] for i in entry.issues]
    check("B1 no RecursionError, valid=False", not entry.valid, str(codes))
    check("B1 reason-coded DELTA_CYCLE/DEPTH", any(
        c in {"DELTA_CYCLE", "DELTA_DEPTH_EXCEEDED"} for c in codes), str(codes))
except RecursionError as exc:
    check("B1 no RecursionError, valid=False", False, "escaped: " + str(exc)[:120])
    check("B1 reason-coded DELTA_CYCLE/DEPTH", False, "escaped RecursionError")

# Depth budget must survive the cross-pack hop (old code reset it per pack).
count, packs, first = 6, {}, None
oids = [f"{i + 1:040x}" for i in range(count)]
for group, (start, end) in enumerate(((0, 1), (2, 3), (4, 5))):
    records = []
    for i in range(start, end + 1):
        if i == count - 1:
            records.append((pack_header(3, len(b"terminal")), zlib.compress(b"terminal")))
        else:
            d = delta_insert(0, b"x")
            records.append((pack_header(7, len(d)) + bytes.fromhex(oids[i + 1]), zlib.compress(d)))
    pack, offsets = build_pack(records)
    idx = build_index([bytes.fromhex(oids[i]) for i in range(start, end + 1)], offsets)
    packs[f"p{group}.idx"], packs[f"p{group}.pack"] = idx, pack
    if group == 0:
        first = (idx, pack)
entry = git_objects.read_pack_entry(
    first[0], first[1], oid=oids[0], source=GitSource(packs=packs), max_depth=2
)
check("B1 shared cross-pack depth budget", any(
    i.startswith("DELTA_DEPTH_EXCEEDED") for i in entry.issues), str(entry.issues))

# --- B2: filesystem digest over framed (uncompressed) object ---------------
print("=== B2 filesystem compressed object digest ===")
with tempfile.TemporaryDirectory() as tmp:
    gd = os.path.join(tmp, ".git")
    body = b"hello"
    framed = b"blob %d\0" % len(body) + body
    good_oid = hashlib.sha1(framed).hexdigest()
    objdir = os.path.join(gd, "objects", good_oid[:2])
    os.makedirs(objdir, exist_ok=True)
    compressed = zlib.compress(framed)
    Path(objdir, good_oid[2:]).write_bytes(compressed)
    Path(gd, "HEAD").write_text(good_oid + "\n", encoding="ascii")
    source = git_model.coerce_source(gd)
    check("B2 source stores zlib bytes", source.objects[good_oid][:2] == b"\x78\x9c")
    report = git_integrity.verify_git_integrity(source)
    check("B2 valid filesystem object verifies", report.valid, str(report.issues)[:200])
    check("B2 objects_verified==1", report.totals["objects_verified"] == 1,
          str(report.totals["objects_verified"]))
    # Tamper: recomputed digest must be sha1(framed), not sha1(zlib bytes).
    tampered = b"blob 8\0tampered"
    Path(objdir, good_oid[2:]).write_bytes(zlib.compress(tampered))
    bad = git_integrity.verify_git_integrity(str(gd))
    actual = bad.first_mismatch["actual"] if bad.first_mismatch else None
    check("B2 tamper actual == sha1(framed)", actual == hashlib.sha1(tampered).hexdigest(),
          "actual=%s zlib=%s framed=%s" % (actual, hashlib.sha1(zlib.compress(tampered)).hexdigest(),
                                           hashlib.sha1(tampered).hexdigest()))
    check("B2 tamper not sha1(compressed)", actual != hashlib.sha1(zlib.compress(tampered)).hexdigest())

with tempfile.TemporaryDirectory() as tmp:
    gd = os.path.join(tmp, ".git")
    framed = b"blob 5\0hello"
    good_oid = hashlib.sha1(framed).hexdigest()
    objdir = os.path.join(gd, "objects", good_oid[:2])
    os.makedirs(objdir, exist_ok=True)
    Path(objdir, good_oid[2:]).write_bytes(zlib.compress(framed))
    Path(gd, "HEAD").write_text(good_oid + "\n", encoding="ascii")
    rep = git_integrity.verify_git_integrity(gd, {good_oid: hashlib.sha256(framed).hexdigest()})
    check("B2 declared hash over framed bytes", rep.totals["declared_verified"] == 1,
          str(rep.issues)[:200])

# --- B3: tag depth boundary -------------------------------------------------
print("=== B3 tag depth boundary ===")
def tag_obj(target: str) -> bytes:
    raw = (b"object " + target.encode() + b"\ntype tag\ntag v\ntagger T <t@e> 1 +0000\n\nm\n")
    return zlib.compress(b"tag " + str(len(raw)).encode() + b"\0" + raw)

def tag_chain(n: int):
    objects = {oid("f"): b"commit 6\0tree " + oid("0").encode()}
    target = oid("f")
    for i in range(n, 0, -1):
        key = oid(str(i))
        objects[key] = tag_obj(target)
        target = key
    return objects, target

for n in (git_refs.MAX_TAG_DEPTH, git_refs.MAX_TAG_DEPTH + 1):
    objects, target = tag_chain(n)
    r = git_refs.read_refs(GitSource(objects=objects, refs={"refs/tags/t": target}))
    rec = git_refs.refs_of(r)[0]
    codes = [i.split(":")[0] for i in r.issues]
    if n == git_refs.MAX_TAG_DEPTH:
        check("B3 exactly MAX_TAG_DEPTH peels", r.valid and rec.peeled_oid == oid("f")
              and len(rec.tag_chain) == n, "valid=%s peeled=%s chain=%d issues=%s" %
              (r.valid, str(rec.peeled_oid)[:8], len(rec.tag_chain), codes))
    else:
        check("B3 MAX_TAG_DEPTH+1 rejected", not r.valid and rec.peeled_oid is None
              and git_refs.CODE_TAG_DEPTH in codes, "valid=%s issues=%s" % (r.valid, codes))

# --- B4: stale previous peel ------------------------------------------------
print("=== B4 stale packed-ref peel ===")
packed = (oid("1") + " refs/heads/main\n" + oid("2") + " refs/heads/bad name\n"
          + "^" + oid("3") + "\n")
r = git_refs.read_refs(GitSource(packed_refs=packed))
recs = {x.name: x for x in git_refs.refs_of(r)}
check("B4 invalid ref line does not pass peel to main",
      recs["refs/heads/main"].peeled_oid is None,
      "peeled=%s issues=%s" % (recs["refs/heads/main"].peeled_oid, r.issues))
check("B4 orphan peel issue emitted", any("orphan peel" in i for i in r.issues), str(r.issues))
# Extra adversarial: comment/blank line between valid ref and ^ line.
for gap in ("# a comment\n", "\n", "\n# c\n\n"):
    packed2 = oid("1") + " refs/heads/keep\n" + gap + "^" + oid("3") + "\n"
    r2 = git_refs.read_refs(GitSource(packed_refs=packed2))
    recs2 = {x.name: x for x in git_refs.refs_of(r2)}
    check("B4 comment/blank gap is an orphan peel (%r)" % gap,
          recs2["refs/heads/keep"].peeled_oid is None
          and any("orphan peel" in i for i in r2.issues),
          "peeled=%s issues=%s" % (recs2["refs/heads/keep"].peeled_oid, r2.issues))

# --- B5: set-valued fields / hash seed -------------------------------------
print("=== B5 set determinism ===")
content = git_reporting.export_git([{"oid": "x", "tags": {"zulu", "alpha", "mike"}}],
                                   format="json")["content"]
parsed = json.loads(content)
check("B5 set exported as sorted list", parsed["rows"][0]["tags"] == ["alpha", "mike", "zulu"]
      and "{'" not in content, str(parsed["rows"][0]["tags"]))
script = (
    "import json; from garbage_intel import git_reporting as g;"
    "print(json.dumps({'e': g.export_git([{'oid':'x','tags':{'alpha','beta','gamma','delta','epsilon'}}],"
    "format='json')['content'], 's': g.stable_id({'alpha','beta','gamma','delta','epsilon'})},"
    "sort_keys=True))"
)
outs = []
for seed in ("0", "1", "2", "3", "random"):
    env = os.environ.copy()
    env["PYTHONHASHSEED"] = seed
    env["PYTHONPATH"] = os.getcwd() + os.pathsep + env.get("PYTHONPATH", "")
    p = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True)
    outs.append((seed, p.stdout, p.returncode))
check("B5 stable across PYTHONHASHSEED", len({out for _, out, _ in outs}) == 1
      and all(rc == 0 for _, _, rc in outs),
      " ".join("%s=%s" % (s, hashlib.sha256(o.encode()).hexdigest()[:8]) for s, o, _ in outs))

# --- B6: deterministic issue order -----------------------------------------
print("=== B6 issue ordering ties ===")
refs = {"a\n": "bad1", "a ": "bad2"}
orders = []
for keys in (list(refs), list(reversed(list(refs)))):
    src = {"objects": {}, "refs": {k: refs[k] for k in keys}}
    orders.append(git_integrity.validate_git(src).issues)
check("B6 issue order permutation invariant", orders[0] == orders[1], str(orders))
long_a = "refs/heads/" + "a" * 300
long_b = long_a + "\n"
more = []
for keys in ([long_a, long_b], [long_b, long_a]):
    more.append(git_integrity.validate_git(
        {"objects": {}, "refs": {k: ("bad-target" if k == long_a else oid("0")) for k in keys}}
    ).issues)
check("B6 long clipped keys permutation invariant", more[0] == more[1], str(more))

# --- B7: spurious trailing-data notes --------------------------------------
print("=== B7 trailing data notes ===")
bodies = [b"first", b"second object", b"third payload"]
recs = [(pack_header(3, len(b)), zlib.compress(b)) for b in bodies]
pack, offsets = build_pack(recs)
raw_oids = [bytes.fromhex(git_objects.object_id("blob", b)) for b in bodies]
order = sorted(range(len(raw_oids)), key=lambda i: raw_oids[i])
idx = build_index([raw_oids[i] for i in order], [offsets[i] for i in order])
entries = git_objects.read_pack_entries(idx, pack)
check("B7 all 3 objects valid", all(e.valid for e in entries), str([e.issues for e in entries]))
check("B7 no spurious trailing notes", all(
    "TRAILING_COMPRESSED_DATA" not in n for e in entries for n in e.notes),
    str([n for e in entries for n in e.notes if "TRAILING" in n]))
# A standalone loose object is stored as zlib(frame); genuinely trailing bytes
# must still fail closed (as an issue, not a note).
loose = zlib.compress(b"blob 5\0hello") + b"GARBAGE"
try:
    read = git_objects.read_loose_object(git_objects.object_id("blob", b"hello"), loose)
    check("B7 loose trailing bytes still reported", any("TRAILING_DATA" in i for i in read.issues),
          "issues=%s notes=%s" % (read.issues, read.notes))
except Exception as exc:
    check("B7 loose trailing bytes still reported", False, "exception: " + str(exc)[:120])

# --- B8: bytes-like payloads ------------------------------------------------
print("=== B8 bytes-like payloads ===")
oid_a = git_objects.object_id("blob", b"first")
oid_b = git_objects.object_id("blob", b"second")
source = {
    "objects": {oid_a: bytearray(b"blob 5\0first"), oid_b: memoryview(b"blob 6\0second")},
    "refs": {"refs/heads/a": oid_a, "refs/heads/b": oid_b},
    "packs": {"p": bytearray(b"pack-bytes")},
}
v = git_integrity.validate_git(source)
check("B8 bytearray/memoryview accepted", v.valid, str(v.issues)[:200])
declared = {oid_a: bytearray(b"sha256:" + hashlib.sha256(b"blob 5\0first").hexdigest().encode())}
r = git_integrity.verify_git_integrity(source, declared)
check("B8 bytes-like declared hash accepted", r.valid and r.totals["declared_verified"] == 1,
      str(r.issues)[:200])
check("B8 inputs not mutated", source["objects"][oid_a] == bytearray(b"blob 5\0first")
      and bytes(source["objects"][oid_b]) == b"blob 6\0second"
      and source["packs"]["p"] == bytearray(b"pack-bytes"))

# --- B9: fixture layout -----------------------------------------------------
print("=== B9 fixture layout ===")
from tests.test_git_model import PointerConfinementTests
case = PointerConfinementTests("test_in_scope_pointer_updates_provenance")
case.setUp()
try:
    created = case._make_gitdir(os.path.join(case.scope, "probe.git"))
    fanout = os.path.join(case.scope, "probe.git", "objects", created[:2], created[2:])
    check("B9 fanout loose object path exists", os.path.isfile(fanout), fanout)
finally:
    case.doCleanups()

# --- D1: HTTP limit normalisation ------------------------------------------
print("=== D1 HTTP GitLimitError normalisation ===")
with tempfile.TemporaryDirectory() as tmp:
    database = Path(tmp) / "intel.sqlite3"
    from garbage_intel.store import initialize
    initialize(database)
    server = api.create_server(database, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_port
        huge = {"objects": {str(i): "YQ==" for i in range(20001)}, "refs": {}}
        small = {"objects": {}, "refs": {}}
        payloads = {
            "/api/git/inventory": {"source": huge},
            "/api/git/validate": {"source": huge},
            "/api/git/compare": {"before": huge, "after": small},
            "/api/git/integrity": {"source": huge},
            "/api/git/explain": {"source": huge},
            "/api/git/export": {"source": huge},
            "/api/git/report": {"source": huge},
            "/api/git/index": {"source": huge},
            "/api/git/track": {"snapshots": [small, huge]},
        }
        for path, payload in payloads.items():
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            body = json.dumps(payload).encode()
            conn.request("POST", path, body=body, headers={
                "Origin": "http://127.0.0.1:%d" % port,
                "Content-Type": "application/json",
            })
            resp = conn.getresponse()
            data = resp.read().decode()
            try:
                parsed = json.loads(data)
            except Exception:
                parsed = {}
            ok = (resp.status == 413 and parsed.get("code") == "PAYLOAD_TOO_LARGE"
                  and "GIT_LIMIT_EXCEEDED" not in data)
            check("D1 %s -> 413 PAYLOAD_TOO_LARGE" % path, ok,
                  "%d %s" % (resp.status, parsed.get("code")))
            conn.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join()

failed = [label for label, ok, _ in RESULTS if not ok]
print("\n=== SUMMARY: %d/%d passed ===" % (len(RESULTS) - len(failed), len(RESULTS)))
if failed:
    print("FAILED:", *failed, sep="\n  - ")
sys.exit(1 if failed else 0)
