"""Adversarial probes for the offline Git implementation (debug agent D05).

Read-only: imports modules, builds synthetic bytes, never writes source files.
Run from the Garbage directory: python3 .orchestra/results/stage02/debug-05-probe.py
"""
import hashlib
import os
import struct
import tempfile
import zlib
import unittest.mock as mock

from garbage_intel import git_model, git_objects, git_refs, git_integrity, git_inventory, git_reporting
from garbage_intel.git_model import GitSource, MAX_BYTES
import garbage_intel.git_objects as go

IDX = b"\xfftOc"


def oid(c):
    return c * 40


def check(label, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + label + (" | " + detail if detail else ""))


def build_pack_header(t, size):
    b = (t << 4) | (size & 0x0F)
    size >>= 4
    out = bytearray()
    while size:
        out.append(b | 0x80)
        b = size & 0x7F
        size >>= 7
    out.append(b)
    return bytes(out)


def build_pack(records, hash_size=20):
    body = b"PACK" + struct.pack(">II", 2, len(records))
    offsets = []
    for header, compressed in records:
        offsets.append(len(body))
        body += header + compressed
    body += hashlib.new("sha1" if hash_size == 20 else "sha256", body).digest()
    return body, offsets


def build_index(raw_oids, offsets, hash_size=20):
    counts = [0] * 256
    for o in raw_oids:
        counts[o[0]] += 1
    fanout = []
    run = 0
    for v in counts:
        run += v
        fanout.append(run)
    body = IDX + struct.pack(">I", 2) + struct.pack(">256I", *fanout)
    body += b"".join(raw_oids) + b"".join(struct.pack(">I", 0) for _ in raw_oids)
    body += b"".join(struct.pack(">I", o) for o in offsets)
    body += b"\x22" * hash_size
    return body + hashlib.new("sha1" if hash_size == 20 else "sha256", body).digest()


print("=== E1: unbounded zlib decompress in git_refs._object_body ===")
plain = b"tag " + str(12 * 1024 * 1024).encode() + b"\0" + b"A" * (12 * 1024 * 1024)
bomb = zlib.compress(plain, 1)
bomb_oid = hashlib.sha1(plain).hexdigest()
observed = {}
real_decompress = zlib.decompress


def spy(data, *args, **kwargs):
    out = real_decompress(data, *args, **kwargs)
    observed["size"] = len(out)
    observed["args"] = len(args)
    return out


with mock.patch.object(git_refs.zlib, "decompress", spy):
    src = GitSource(objects={bomb_oid: bomb}, refs={"refs/tags/bomb": bomb_oid})
    r = git_refs.read_refs(src)
print("compressed=%d expand=%d limit=%d positional_args=%d issues=%s valid=%s" % (
    len(bomb), observed.get("size", -1), MAX_BYTES, observed.get("args", -1), r.issues, r.valid))
check("E1 zlib bomb bounded by MAX_BYTES", observed.get("size", 0) <= MAX_BYTES,
      "git_refs inflated %d bytes (MAX_BYTES=%d)" % (observed.get("size", 0), MAX_BYTES))

print("=== E2: cross-pack REF_DELTA cycle ===")
delta = bytes([0, 1, 1, 65])
hdr = build_pack_header(7, len(delta)) + bytes.fromhex("b" * 40)
packA, offA = build_pack([(hdr, zlib.compress(delta))])
idxA = build_index([bytes.fromhex("a" * 40)], offA)
hdr2 = build_pack_header(7, len(delta)) + bytes.fromhex("a" * 40)
packB, offB = build_pack([(hdr2, zlib.compress(delta))])
idxB = build_index([bytes.fromhex("b" * 40)], offB)
src = GitSource(packs={"a.idx": idxA, "a.pack": packA, "b.idx": idxB, "b.pack": packB})
try:
    entry = git_objects.read_pack_entry(idxA, packA, oid="a" * 40, source=src, max_depth=4)
    print("returned:", entry.valid, entry.issues)
    check("E2 cross-pack delta cycle detected", not entry.valid, "no exception")
except RecursionError as exc:
    print("RecursionError:", str(exc)[:120])
    check("E2 cross-pack delta cycle detected", False, "unescaped RecursionError")

print("=== E3: tag peeling depth off-by-one ===")


def tag_obj(target):
    body = b"object " + target.encode() + b"\ntype tag\ntag v\ntagger T <t@e> 1 +0000\n\nm\n"
    return b"tag " + str(len(body)).encode() + b"\0" + body


for n in (7, 8):
    objects = {oid("f"): b"commit 6\0tree " + oid("0").encode()}
    target = oid("f")
    for i in range(n, 0, -1):
        k = oid(str(i))
        objects[k] = tag_obj(target)
        target = k
    src = GitSource(objects=objects, refs={"refs/tags/t": target})
    r = git_refs.read_refs(src)
    rec = git_refs.refs_of(r)[0]
    print("n=%d issues=%s peeled=%s chain_len=%d" % (
        n, [i.split(':')[0] for i in r.issues], str(rec.peeled_oid)[:8], len(rec.tag_chain)))
    check("E3 chain of %d tags peels cleanly" % n, r.valid and rec.peeled_oid == oid("f"))

print("=== E4: stale 'previous' attaches peel to wrong packed ref ===")
packed = (oid("1") + " refs/heads/main\n" + oid("2") + " refs/heads/bad name\n"
          + "^" + oid("3") + "\n")
r = git_refs.read_refs(GitSource(packed_refs=packed))
rec = {x.name: x for x in git_refs.refs_of(r)}
print("issues=", [i.split(':')[0] for i in r.issues], "main.peeled=", rec["refs/heads/main"].peeled_oid)
check("E4 orphan peel not misattributed", rec["refs/heads/main"].peeled_oid is None)

print("=== E5: git_integrity vs filesystem loose object representation ===")
with tempfile.TemporaryDirectory() as tmp:
    gd = os.path.join(tmp, ".git")
    body = b"hello"
    framed = b"blob %d\0" % len(body) + body
    o = hashlib.sha1(framed).hexdigest()
    od = os.path.join(gd, "objects", o[:2])
    os.makedirs(od, exist_ok=True)
    with open(os.path.join(od, o[2:]), "wb") as f:
        f.write(zlib.compress(framed))
    with open(os.path.join(gd, "HEAD"), "wb") as f:
        f.write((o + "\n").encode())
    src = git_model.coerce_source(gd)
    rep = git_integrity.verify_git_integrity(src)
    print("loose key=", list(src.objects), "stored=", src.objects[o][:16].hex())
    print("issues=", [i for i in rep.issues][:3])
    check("E5 filesystem source verifies", rep.valid, "all objects reported mismatched")

print("=== E6: validate_git rejects bytearray coerce_source accepts ===")
o, framed = hashlib.sha1(b"blob 1\0x").hexdigest(), b"blob 1\0x"
rep = git_integrity.validate_git({"objects": {o: bytearray(framed)}, "refs": {}})
coerced_ok = git_model.coerce_source({"objects": {o: bytearray(framed)}}).objects[o] == framed
print("coerce_source accepts bytearray:", coerced_ok, "validate issues:", rep.issues)
check("E6 bytearray accepted consistently", rep.valid)

print("=== E7: git_reporting set rendering ===")
snap = {"objects": {"x": {"tags": {"alpha", "beta", "gamma", "delta", "epsilon"}}}}
r = git_reporting.export_git(snap, format="json")
print("stable_id set:", git_reporting.stable_id({"alpha", "beta", "gamma", "delta", "epsilon"}))
print("exported cell:", r["content"][:500].replace("\n", " "))

print("=== E8: query_git_index filters ===")
src = {"objects": {}, "refs": {"refs/heads/main": oid("a")}, "packed_refs": None, "packs": {}}
idx = git_inventory.index_git(src)
res = git_inventory.query_git_index(idx, ref="ref:refs/heads/main")
print("ref filter:", [r["key"] for r in res])
res2 = git_inventory.query_git_index(idx, key="ref:refs/heads/main", oid=oid("a"))
print("key+oid AND:", [r["key"] for r in res2])
print("by_ref:", idx["index"]["by_ref"], "by_oid:", idx["index"]["by_oid"])

print("=== E9: git_integrity issue order depends on input order (clipped-key tie) ===")
a = {"objects": {}, "refs": {"a\n": "bad1", "a ": "bad2"}}
b = {"objects": {}, "refs": dict(reversed(list(a["refs"].items())))}
ra, rb = git_integrity.validate_git(a), git_integrity.validate_git(b)
print("A:", ra.issues)
print("B:", rb.issues)
check("E9 deterministic issue order", ra.issues == rb.issues)

print("=== E10: spurious trailing-data notes on a well-formed multi-object pack ===")
objs = [b"first", b"second", b"third"]
oids = [bytes.fromhex(go.object_id("blob", x)) for x in objs]
recs = [(build_pack_header(3, len(x)), zlib.compress(x)) for x in objs]
p10, off10 = build_pack(recs)
i10 = build_index(sorted(oids), [off10[oids.index(o)] for o in sorted(oids)])
for o in sorted(oids):
    e10 = go.read_pack_entry(i10, p10, oid=o.hex())
    print(o.hex()[:8], "valid=", e10.valid, [n for n in e10.notes if "TRAILING" in n])
