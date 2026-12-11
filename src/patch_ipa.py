"""Rewrite an IPA (zip) in place, replacing a few entries and dropping others,
WITHOUT extracting the archive.  Unchanged entries are byte-copied straight from
the source zip, so the 1.5 GB payload never gets decompressed/recompressed.

usage: patch_ipa.py <in.ipa> <out.ipa> <spec.json>
spec.json: {"replace": {"<entry name>": "<file to use>", ...},
            "add": {"<entry name>": "<file to use>", ...},
            "drop_prefix": ["Payload/Phigros.app/_CodeSignature/", ...]}
"add" entries are new members not present in the source archive (drop_prefix
applies to source members only, so a whole subtree can be dropped and refilled).

ZIP64 sources are accepted (single disk only).  Some IPAs mark every member
whose local header lies past 2 GiB with a ZIP64 extra field and end with a
ZIP64 end record even though all values fit in 32 bits; such members keep
their ZIP64 extra, with the offset inside it updated, and the output keeps the
ZIP64 end record.
"""
import json, struct, sys, zlib, os, mmap

LFH = struct.Struct("<IHHHHHIIIHH")
CDH = struct.Struct("<IHHHHHHIIIHHHHHII")   # includes the 4-byte sig
EOCD = struct.Struct("<IHHHHIIH")
EOCD64 = struct.Struct("<IQHHIIQQQQ")       # ZIP64 end of central directory record
LOC64 = struct.Struct("<IIQI")              # ZIP64 end of central directory locator

CHUNK = 1 << 20
U32 = 0xFFFFFFFF


def split_extra(extra):
    """[(id, data)] of a ZIP extra field; rejects malformed blocks."""
    out, p = [], 0
    while p < len(extra):
        if p + 4 > len(extra):
            raise SystemExit("truncated ZIP extra field")
        hid, hl = struct.unpack_from("<HH", extra, p)
        if p + 4 + hl > len(extra):
            raise SystemExit("truncated ZIP extra field")
        out.append((hid, bytes(extra[p + 4:p + 4 + hl])))
        p += 4 + hl
    return out


def zip64_slots(us, cs, lho, data, where):
    """Resolve 0xFFFFFFFF fields from a ZIP64 extra block.

    Returns (usize, csize, lh_off, offset of the lh_off value inside the block
    or None).  Values appear in the fixed order usize, csize, lh_off, disk, and
    only for the fields that are 0xFFFFFFFF in the header.
    """
    vals, p, lho_at = [], 0, None
    for name, v in (("usize", us), ("csize", cs), ("lh_off", lho)):
        if v != U32:
            vals.append(v)
            continue
        if p + 8 > len(data):
            raise SystemExit(f"ZIP64 extra too short for {name} in {where}")
        if name == "lh_off":
            lho_at = p
        vals.append(struct.unpack_from("<Q", data, p)[0])
        p += 8
    return vals[0], vals[1], vals[2], lho_at


def parse_central(b):
    # Signatures can occur inside compressed game resources or ZIP comments.
    # EOCD must end exactly at EOF, including its declared comment length.
    lo = max(0, len(b) - EOCD.size - 0xFFFF)
    i = b.rfind(b"PK\x05\x06", lo)
    while i >= 0:
        if i + EOCD.size <= len(b):
            comment_size = struct.unpack_from("<H", b, i + 20)[0]
            if i + EOCD.size + comment_size == len(b):
                break
        i = b.rfind(b"PK\x05\x06", lo, i)
    if i < 0:
        raise SystemExit("no valid EOCD")
    sig, dnum, cnum, n_disk, n_tot, cdsize, cdoff, clen = EOCD.unpack_from(b, i)
    cd_end = i
    zip64 = False
    # A ZIP64 locator belongs immediately before EOCD, never in file data.
    if i >= LOC64.size and b[i-20:i-16] == b"PK\x06\x07":
        _, loc_disk, rec_off, n_disks = LOC64.unpack_from(b, i - 20)
        if loc_disk != 0 or n_disks != 1:
            raise SystemExit("multi-disk zip - unsupported")
        if rec_off + EOCD64.size > i - 20 or b[rec_off:rec_off+4] != b"PK\x06\x06":
            raise SystemExit("ZIP64 locator does not point at a ZIP64 end record")
        (_, rec_size, _, _, dnum, cnum, n_disk, n_tot, cdsize,
         cdoff) = EOCD64.unpack_from(b, rec_off)
        # The record (12 + rec_size bytes) must end right at the locator.
        if rec_off + 12 + rec_size != i - 20:
            raise SystemExit("ZIP64 end record size mismatch")
        cd_end = rec_off
        zip64 = True
    elif n_tot == 0xFFFF or cdsize == U32 or cdoff == U32:
        raise SystemExit("ZIP64 values without a ZIP64 locator")
    if dnum or cnum or n_disk != n_tot:
        raise SystemExit("multi-disk zip - unsupported")
    if cdoff + cdsize != cd_end:
        raise SystemExit("central directory boundary mismatch")
    ents = []
    p = cdoff
    for _ in range(n_tot):
        if b[p:p+4] != b"PK\x01\x02":
            raise SystemExit(f"bad central header at 0x{p:X}")
        (sg, vm, vn, flg, meth, mt, md, crc, cs, us, nl, el, cl,
         dsk, iat, eat, lho) = CDH.unpack_from(b, p)
        name = b[p+46:p+46+nl].decode("utf-8", "surrogateescape")
        comment = bytes(b[p+46+nl+el: p+46+nl+el+cl])
        lho_extra = None    # offset, inside the central record, of a 64-bit lh_off
        if U32 in (cs, us, lho):
            if not zip64:
                raise SystemExit(f"ZIP64 member without ZIP64 end record: {name}")
            ep = p + 46 + nl
            for hid, data in split_extra(b[ep:ep + el]):
                if hid == 0x0001:
                    us, cs, lho, at = zip64_slots(us, cs, lho, data, name)
                    if at is not None:
                        lho_extra = ep + 4 + at - p
                    break
                ep += 4 + len(data)
            else:
                raise SystemExit(f"ZIP64 member has no ZIP64 extra field: {name}")
            if dsk == 0xFFFF:
                raise SystemExit("multi-disk zip - unsupported")
        ents.append(dict(raw=None, off=p, name=name, vm=vm, vn=vn, flags=flg,
                         method=meth, mtime=mt, mdate=md, crc=crc, csize=cs,
                         usize=us, nl=nl, el=el, cl=cl, comment=comment, iattr=iat,
                         eattr=eat, lh_off=lho, cd_len=46+nl+el+cl,
                         lho_extra=lho_extra))
        p += 46 + nl + el + cl
    if p != cdoff + cdsize:
        raise SystemExit("central directory size mismatch")
    return ents, cdoff, cdsize, i, zip64


def deflate_file(fh, level=6):
    """Stream-deflate an open file; return (crc, csize, usize, blob_dir)."""
    crc = 0
    n = 0
    co = zlib.compressobj(level, zlib.DEFLATED, -15)
    chunks = []
    while True:
        d = fh.read(CHUNK)
        if not d:
            break
        crc = zlib.crc32(d, crc)
        n += len(d)
        c = co.compress(d)
        if c:
            chunks.append(c)
    chunks.append(co.flush())
    return crc & 0xFFFFFFFF, sum(len(c) for c in chunks), n, chunks


def local_hdr_info(b, e):
    """Read the ORIGINAL local file header of entry e.

    Returns (version_needed, flags, extra_bytes) so a rewritten member can keep
    the exact ZIP provenance of the member it replaces (local and central
    headers may disagree, so the local one must be read separately).
    """
    (sg, vn, flg, meth, mt, md, crc, cs, us, nl, el) = LFH.unpack_from(b, e["lh_off"])
    if sg != 0x04034B50:
        raise SystemExit(f"bad local header for {e['name']}")
    extra = b[e["lh_off"]+30+nl: e["lh_off"]+30+nl+el]
    # The rewritten member stores its real 32-bit sizes in the header, so a
    # ZIP64 block copied from the old member would contradict them.
    extra = b"".join(struct.pack("<HH", hid, len(d)) + d
                     for hid, d in split_extra(extra) if hid != 0x0001)
    return vn, flg & ~0x08, bytes(extra)   # drop bit 3 (data descriptor)


def main():
    inp, outp, spec = sys.argv[1], sys.argv[2], sys.argv[3]
    S = json.load(open(spec, encoding="utf-8"))
    repl = S.get("replace", {})
    adds = S.get("add", {})
    drops = S.get("drop_prefix", [])

    fh_in = open(inp, "rb")
    b = mmap.mmap(fh_in.fileno(), 0, access=mmap.ACCESS_READ)
    ents, cdoff, cdsize, eocd_at, zip64 = parse_central(b)
    by_off = sorted(ents, key=lambda e: e["lh_off"])
    for k, e in enumerate(by_off):
        e["span_end"] = by_off[k+1]["lh_off"] if k+1 < len(by_off) else cdoff
    # sanity: every local header really is a local header
    for e in ents:
        if b[e["lh_off"]:e["lh_off"]+4] != b"PK\x03\x04":
            raise SystemExit(f"bad local header for {e['name']} at 0x{e['lh_off']:X}")
    names = {e["name"] for e in ents}
    for n in repl:
        if n not in names:
            raise SystemExit(f"replace target not in archive: {n}")

    kept = []
    out = open(outp, "wb", buffering=1 << 22)
    pos = 0
    stats = []
    for e in by_off:
        nm = e["name"]
        if any(nm.startswith(p) for p in drops):
            stats.append(("DROP ", nm, 0, e["span_end"]-e["lh_off"]))
            continue
        if nm in repl:
            path = repl[nm]
            with open(path, "rb") as fh:
                crc, csize, usize, chunks = deflate_file(fh)
            nb = nm.encode()
            lvn, lflg, lextra = local_hdr_info(b, e)
            lh = LFH.pack(0x04034B50, lvn, lflg, 8, e["mtime"], e["mdate"],
                          crc, csize, usize, len(nb), len(lextra))
            new_off = pos
            out.write(lh); out.write(nb); out.write(lextra)
            for c in chunks:
                out.write(c)
            pos += len(lh) + len(nb) + len(lextra) + csize
            e2 = dict(e, crc=crc, csize=csize, usize=usize, method=8, flags=lflg,
                      el=len(lextra), extra=lextra, lh_off=new_off, replaced=True)
            kept.append(e2)
            stats.append(("REPL ", nm, csize, usize))
            continue
        span = b[e["lh_off"]:e["span_end"]]
        new_off = pos
        out.write(span)
        pos += len(span)
        e2 = dict(e, lh_off=new_off, replaced=False)
        kept.append(e2)
        stats.append(("copy ", nm, e["csize"], e["usize"]))

    cd_start = pos
    for nm in sorted(adds):
        path = adds[nm]
        with open(path, "rb") as fh:
            crc, csize, usize, chunks = deflate_file(fh)
        nb = nm.encode()
        e = dict(name=nm, vm=(3 << 8) | 30, vn=20, flags=0, mtime=0, mdate=0x21,
                 crc=crc, csize=csize, usize=usize, method=8, el=0, cl=0,
                 extra=b"", iattr=0, eattr=0o100644 << 16, lh_off=pos,
                 replaced=True)
        lh = LFH.pack(0x04034B50, e["vn"], e["flags"], 8, 0, 0x21, crc, csize,
                      usize, len(nb), 0)
        out.write(lh); out.write(nb)
        for c in chunks:
            out.write(c)
        pos += len(lh) + len(nb) + csize
        kept.append(e)
        stats.append(("ADD  ", nm, csize, usize))
    cd_start = pos
    for e in kept:
        if e.get("replaced"):
            if e["lh_off"] >= U32 or e["csize"] >= U32 or e["usize"] >= U32:
                raise SystemExit(f"rewritten member needs ZIP64 - unsupported: {e['name']}")
            nb = e["name"].encode()
            extra = e.get("extra", b"")
            ce = CDH.pack(0x02014B50, e["vm"], e["vn"], e["flags"], e["method"],
                          e["mtime"], e["mdate"], e["crc"], e["csize"], e["usize"],
                          len(nb), len(extra), e.get("cl", 0), 0,
                          e.get("iattr", 0), e["eattr"], e["lh_off"])
            out.write(ce); out.write(nb); out.write(extra)
            out.write(e.get("comment", b""))
            pos += 46 + len(nb) + len(extra) + e.get("cl", 0)
        else:
            raw = bytearray(b[e["off"]:e["off"]+e["cd_len"]])
            if e.get("lho_extra") is not None:
                struct.pack_into("<Q", raw, e["lho_extra"], e["lh_off"])
            elif e["lh_off"] >= U32:
                raise SystemExit(f"member moved past 4 GiB without a ZIP64 field: {e['name']}")
            else:
                struct.pack_into("<I", raw, 42, e["lh_off"])
            out.write(raw)
            pos += e["cd_len"]
    cd_size = pos - cd_start
    n = len(kept)
    if zip64 or n >= 0xFFFF or cd_start >= U32 or cd_size >= U32:
        rec_off = pos
        out.write(EOCD64.pack(0x06064B50, EOCD64.size - 12, 45, 45, 0, 0,
                              n, n, cd_size, cd_start))
        out.write(LOC64.pack(0x07064B50, 0, rec_off, 1))
        pos += EOCD64.size + LOC64.size
    out.write(EOCD.pack(0x06054B50, 0, 0, min(n, 0xFFFF), min(n, 0xFFFF),
                        min(cd_size, U32), min(cd_start, U32), 0))
    out.close()
    print(f"entries {len(ents)} -> {len(kept)}   cd 0x{cd_start:X}..0x{pos:X} ({cd_size})")
    print(f"output {outp} {os.path.getsize(outp)} bytes (input {len(b)})")
    for kind, nm, cs, us in stats:
        if kind != "copy ":
            print(f"  {kind} {nm}  cs={cs} us={us}")


if __name__ == "__main__":
    main()
