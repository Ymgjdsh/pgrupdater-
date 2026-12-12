#!/usr/bin/env python3
"""find_profile.py - locate the runtime patch sites of a new Phigros build.

usage: python find_profile.py <decrypted.ipa | UnityFramework>

Prints a RuntimeProfile entry for runtime_profiles.py.  Every site is found
from what the patch scripts themselves verify, so no older IPA is needed:

  quit_sites          Quit prologue whose +0x24 adrp/add loads the
                      "UnityEngine.Application::Quit(System.Int32)" icall name;
                      the parameterless Quit follows at +0x50 (same prologue)
  crash_callback      28-byte PLCrashReporter callback prologue whose address
                      is taken (adrp/add) by the registrar
  availability_entry  __isPlatformVersionAtLeast prologue that packs
                      (major, minor, subminor) with lsl/bfi/bfxil and calls a stub
  cfstring/literal    CFString (flags 0x7C8) pointing at "bundle_id=%@"
  bundle_stub/selref  __objc_stubs entry loading the bundleIdentifier selref
  caves               first 16-byte-aligned address after the last __TEXT section

Any site that is missing or ambiguous is reported and the profile is NOT
printed: confirm such sites by hand (disassembly) before adding a profile.
Re-run the full conversion and its checks afterwards; this only finds sites.
"""
import plistlib
import re
import struct
import sys
import zipfile
from uuid import UUID

import chained2dyld as C

FRAME = "Payload/Phigros.app/Frameworks/UnityFramework.framework/UnityFramework"
PLIST = "Payload/Phigros.app/Info.plist"
QUIT_PROLOGUE = bytes.fromhex("f44fbea9fd7b01a9fd430091")
CRASH_PROLOGUE = bytes.fromhex("ff8301d1fa6701a9f85f02a9f65703a9f44f04a9fd7b05a9fd430191")
AVAIL_PROLOGUE = bytes.fromhex("ff0301d1f65701a9f44f02a9fd7b03a9")


def adrp_page(w, pc):
    imm = ((w >> 5) & 0x7FFFF) << 2 | (w >> 29) & 3
    if imm & (1 << 20):
        imm -= 1 << 21
    return (pc & ~0xFFF) + (imm << 12)


class Image:
    def __init__(self, data):
        self.buf = data
        self.m = C.MachO(data)
        self.secs = {(s["seg"], s["name"]): s for s in self.m.sections}
        first = self.secs[("__TEXT", "__text")]
        last = self.secs.get(("__TEXT", "il2cpp"), first)
        self.code_va = first["addr"]
        size = last["addr"] + last["size"] - first["addr"]
        fo = self.m.foff(first["addr"])
        self.code = data[fo:fo + size - size % 4]
        self.words = struct.unpack_from("<%dI" % (len(self.code) // 4), self.code)

    def sec(self, name, seg=None):
        for (sg, nm), s in self.secs.items():
            if nm == name and (seg is None or sg == seg):
                return s
        return None

    def read(self, va, n):
        fo = self.m.foff(va)
        return self.buf[fo:fo + n]

    def strings(self, text, section):
        s = self.sec(section, "__TEXT")
        data = self.read(s["addr"], s["size"])
        return [s["addr"] + mm.start() for mm in re.finditer(re.escape(text), data)
                if mm.start() == 0 or data[mm.start() - 1] == 0]

    def prologues(self, pattern):
        return [self.code_va + mm.start() for mm in re.finditer(re.escape(pattern), self.code)
                if mm.start() % 4 == 0]

    def taken_addresses(self):
        """{address: [sites]} for every adrp+add pair (add within 3 instructions)."""
        if getattr(self, "_taken", None) is None:
            taken = {}
            words = self.words
            for i, w in enumerate(words):
                if w & 0x9F000000 != 0x90000000:
                    continue
                page = adrp_page(w, self.code_va + i * 4)
                rd = w & 31
                for w2 in words[i + 1:i + 4]:
                    if w2 & 0xFFC00000 == 0x91000000 and (w2 >> 5) & 31 == rd:
                        taken.setdefault(page + ((w2 >> 10) & 0xFFF), []).append(self.code_va + i * 4)
                        break
            self._taken = taken
        return self._taken

    def bl_targets(self):
        count = {}
        for i, w in enumerate(self.words):
            if w & 0xFC000000 == 0x94000000:
                imm = w & 0x3FFFFFF
                if imm & (1 << 25):
                    imm -= 1 << 26
                t = self.code_va + i * 4 + imm * 4
                count[t] = count.get(t, 0) + 1
        return count


def one(label, found, problems):
    if len(found) != 1:
        problems.append("%s: %d candidates %s" % (label, len(found), [hex(x) for x in found[:8]]))
        return None
    return found[0]


def locate(data):
    img = Image(data)
    problems = []
    lc = img.m.lc(0x1B)
    uuid = str(UUID(bytes=bytes(lc[0]["raw"][8:24])))

    lits = set(img.strings(b"UnityEngine.Application::Quit(System.Int32)\0", "__cstring"))
    quits = []
    for va in img.prologues(QUIT_PROLOGUE):
        w0, w1 = struct.unpack("<II", img.read(va + 0x24, 8))
        if (w0 & 0x9F00001F == 0x90000008 and w1 & 0xFFC003FF == 0x91000108
                and adrp_page(w0, va + 0x24) + ((w1 >> 10) & 0xFFF) in lits):
            quits.append(va)
    quit = one("Application.Quit(int)", quits, problems)
    if quit is not None and img.read(quit + 0x50, 12) != QUIT_PROLOGUE:
        problems.append("Application.Quit(): no Quit prologue at 0x%X" % (quit + 0x50))

    taken = img.taken_addresses()
    # The registrar fills PLCrashReporterCallbacks {version=0, context,
    # handleSignal=callback} on its stack right after building the address:
    #   adrp/add xN ; stp xzr, xM, [sp, #8] ; str xN, [sp, #0x18]
    def registers_callback(site):
        after = struct.unpack("<4I", img.read(site + 8, 16))
        return (any(w & 0xFFFF83FF == 0xA90083FF for w in after)
                and any(w & 0xFFFFFFE0 == 0xF9000FE0 for w in after))
    crash = one("crash callback", [va for va in img.prologues(CRASH_PROLOGUE)
                                   if any(registers_callback(s) for s in taken.get(va, ()))],
                problems)

    callers = img.bl_targets()
    avail = []
    for va in img.prologues(AVAIL_PROLOGUE):
        body = struct.unpack("<24I", img.read(va, 96))
        packs = (any(w & 0xFFFFFFE0 == 0x53103C20 for w in body)       # lsl wN, w1, #16
                 and any(w & 0xFFFFFFE0 == 0x33181C40 for w in body)    # bfi wN, w2, #8, #8
                 and any(w & 0xFFFFFFE0 == 0x33001C60 for w in body))   # bfxil wN, w3, #0, #8
        if packs and callers.get(va, 0) > 0:
            avail.append(va)
    avail = one("availability helper", avail, problems)

    literal = one("bundle_id literal", img.strings(b"bundle_id=%@\0", "__cstring"), problems)
    cfs = img.sec("__cfstring")
    cfstring = None
    if literal is not None and cfs:
        raw = img.read(cfs["addr"], cfs["size"])
        cfstring = one("bundle_id CFString", [
            cfs["addr"] + o for o in range(0, cfs["size"], 32)
            if struct.unpack_from("<Q", raw, o + 8)[0] == 0x7C8
            and struct.unpack_from("<Q", raw, o + 16)[0] & 0xFFFFFFFFF == literal], problems)

    names = set(img.strings(b"bundleIdentifier\0", "__objc_methname"))
    sr = img.sec("__objc_selrefs")
    raw = img.read(sr["addr"], sr["size"])
    selref = one("bundleIdentifier selref", [
        sr["addr"] + o for o in range(0, sr["size"], 8)
        if struct.unpack_from("<Q", raw, o)[0] & 0xFFFFFFFFF in names], problems)
    stub = None
    st = img.sec("__objc_stubs")
    if selref is not None and st:
        raw = img.read(st["addr"], st["size"])
        found = []
        for o in range(0, st["size"] - 0x14, 4):
            w0, w1 = struct.unpack_from("<II", raw, o)
            pc = st["addr"] + o
            if (w0 & 0x9F00001F == 0x90000001 and w1 & 0xFFC003FF == 0xF9400021
                    and adrp_page(w0, pc) + ((w1 >> 10) & 0xFFF) * 8 == selref
                    and struct.unpack_from("<I", raw, o + 0x10)[0] == 0xD61F0200):
                found.append(pc)
        stub = one("bundleIdentifier stub", found, problems)

    cave = C.text_code_va(img.m, img.buf)
    return uuid, (quit, crash, avail, cfstring, literal, stub, selref, cave), problems


def main(argv):
    if len(argv) != 2:
        raise SystemExit(__doc__)
    path = argv[1]
    version = None
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            version = plistlib.loads(z.read(PLIST)).get("CFBundleShortVersionString")
            data = z.read(FRAME)
    else:
        data = open(path, "rb").read()
    uuid, (quit, crash, avail, cfstring, literal, stub, selref, cave), problems = locate(data)
    print("UnityFramework UUID:", uuid, " IPA version:", version or "unknown")
    if problems:
        print("NOT printing a profile; resolve these by hand:")
        for p in problems:
            print("  -", p)
        return 1
    print('    "%s": RuntimeProfile(' % uuid)
    print('        "%s", (0x%X, 0x%X), 0x%X, 0x%X,' % (version or "?", quit, quit + 0x50, crash, avail))
    print('        0x%X, 0x%X, 0x%X, 0x%X,' % (cfstring, literal, stub, selref))
    print('        0x%X, 0x%X, 0x%X),' % (cave, cave, cave))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
