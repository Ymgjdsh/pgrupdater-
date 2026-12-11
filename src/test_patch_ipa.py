"""ZIP signatures in opaque game data must not be mistaken for records."""
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import patch_ipa as pack


class ArchiveTests(unittest.TestCase):
    def archive(self, comment=b""):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("game.data", b"prefixPK\x06\x07suffix")
            z.writestr("replace.me", b"old")
            z.comment = comment
        return out.getvalue()

    def test_signature_in_payload_and_comment_is_not_zip64(self):
        entries, *_ = pack.parse_central(self.archive(b"PK\x06\x07"))
        self.assertEqual([e["name"] for e in entries], ["game.data", "replace.me"])

    def test_fake_eocd_inside_comment_is_ignored(self):
        entries, *_ = pack.parse_central(self.archive(b"PK\x05\x06" + bytes(24)))
        self.assertEqual(len(entries), 2)

    def test_dangling_zip64_locator_is_rejected(self):
        raw = self.archive()
        locator = struct.pack("<IIQI", 0x07064B50, 0, 0, 1)
        with self.assertRaisesRegex(SystemExit, "ZIP64 locator"):
            pack.parse_central(raw[:-22] + locator + raw[-22:])

    @staticmethod
    def zip64_archive():
        """Mimic Info-ZIP output for members past 2 GiB: the second member's
        central record carries lh_off = 0xFFFFFFFF plus a ZIP64 extra, and the
        archive ends with a ZIP64 end record and locator (4.0.5 IPA layout)."""
        raw = ArchiveTests().archive()
        cdsize, cdoff = struct.unpack_from("<II", raw, len(raw) - 22 + 12)
        cd = bytearray(raw[cdoff:cdoff + cdsize])
        first_len = 46 + sum(struct.unpack_from("<HHH", cd, 28))
        second = cd[first_len:]
        nl, el, cl = struct.unpack_from("<HHH", second, 28)
        lho = struct.unpack_from("<I", second, 42)[0]
        struct.pack_into("<I", second, 42, 0xFFFFFFFF)
        struct.pack_into("<H", second, 30, el + 12)
        extra = struct.pack("<HHQ", 1, 8, lho)
        pos = 46 + nl + el
        second = second[:pos] + extra + second[pos:]
        cd = bytes(cd[:first_len]) + bytes(second)
        body = raw[:cdoff] + cd
        rec = struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0, 2, 2, len(cd), cdoff)
        loc = struct.pack("<IIQI", 0x07064B50, 0, len(body), 1)
        eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 2, 2, len(cd), cdoff, 0)
        return body + rec + loc + eocd

    def test_zip64_extra_offsets_are_resolved(self):
        raw = self.zip64_archive()
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            self.assertIsNone(z.testzip())
        entries, cdoff, cdsize, _, zip64 = pack.parse_central(raw)
        self.assertTrue(zip64)
        self.assertEqual(entries[1]["lh_off"], raw.index(b"PK\x03\x04", 1))
        self.assertIsNotNone(entries[1]["lho_extra"])

    def test_zipcheck_follows_zip64_offsets(self):
        import zipcheck
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "z64.ipa"
            path.write_bytes(self.zip64_archive())
            raw = zipcheck.ZipRaw(str(path))
            try:
                problems, warnings = raw.audit()
            finally:
                raw.m.close()
                raw.f.close()
            self.assertEqual(problems, [])
            self.assertEqual(warnings, [])

    def repack(self, source_bytes, keep_zip64):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            source, output = folder / "in.ipa", folder / "out.ipa"
            source.write_bytes(source_bytes)
            replacement = folder / "new.bin"
            replacement.write_bytes(b"replacement")
            spec = folder / "spec.json"
            spec.write_text(json.dumps({"replace": {"game.data": str(replacement)}}))
            result = subprocess.run([sys.executable, pack.__file__, str(source), str(output), str(spec)], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            data = output.read_bytes()
            with zipfile.ZipFile(output) as z:
                self.assertIsNone(z.testzip())
                self.assertEqual(z.read("game.data"), b"replacement")
                self.assertEqual(z.read("replace.me"), b"old")
            entries, *_, zip64 = pack.parse_central(data)
            self.assertEqual(zip64, keep_zip64)
            # the copied member moved: its offset must follow the new layout
            self.assertEqual(data[entries[1]["lh_off"]:entries[1]["lh_off"] + 4], b"PK\x03\x04")

    def test_repack_plain_zip(self):
        self.repack(self.archive(), False)

    def test_repack_zip64_source_keeps_zip64(self):
        self.repack(self.zip64_archive(), True)

    def test_repack_preserves_payload_containing_signature(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            source, output = folder / "in.ipa", folder / "out.ipa"
            source.write_bytes(self.archive())
            replacement = folder / "new.bin"
            replacement.write_bytes(b"replacement")
            spec = folder / "spec.json"
            spec.write_text(json.dumps({"replace": {"replace.me": str(replacement)}}))
            result = subprocess.run([sys.executable, pack.__file__, str(source), str(output), str(spec)], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            with zipfile.ZipFile(output) as z:
                self.assertIsNone(z.testzip())
                self.assertEqual(z.read("game.data"), b"prefixPK\x06\x07suffix")
                self.assertEqual(z.read("replace.me"), b"replacement")


if __name__ == "__main__":
    unittest.main()
