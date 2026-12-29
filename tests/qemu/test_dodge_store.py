"""Exercise SHNGDATA with small synthetic bytes, without a guest or APFS."""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid
import zlib

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import dodge_store as ds


PAGE = 4096
SEED = b"".join(bytes([i + 1]) * PAGE for i in range(10))


def fixture(generation, changes):
    header = struct.pack("<8sIIQ32sI", b"SHNGDATA", 1, 64, 10, sha256(SEED).digest(), generation)
    header += struct.pack("<I", zlib.crc32(header))
    bits = sum(1 << n for n in changes)
    pages = b"".join(changes.get(n, bytes(PAGE)) for n in range(10))
    return header.ljust(PAGE, b"\0") + bits.to_bytes(PAGE, "little") + pages


class StoreTests(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.gettempdir()) / ("madrid-store-" + uuid.uuid4().hex)
        root.mkdir()
        self.addCleanup(shutil.rmtree, root)
        self.seed, self.store, self.output = (root / name for name in ("seed", "store", "work"))
        self.seed.write_bytes(SEED)
        self.args = self.seed, self.store, self.output
        self.enterContext(patch.object(ds, "IMAGE_BYTES", len(SEED)))

    def test_round_trip_and_revert(self):
        before = json.loads(json.dumps(ds.prepare(*self.args)))
        self.assertEqual(self.store.read_bytes(), fixture(0, {}))
        self.assertEqual(self.output.read_bytes(), SEED)
        result = SEED[:7*PAGE] + bytes(PAGE) + b"x"*PAGE + SEED[9*PAGE:]
        self.output.write_bytes(result)
        saved = ds.commit(*self.args, before)
        expected = fixture(1, {7: bytes(PAGE), 8: b"x"*PAGE})
        self.assertEqual(self.store.read_bytes(), expected)
        self.assertEqual((saved["saved_pages"], saved["generation"]), (2, 1))
        self.assertEqual(saved["overlay_sha256"], sha256(expected).hexdigest())
        self.assertEqual(saved["snapshot_sha256"], sha256(result).hexdigest())
        self.output.unlink()
        restored = ds.prepare(*self.args)
        self.assertEqual(self.output.read_bytes(), result)
        self.output.write_bytes(SEED)
        ds.commit(*self.args, restored)
        self.assertEqual(self.store.read_bytes(), fixture(2, {}))
        self.assertEqual(self.seed.read_bytes(), SEED)

    def test_noop_preserves_foreign_bytes(self):
        # v1 permits redundant saved pages and inactive data slots.
        original = fixture(42, {1: SEED[PAGE:2*PAGE]})[:-1] + b"z"
        self.store.write_bytes(original)
        before = ds.prepare(*self.args)
        with patch.object(os, "replace", side_effect=AssertionError):
            self.assertEqual(ds.commit(*self.args, before), before)
        self.assertEqual(self.store.read_bytes(), original)

    def test_concurrent_snapshots(self):
        first = ds.prepare(*self.args)
        other = self.seed, self.store, self.output.with_name("other")
        second = ds.prepare(*other)
        with self.assertRaises(ValueError):
            ds.commit(*other, first)
        self.output.write_bytes(bytes(len(SEED)))
        ds.commit(*self.args, first)
        old = self.store.read_bytes()
        with self.assertRaises(ValueError):
            ds.commit(*other, second)
        self.assertEqual(self.store.read_bytes(), old)
        with ds._transaction(*self.args), self.assertRaises(ValueError):
            ds.commit(*other, second)

    def test_reject_corruption_and_foreign_seed(self):
        good = fixture(1, {})
        for bad in (good[:-1], good + b"x", b"x" + good[1:], good[:60] + b"!"*4 + good[64:],
                    good[:PAGE+1] + b"\x04" + good[PAGE+2:]):
            self.store.write_bytes(bad)
            with self.assertRaises(ValueError):
                ds.prepare(*self.args)
            self.assertFalse(self.output.exists())
            self.assertEqual(self.store.read_bytes(), bad)
        self.store.write_bytes(good)
        self.seed.write_bytes(bytes(len(SEED)))
        with self.assertRaises(ValueError):
            ds.prepare(*self.args)

    def test_detect_payload_damage_after_prepare(self):
        self.store.write_bytes(fixture(1, {9: bytes(PAGE)}))
        state = ds.prepare(*self.args)
        bad = self.store.read_bytes()[:-1] + b"x"
        self.store.write_bytes(bad)
        with self.assertRaises(ValueError):
            ds.commit(*self.args, state)
        self.assertEqual(self.store.read_bytes(), bad)

    def test_failure_is_atomic(self):
        state = ds.prepare(*self.args)
        self.output.write_bytes(bytes(len(SEED)))
        with patch.object(os, "replace", side_effect=OSError), self.assertRaises(OSError):
            ds.commit(*self.args, state)
        self.assertEqual(self.store.read_bytes(), fixture(0, {}))
        self.assertEqual(set(self.seed.parent.iterdir()), set(self.args))
        self.output.unlink()
        self.store.write_bytes(fixture(0xffffffff, {}))
        state = ds.prepare(*self.args)
        self.output.write_bytes(bytes(len(SEED)))
        with self.assertRaises(ValueError):
            ds.commit(*self.args, state)
        self.assertEqual(self.store.read_bytes(), fixture(0xffffffff, {}))

    def test_external_writer_during_commit(self):
        state = ds.prepare(*self.args)
        self.output.write_bytes(bytes(len(SEED)))
        newer = fixture(9, {0: bytes(PAGE)})
        write = ds._write

        def concurrent_write(*args):
            write(*args)
            alternate = self.store.with_name("external")
            alternate.write_bytes(newer)
            os.replace(alternate, self.store)

        with patch.object(ds, "_write", concurrent_write), self.assertRaises(ValueError):
            ds.commit(*self.args, state)
        self.assertEqual(self.store.read_bytes(), newer)

    def test_exclusive_private_files(self):
        self.output.write_bytes(b"reserved")
        with self.assertRaises(FileExistsError):
            ds.prepare(*self.args)
        self.assertEqual(self.output.read_bytes(), b"reserved")
        self.assertFalse(self.store.exists())
        self.output.unlink()
        with self.assertRaises(ValueError):
            ds.prepare(self.seed, self.store, self.seed)
        os.link(self.seed, self.store)
        with self.assertRaises(ValueError):
            ds.prepare(*self.args)
        self.assertEqual(self.seed.read_bytes(), SEED)


if __name__ == "__main__":
    unittest.main()
