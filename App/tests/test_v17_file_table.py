"""The NTFS file-table reader, checked against a hand-built volume image."""

import os
import shutil
import stat
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from reconspace import mft, scanner

CLUSTER, RECORD = 4096, 1024
STAMP = (1_700_000_000 + 11644473600) * 10_000_000


def attribute(kind, value, number=0):
    length = (24 + len(value) + 7) // 8 * 8
    return struct.pack("<IIBBHHHIHH", kind, length, 0, 0, 24, 0, number, len(value), 24, 0) + value.ljust(length - 24, b"\0")


def data_runs(runs, size, first=0, named=b""):
    body, last = b"", 0
    for cluster, count in runs:
        body += bytes([0x42]) + struct.pack("<H", count) + struct.pack("<i", cluster - last)
        last = cluster
    body += b"\0"
    name = named.decode().encode("utf-16-le")
    start = 64 + len(name)
    length = (start + len(body) + 7) // 8 * 8
    total = sum(count for _, count in runs)
    head = struct.pack("<IIBBHHH", 0x80, length, 1, len(name) // 2, 64, 0, 0)
    head += struct.pack("<QQHHIQQQ", first, first + total - 1, start, 0, 0, total * CLUSTER, size, size)
    return (head + name + body).ljust(length, b"\0")


def file_name(parent, name, space=3):
    encoded = name.encode("utf-16-le")
    # The size stored beside a name is often stale, so the reader must not trust this 999.
    return attribute(0x30, struct.pack("<QQQQQQQIIBB", parent | 7 << 48, STAMP, STAMP, STAMP, STAMP, 999, 999, 0, 0, len(name), space) + encoded)


def info(flags=0x20):
    return attribute(0x10, struct.pack("<QQQQIIII", STAMP, STAMP, STAMP, STAMP, flags, 0, 0, 0))


def record(*attributes, flags=1, base=0):
    body = b"".join(attributes) + b"\xff\xff\xff\xff\0\0\0\0"
    raw = bytearray(struct.pack("<4sHHQHHHHIIQH", b"FILE", 48, 3, 0, 7, 1, 56, flags, 56 + len(body), RECORD, base, 0).ljust(56, b"\0") + body)
    assert len(raw) <= RECORD - 2, len(raw)
    raw = raw.ljust(RECORD, b"\0")
    raw[48:50] = b"\x05\xa0"
    for index in (1, 2):
        end = index * 512
        raw[48 + index * 2:50 + index * 2] = raw[end - 2:end]
        raw[end - 2:end] = b"\x05\xa0"
    return bytes(raw)


def volume(records, fragments=1):
    """Lay records out in ``fragments`` pieces; the later ones are only reachable through record 0's attribute list."""
    clusters = (max(records) * RECORD) // CLUSTER + 1
    share = -(-clusters // fragments)
    places = [(100 + index * 50, min(share, clusters - index * share)) for index in range(fragments)]
    size = clusters * RECORD * 4
    if fragments == 1:
        records[0] = record(info(6), data_runs(places, size))
    else:
        listing = struct.pack("<IHBBQQH", 0x80, 32, 0, 26, 0, 0 | 1 << 48, 0).ljust(32, b"\0")
        vcn = places[0][1]
        for index, place in enumerate(places[1:], start=1):
            records[8 + index] = record(data_runs([place], 0, first=vcn), base=0 | 1 << 48)
            listing += struct.pack("<IHBBQQH", 0x80, 32, 0, 26, vcn, 8 + index | 1 << 48, 0).ljust(32, b"\0")
            vcn += place[1]
        records[0] = record(info(6), attribute(0x20, listing), data_runs(places[:1], size))
    image = bytearray((100 + fragments * 50) * CLUSTER)
    boot = bytearray(512)
    boot[3:11] = b"NTFS    "
    struct.pack_into("<HB", boot, 0x0B, 512, CLUSTER // 512)
    struct.pack_into("<QQ", boot, 0x30, 100, 2)
    boot[0x40] = 0xF6  # 2**10 bytes per record
    image[:512] = boot
    for number, raw in records.items():
        position = number * RECORD
        for cluster, count in places:
            if position < count * CLUSTER:
                image[cluster * CLUSTER + position:cluster * CLUSTER + position + RECORD] = raw
                break
            position -= count * CLUSTER
    return image


def reader(image):
    def read_at(position, size):
        assert position % 512 == 0 and size % 512 == 0, "raw volumes need whole sectors"
        return bytes(image[position:position + size])
    return read_at


def table(image):
    return mft.FileTable(mft._Volume(reader(image)))


FOLDER = 3


def sample():
    return {
        5: record(info(6), file_name(5, "."), flags=FOLDER),
        11: record(info(6), file_name(5, "$Extend"), flags=FOLDER),
        20: record(info(), file_name(5, "Docs"), flags=FOLDER),
        21: record(info(), file_name(20, "small.txt"), attribute(0x80, b"hello")),
        22: record(info(), file_name(20, "BIGFIL~1.BIN", 2), file_name(20, "big file.bin", 1), data_runs([(900, 3)], 10_000), data_runs([(950, 9)], 30_000, named=b"stream")),
        23: record(info(), file_name(20, "a"), file_name(5, "b"), attribute(0x80, b"xy")),
        24: record(info(0x420), file_name(5, "link"), attribute(0xC0, struct.pack("<IHH", 0xA0000003, 0, 0)), flags=FOLDER),
        25: record(info(0x420), file_name(5, "symlink.txt"), attribute(0xC0, struct.pack("<IHH", mft._SYMLINK, 0, 0))),
        26: record(info(0x620), file_name(5, "packed.exe"), attribute(0xC0, struct.pack("<IHH", mft._WOF, 0, 0)), data_runs([(960, 1)], 4_000)),
        27: record(info(), file_name(5, "deleted.txt"), attribute(0x80, b"gone"), flags=0),
        # A file whose size lives in a second record.
        28: record(info(), file_name(5, "split.dat")),
        29: record(data_runs([(970, 2)], 8_000), base=28 | 7 << 48),
        30: record(info(), file_name(20, "Inner ☃"), flags=FOLDER),
        # Long enough for text to cross the sector check at byte 510.
        31: record(info(), file_name(30, "x" * 200), attribute(0x80, b"1234567")),
    }


class FileTableTests(unittest.TestCase):
    def folder(self, found, path):
        records = {"R:\\": mft.ROOT_RECORD}
        stack, result = ["R:\\"], None
        for where, entries, _ in found.walk(stack):
            if where == path:
                result = {entry.name: (entry, stats) for entry, stats in entries}
            stack.extend(entry.path for entry, stats in entries if stat.S_ISDIR(stats.st_mode))
        return result

    @unittest.skipUnless(os.sep == "\\", "Windows paths")
    def test_names_sizes_links_and_special_files(self):
        for fragments in (1, 3):
            found = table(volume(sample(), fragments))
            root = self.folder(found, "R:\\")
            self.assertEqual(set(root), {"Docs", "b", "link", "symlink.txt", "packed.exe", "split.dat"})
            self.assertEqual((root["split.dat"][1].st_size, root["packed.exe"][1].st_size), (8_000, 4_000))
            self.assertFalse(root["packed.exe"][1].st_file_attributes & 0x600)
            self.assertTrue(stat.S_ISLNK(root["symlink.txt"][1].st_mode) and root["symlink.txt"][0].is_symlink())
            self.assertTrue(root["link"][1].st_file_attributes & 0x400)
            docs = self.folder(found, "R:\\Docs")
            self.assertEqual({n: s.st_size for n, (_, s) in docs.items()}, {"small.txt": 5, "big file.bin": 10_000, "a": 2, "Inner ☃": 0})
            self.assertEqual((docs["a"][1].st_nlink, docs["a"][1].st_ino), (2, root["b"][1].st_ino))
            self.assertEqual(docs["a"][1].st_mtime, 1_700_000_000)
            self.assertEqual(self.folder(found, "R:\\Docs\\Inner ☃")["x" * 200][1].st_size, 7)

    def test_damage_is_never_passed_off_as_a_result(self):
        good = volume(sample())
        with self.assertRaises(ValueError):
            table(bytearray(len(good)))
        torn = bytearray(good)
        torn[100 * CLUSTER + 510] ^= 1
        with self.assertRaises(ValueError):
            table(torn)
        torn = bytearray(good)
        torn[100 * CLUSTER + 21 * RECORD + 510] ^= 1
        self.assertEqual(table(torn).damaged, 1)
        with self.assertRaises(ValueError):
            table(good[:101 * CLUSTER])

    def test_a_table_that_disagrees_with_windows_is_rejected(self):
        folder = tempfile.mkdtemp(prefix="rs17-")
        self.addCleanup(shutil.rmtree, folder, True)
        for index in range(10):
            Path(folder, f"real{index}.txt").touch()
        with self.assertRaisesRegex(ValueError, "did not match"):
            mft._check_sample(table(volume(sample())), folder)


class ScanEquivalenceTests(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="rs17-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        for name, size in (("a/one.iso", 70_000), ("a/b/two.log", 300), ("a/b/package.json", 2), ("c/three.zip", 90_000), ("four", 1)):
            path = Path(self.root, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"z" * size)
            os.utime(path, (1_700_000_000, 1_700_000_000))

    def _image(self):
        records, numbers, number = {5: record(info(6), file_name(5, "."), flags=FOLDER)}, {self.root: 5}, 40
        for where, folders, files in os.walk(self.root):
            for name in folders + files:
                path = os.path.join(where, name)
                numbers[path] = number
                size = 0 if name in folders else os.path.getsize(path)
                parts = [info(), file_name(numbers[where], name)] + ([] if name in folders else [data_runs([(1, 1)], size)])
                records[number] = record(*parts, flags=FOLDER if name in folders else 1)
                number += 1
        return volume(records)

    def _scan(self, load, **conditions):
        config = scanner.ScanConfig(root=self.root, duplicate_min_bytes=1, interesting_file_min_bytes=1)
        with mock.patch.object(scanner, "is_mechanical", return_value=True), \
                mock.patch.object(scanner, "is_user_admin", return_value=conditions.get("admin", True)), \
                mock.patch.object(scanner.os.path, "splitdrive", return_value=("R:", os.sep)), \
                mock.patch.object(scanner.mft, "load", load):
            return scanner.scan_filesystem(config)

    def test_both_methods_report_the_same_drive(self):
        walked = self._scan(mock.Mock(side_effect=OSError("denied")))
        read = self._scan(lambda root, tick: table(self._image()))
        self.assertEqual((walked.stats.scan_method, read.stats.scan_method), ("folders", "file table"))
        for field in ("directory_sizes", "directory_file_counts", "project_markers"):
            self.assertEqual(getattr(walked, field), getattr(read, field), field)
        self.assertEqual([(f.path, f.size_bytes) for f in walked.top_files], [(f.path, f.size_bytes) for f in read.top_files])
        self.assertEqual((walked.stats.files_seen, walked.stats.bytes_seen), (read.stats.files_seen, read.stats.bytes_seen))

    def test_standard_users_never_touch_the_raw_drive(self):
        load = mock.Mock()
        self._scan(load, admin=False)
        load.assert_not_called()


if __name__ == "__main__":
    unittest.main()
