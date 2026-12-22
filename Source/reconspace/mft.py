"""Read a whole NTFS drive from its file table instead of opening every folder.

On a hard disk each folder costs at least one seek, so a drive with a million folders takes
most of an hour. The table holds the same names and sizes in one mostly continuous block.
Reading it needs administrator rights and only ever reads. ``load`` compares a sample with
what Windows lists and raises ``ValueError`` on a mismatch; callers then walk folders.
"""

from __future__ import annotations

import os
import stat
import struct
from array import array
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Iterator

ROOT_RECORD = 5
_FIRST_USER_RECORD = 16  # lower numbers are NTFS's own files, which Windows never lists
_CHUNK = 8 * 1024 * 1024
_SYMLINK = 0xA000000C
_WOF = 0x80000017  # transparently compressed by Windows; normal tools see an ordinary file
_REPARSE, _SPARSE, _DIRECTORY = 0x400, 0x200, 0x10
_RECORD_MASK = (1 << 48) - 1
_NONE = 0xFFFFFFFF

_u16 = struct.Struct("<H").unpack_from
_u32 = struct.Struct("<I").unpack_from
_u64 = struct.Struct("<Q").unpack_from
_attribute = struct.Struct("<IIBBH").unpack_from  # type, length, non-resident, name length, name offset
_times = struct.Struct("<QQQQI").unpack_from  # created, modified, record changed, accessed, attributes

ReadAt = Callable[[int, int], bytes]


def _unix(filetime: int) -> float:
    return filetime / 10_000_000 - 11644473600 if filetime else 0.0


def parse_runs(record: Any, offset: int, end: int) -> list[tuple[int | None, int]]:
    """Decode a run list into (first cluster, cluster count); None marks a sparse run."""
    runs: list[tuple[int | None, int]] = []
    cluster = 0
    while offset < end and record[offset]:
        header = record[offset]
        count_size, start_size = header & 15, header >> 4
        offset += 1
        if not count_size or offset + count_size + start_size > end:
            raise ValueError("damaged run list")
        count = int.from_bytes(record[offset:offset + count_size], "little")
        offset += count_size
        if start_size:
            cluster += int.from_bytes(record[offset:offset + start_size], "little", signed=True)
            runs.append((cluster, count))
        else:
            runs.append((None, count))
        offset += start_size
    return runs


def _attributes(record: Any, base: int, size: int) -> Iterator[tuple[int, int, int, int]]:
    """Yield (type, offset, non-resident, name length) for each attribute in a record."""
    offset, end = base + _u16(record, base + 0x14)[0], base + size
    while offset + 16 <= end:
        kind = _u32(record, offset)[0]
        if kind == _NONE:
            return
        _, length, nonresident, name_length, _ = _attribute(record, offset)
        if length < 16 or offset + length > end:
            return
        yield kind, offset, nonresident, name_length
        offset += length


def _repair(record: bytearray, base: int, size: int, sector: int = 512) -> bool:
    """Undo NTFS's per-sector write check. False means the record was caught mid-write."""
    table, count = _u16(record, base + 4)[0], _u16(record, base + 6)[0]
    if count != size // sector + 1 or table + count * 2 > size:
        return False
    marker = record[base + table:base + table + 2]
    for index in range(1, count):
        end = base + index * sector
        if record[end - 2:end] != marker:
            return False
        record[end - 2:end] = record[base + table + index * 2:base + table + index * 2 + 2]
    return True


class _Volume:
    """Geometry of one volume and where its file table lives."""

    def __init__(self, read_at: ReadAt) -> None:
        boot = read_at(0, 4096)
        if boot[3:11] != b"NTFS    ":
            raise ValueError("not an NTFS volume")
        sector, per_cluster = _u16(boot, 0x0B)[0], boot[0x0D]
        self.cluster = sector * (per_cluster if per_cluster <= 128 else 1 << (256 - per_cluster))
        per_record = struct.unpack_from("<b", boot, 0x40)[0]
        self.record = per_record * self.cluster if per_record > 0 else 1 << -per_record
        if self.cluster < 512 or self.record not in (1024, 2048, 4096):
            raise ValueError("unsupported NTFS layout")
        self.read_at = read_at
        self.extents = self._table_extents(_u64(boot, 0x30)[0] * self.cluster)

    def _clean_record(self, position: int) -> bytearray:
        # Raw volumes only accept reads of whole sectors, and sectors can be 4 KB.
        start = position - position % 4096
        data = bytearray(self.read_at(start, 8192)[position - start:position - start + self.record])
        if data[:4] != b"FILE" or not _repair(data, 0, self.record):
            raise ValueError("damaged file table record")
        return data

    def _table_extents(self, start: int) -> list[tuple[int, int]]:
        """Byte ranges of the file table, following its attribute list when it is fragmented."""
        first = self._clean_record(start)
        pieces: dict[int, list[tuple[int | None, int]]] = {}
        listing, used = b"", 0

        def collect(record: bytearray) -> None:
            nonlocal listing, used
            for kind, offset, nonresident, name_length in _attributes(record, 0, self.record):
                end = offset + _u32(record, offset + 4)[0]
                if kind == 0x80 and nonresident and not name_length:
                    if record is first:
                        used = _u64(record, offset + 0x38)[0]  # space past this was never written by NTFS
                    pieces[_u64(record, offset + 0x10)[0]] = parse_runs(record, offset + _u16(record, offset + 0x20)[0], end)
                elif kind == 0x20 and record is first:
                    if nonresident:
                        runs = parse_runs(record, offset + _u16(record, offset + 0x20)[0], end)
                        blob = b"".join(self.read_at(c * self.cluster, n * self.cluster) for c, n in runs if c is not None)
                        listing = blob[:_u64(record, offset + 0x30)[0]]
                    else:
                        value = offset + _u16(record, offset + 0x14)[0]
                        listing = bytes(record[value:value + _u32(record, offset + 0x10)[0]])

        def extents() -> list[tuple[int, int]]:
            known, expected = [], 0
            for vcn in sorted(pieces):
                if vcn != expected:
                    break
                for cluster, count in pieces[vcn]:
                    if cluster is None:
                        raise ValueError("file table has a gap")
                    known.append((cluster * self.cluster, count * self.cluster))
                    expected += count
            return known

        collect(first)
        wanted, offset = [], 0
        while offset + 26 <= len(listing):
            kind, length = _u32(listing, offset)[0], _u16(listing, offset + 4)[0]
            if length < 26:
                break
            number = _u64(listing, offset + 0x10)[0] & _RECORD_MASK
            if kind == 0x80 and not listing[offset + 6] and number:
                wanted.append((_u64(listing, offset + 8)[0], number))
            offset += length
        for _, number in sorted(wanted):
            # NTFS keeps each of these records inside the part of the table mapped before it.
            position = number * self.record
            for start_byte, size in extents():
                if position < size:
                    collect(self._clean_record(start_byte + position))
                    break
                position -= size
            else:
                raise ValueError("file table map is incomplete")
        found = extents()
        if not found or (wanted and len(pieces) < len({vcn for vcn, _ in wanted})):
            raise ValueError("file table map is incomplete")
        trimmed, left = [], used - used % self.record
        for start_byte, size in found:
            if left > 0:
                trimmed.append((start_byte, min(size, left)))
                left -= size
        if left > 0 or not trimmed:
            raise ValueError("file table map is incomplete")
        return trimmed

    def chunks(self) -> Iterator[bytearray]:
        """The table in order, reading one piece ahead while the caller parses."""
        jobs = [(start + done, min(_CHUNK, size - done)) for start, size in self.extents for done in range(0, size, _CHUNK)]

        def read(job: tuple[int, int]) -> bytes:
            return self.read_at(job[0], -(-job[1] // 4096) * 4096)  # whole sectors only

        with ThreadPoolExecutor(1) as pool:
            upcoming = pool.submit(read, jobs[0])
            for index in range(len(jobs)):
                data = upcoming.result()
                if index + 1 < len(jobs):
                    upcoming = pool.submit(read, jobs[index + 1])
                if len(data) < jobs[index][1]:
                    raise ValueError("file table could not be read completely")
                yield bytearray(data[:jobs[index][1]])


class TableStat:
    """The parts of ``os.stat_result`` a scan uses."""

    __slots__ = ("st_mode", "st_size", "st_mtime", "st_ctime", "st_birthtime", "st_file_attributes", "st_nlink", "st_ino", "st_dev")


class TableEntry:
    """The parts of ``os.DirEntry`` a scan uses."""

    __slots__ = ("name", "path", "_link")

    def __init__(self, name: str, path: str, link: bool) -> None:
        self.name, self.path, self._link = name, path, link

    def is_symlink(self) -> bool:
        return self._link


class FileTable:
    """Every file on a volume, held in flat arrays: a Python object per file would need gigabytes."""

    def __init__(self, volume: _Volume, progress: Callable[[int, int], None] = lambda files, done: None) -> None:
        records = sum(size for _, size in volume.extents) // volume.record
        if records > _NONE - 1:
            raise ValueError("file table is too large")
        zeros = lambda kind: array(kind, bytes(array(kind).itemsize * records))  # noqa: E731
        self.sizes, self.modified, self.created = zeros("Q"), zeros("Q"), zeros("Q")
        self.attributes, self.tags, self.links = zeros("I"), zeros("I"), zeros("H")
        self.first_child = array("I", b"\xff" * (4 * records))
        # One row per name. A file with several hard links has several names.
        self.row_record, self.row_next, self.row_name = array("I"), array("I"), array("Q")
        self.names = bytearray()
        self.files = self.damaged = 0
        number = total = 0
        for chunk in volume.chunks():
            # A fragment need not end on a record boundary when clusters are smaller than records.
            if number * volume.record != total:
                raise ValueError("unsupported file table layout")
            self._parse(chunk, number, volume.record)
            total += len(chunk)
            number += len(chunk) // volume.record
            progress(self.files, total)

    def _parse(self, data: bytearray, number: int, size: int) -> None:
        sizes, modified, created, attributes, tags, links = self.sizes, self.modified, self.created, self.attributes, self.tags, self.links
        first_child, row_record, row_next, row_name, names = self.first_child, self.row_record, self.row_next, self.row_name, self.names
        limit = len(sizes)
        for base in range(0, len(data) - size + 1, size):
            record = number + base // size
            if data[base:base + 4] != b"FILE" or not data[base + 0x16] & 1:
                continue
            owner = _u64(data, base + 0x20)[0] & _RECORD_MASK or record  # extra records belong to another file
            if owner < _FIRST_USER_RECORD and owner != ROOT_RECORD:
                continue
            if owner >= limit or not _repair(data, base, size):
                self.damaged += 1
                continue
            if owner == record:
                if data[base + 0x16] & 2:
                    attributes[record] |= _DIRECTORY
                else:
                    self.files += 1
            offset, end = base + _u16(data, base + 0x14)[0], base + size
            while offset + 16 <= end:
                kind = _u32(data, offset)[0]
                if kind == _NONE:
                    break
                _, length, nonresident, name_length, _ = _attribute(data, offset)
                if length < 16 or offset + length > end:
                    self.damaged += 1
                    break
                if kind == 0x80:
                    if not name_length:  # named streams are not part of a file's listed size
                        if not nonresident:
                            sizes[owner] = _u32(data, offset + 0x10)[0]
                        elif not _u64(data, offset + 0x10)[0]:  # only the first piece carries the size
                            sizes[owner] = _u64(data, offset + 0x30)[0]
                elif not nonresident:
                    value = offset + _u16(data, offset + 0x14)[0]
                    if kind == 0x30:
                        if data[value + 0x41] != 2:  # 2 is the extra 8.3 short name
                            parent = _u64(data, value)[0] & _RECORD_MASK
                            if parent < limit and owner != ROOT_RECORD:
                                row = len(row_record)
                                length_name = data[value + 0x40]
                                row_record.append(owner)
                                row_next.append(first_child[parent])
                                row_name.append(len(names) << 8 | length_name)
                                first_child[parent] = row
                                names += data[value + 0x42:value + 0x42 + length_name * 2]
                                links[owner] += 1
                    elif kind == 0x10:
                        created[owner], modified[owner], _, _, flags = _times(data, value)
                        attributes[owner] |= flags & ~_DIRECTORY
                    elif kind == 0xC0:
                        tags[owner] = _u32(data, value)[0]
                offset += length

    def listing(self, record: int, path: str) -> list[tuple[TableEntry, TableStat, int]]:
        """One folder's contents as (entry, stat, record number)."""
        prefix = path if path.endswith(os.sep) else path + os.sep
        found = []
        row = self.first_child[record]
        while row != _NONE:
            child, packed = self.row_record[row], self.row_name[row]
            start = packed >> 8
            name = self.names[start:start + (packed & 255) * 2].decode("utf-16-le", "surrogatepass")
            row = self.row_next[row]
            flags, tag = self.attributes[child], self.tags[child]
            if tag == _WOF:
                flags &= ~(_REPARSE | _SPARSE)
            link = bool(flags & _REPARSE) and tag == _SYMLINK
            info = TableStat()
            info.st_mode = stat.S_IFLNK if link else stat.S_IFDIR if flags & _DIRECTORY else stat.S_IFREG
            info.st_size = 0 if flags & _DIRECTORY else self.sizes[child]
            info.st_mtime, info.st_ctime = _unix(self.modified[child]), _unix(self.created[child])
            info.st_birthtime, info.st_file_attributes = info.st_ctime, flags
            info.st_nlink = 1 if flags & _DIRECTORY else self.links[child]
            info.st_ino, info.st_dev = child, 1
            found.append((TableEntry(name, prefix + name, link), info, child))
        return found

    def walk(self, stack: list[str]) -> Iterator[tuple[str, list[tuple[TableEntry, TableStat]], None]]:
        """Same protocol as the folder walker: the caller pushes the subfolders it wants."""
        records = {stack[0]: ROOT_RECORD}
        while stack:
            path = stack.pop()
            found = self.listing(records.pop(path), path)
            for entry, info, child in found:
                if info.st_file_attributes & _DIRECTORY:
                    records[entry.path] = child
            yield path, [(entry, info) for entry, info, _ in found], None


def _check_sample(table: FileTable, root: str, folders: int = 25) -> None:
    """Compare some folders with Windows' own listing. A live drive changes, so allow a few misses."""
    queue, seen, wrong = [(ROOT_RECORD, root)], 0, 0
    for record, path in queue:
        try:
            with os.scandir(path) as listing:
                real = {entry.name: entry.is_dir(follow_symlinks=False) for entry in listing}
        except OSError:
            continue
        mine = {entry.name: (info, child) for entry, info, child in table.listing(record, path)}
        seen += len(real)
        wrong += len(real.keys() ^ mine.keys())
        for name in real.keys() & mine.keys():
            info, child = mine[name]
            folder = bool(info.st_file_attributes & _DIRECTORY)
            wrong += folder != real[name]
            if folder and not info.st_file_attributes & _REPARSE and len(queue) < folders:
                queue.append((child, os.path.join(path, name)))
    if wrong > max(3, seen // 20):
        raise ValueError(f"file table did not match Windows' listing ({wrong} of {seen} names differ)")


def load(root: str, progress: Callable[[int, int], None] = lambda files, done: None) -> FileTable:
    """Read the file table of a drive such as ``T:\\``. Raises OSError or ValueError if it cannot be trusted."""
    handle = os.open("\\\\.\\" + root[:2], os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        def read_at(position: int, size: int) -> bytes:
            os.lseek(handle, position, os.SEEK_SET)
            parts = []
            while size > 0:
                part = os.read(handle, size)
                if not part:
                    break
                parts.append(part)
                size -= len(part)
            return b"".join(parts)

        table = FileTable(_Volume(read_at), progress)
    finally:
        os.close(handle)
    _check_sample(table, root)
    return table
