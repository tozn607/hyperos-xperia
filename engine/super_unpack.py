#!/usr/bin/env python3
"""
Android dynamic partitions (super.img / LP metadata) extractor.
Adapted from MysticGSI tools/extractor/formats/super.py to read sparse
super.img directly via SparseFileView (no intermediate super_raw.img).
"""

import hashlib
import os
import re
import struct
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Set, Union

from engine.sparse import SparseFileView, is_sparse, unsparse

LP_METADATA_GEOMETRY_MAGIC = 0x616C4467
LP_METADATA_HEADER_MAGIC = 0x414C5030

LP_PARTITION_RESERVED_BYTES = 4096
LP_METADATA_GEOMETRY_SIZE = 4096
LP_SECTOR_SIZE = 512

LP_TARGET_TYPE_LINEAR = 0
LP_TARGET_TYPE_ZERO = 1

GEOMETRY_FORMAT = "<II32sIII"
HEADER_FORMAT = "<IHHI32sI32s12I"
HEADER_CHECKSUM = slice(12, 44)
TABLES_CHECKSUM = slice(48, 80)

MB = 1024 * 1024

GEOMETRY_LOCATIONS = (
    (0, 0),
    (LP_PARTITION_RESERVED_BYTES, LP_PARTITION_RESERVED_BYTES),
    (LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE, LP_PARTITION_RESERVED_BYTES),
)


class LpExtent:
    def __init__(self, num_sectors: int, target_type: int, target_data: int, target_source: int):
        self.num_sectors = num_sectors
        self.target_type = target_type
        self.target_data = target_data
        self.target_source = target_source

    @property
    def num_bytes(self) -> int:
        return self.num_sectors * LP_SECTOR_SIZE

    @property
    def file_offset(self) -> int:
        return self.target_data * LP_SECTOR_SIZE


class LpPartition:
    def __init__(self, name: str, extents: List[LpExtent]):
        self.name = name
        self.extents = extents

    @property
    def num_bytes(self) -> int:
        return sum(ext.num_bytes for ext in self.extents)


def _valid_partition_name(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_]+", name))


def _table_entries(f, offset: int, count: int, entry_size: int, min_size: int):
    f.seek(offset)
    raw = f.read(count * entry_size)
    for i in range(count):
        entry = raw[i * entry_size : (i + 1) * entry_size]
        if len(entry) >= min_size:
            yield entry[:min_size]


def _find_geometry(f, file_size: int):
    for offset, reserved in GEOMETRY_LOCATIONS:
        if offset + 52 > file_size:
            continue
        f.seek(offset)
        raw = f.read(52)
        if len(raw) < 52:
            continue
        fields = struct.unpack(GEOMETRY_FORMAT, raw)
        if fields[0] == LP_METADATA_GEOMETRY_MAGIC:
            return reserved, fields
    return None


def _read_header(f, offset: int, max_size: int) -> Optional[bytes]:
    f.seek(offset)
    head = f.read(128)
    if len(head) < 128 or struct.unpack("<I", head[:4])[0] != LP_METADATA_HEADER_MAGIC:
        return None

    header_size = struct.unpack("<I", head[8:12])[0]
    if not 128 <= header_size <= LP_METADATA_GEOMETRY_SIZE:
        return None
    f.seek(offset)
    header = bytearray(f.read(header_size))
    if len(header) != header_size:
        return None
    checksum = bytes(header[HEADER_CHECKSUM])
    header[HEADER_CHECKSUM] = bytes(32)
    if hashlib.sha256(header).digest() != checksum:
        return None

    tables_size = struct.unpack("<I", head[44:48])[0]
    if tables_size > max_size - header_size:
        return None
    tables = f.read(tables_size)
    if hashlib.sha256(tables).digest() != head[TABLES_CHECKSUM]:
        return None
    return head


def read_lp_metadata(f) -> Optional[Dict[str, LpPartition]]:
    """Return LP partitions from the first valid metadata slot of a raw file or SparseFileView."""
    f.seek(0, os.SEEK_END)
    file_size = f.tell()

    geometry = _find_geometry(f, file_size)
    if geometry is None:
        return None
    reserved, (_, _, _, max_size, slot_count, _) = geometry

    metadata_start = reserved + 2 * LP_METADATA_GEOMETRY_SIZE
    for slot in range(2 * slot_count):
        hdr_offset = metadata_start + slot * max_size
        hdr_data = _read_header(f, hdr_offset, max_size)
        if hdr_data is not None:
            break
    else:
        return None

    (
        _, _, _, header_size, _, _, _,
        part_offset, part_num_entries, part_entry_size,
        ext_offset, ext_num_entries, ext_entry_size,
        _, _, _, _, _, _,
    ) = struct.unpack(HEADER_FORMAT, hdr_data)
    tables_start = hdr_offset + header_size

    extents = [
        LpExtent(*struct.unpack("<QIQI", entry))
        for entry in _table_entries(f, tables_start + ext_offset, ext_num_entries, ext_entry_size, 24)
    ]

    partitions: Dict[str, LpPartition] = {}
    for entry in _table_entries(f, tables_start + part_offset, part_num_entries, part_entry_size, 52):
        raw_name, _, first_ext, num_ext, _ = struct.unpack("<36sIIII", entry)
        name = raw_name.decode("utf-8", errors="ignore").rstrip("\x00")
        if not _valid_partition_name(name):
            return None
        partitions[name] = LpPartition(name, extents[first_ext : first_ext + num_ext])
    return partitions


def _copy_partition(f, part: LpPartition, out_path: Path) -> None:
    with open(out_path, "wb") as out_f:
        out_size = 0
        for ext in part.extents:
            if ext.target_type == LP_TARGET_TYPE_LINEAR:
                if ext.target_source != 0:
                    raise RuntimeError(f"Unsupported LP block device for {part.name}")
                f.seek(ext.file_offset)
                remaining = ext.num_bytes
                while remaining > 0:
                    buf = f.read(min(remaining, MB))
                    if not buf:
                        raise RuntimeError(f"Truncated LP extent for {part.name}")
                    out_f.write(buf)
                    remaining -= len(buf)
                    out_size += len(buf)
            elif ext.target_type == LP_TARGET_TYPE_ZERO:
                out_f.seek(ext.num_bytes, os.SEEK_CUR)
                out_size += ext.num_bytes
            else:
                raise RuntimeError(f"Unsupported LP extent type for {part.name}")
        out_f.truncate(out_size)


def _write_partition(f, part: LpPartition, out_path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="lp-part-", dir=str(out_path.parent)) as scratch:
        candidate = Path(scratch) / "partition.img"
        _copy_partition(f, part, candidate)
        if is_sparse(candidate):
            raw_cand = Path(scratch) / "partition_raw.img"
            if not unsparse(candidate, raw_cand):
                raise RuntimeError(f"Failed to unsparse extracted partition {part.name}")
            os.replace(raw_cand, out_path)
        else:
            os.replace(candidate, out_path)


def unpack_super(
    super_path: Union[str, os.PathLike],
    output_dir: Union[str, os.PathLike],
    target_partitions: Optional[Set[str]] = None,
    logger=None,
) -> List[Path]:
    """Extract dynamic partitions directly from a raw or sparse super.img into <base_name>.img."""
    super_p = Path(super_path)
    out_dir = Path(output_dir)
    if not super_p.is_file():
        return []
    out_dir.mkdir(parents=True, exist_ok=True)

    targets = {p.lower() for p in target_partitions} if target_partitions else None
    sparse_mode = is_sparse(super_p)
    if sparse_mode and logger:
        logger(f"Reading sparse {super_p.name} directly via SparseFileView (no raw temp file)...")

    opener = SparseFileView(super_p) if sparse_mode else open(super_p, "rb")
    extracted: List[Path] = []
    with opener as f:
        partitions = read_lp_metadata(f)
        if partitions is None:
            raise RuntimeError(f"No valid LP metadata found in {super_p.name}")

        supplied = f.supplied if sparse_mode else None
        if logger:
            non_empty = [f"{n} ({p.num_bytes / MB:.1f} MB)" for n, p in sorted(partitions.items()) if p.num_bytes > 0]
            logger(f"LP partitions in {super_p.name}: {', '.join(non_empty)}")

        for name, part in partitions.items():
            base_name = name[:-2] if name.endswith(("_a", "_b")) else name
            if targets is not None and name.lower() not in targets and base_name.lower() not in targets:
                continue
            if part.num_bytes == 0:
                continue
            if supplied is not None and not any(
                left < ext.file_offset + ext.num_bytes and right > ext.file_offset
                for ext in part.extents
                if ext.target_type == LP_TARGET_TYPE_LINEAR
                for left, right in supplied
            ):
                continue
            slot_a = partitions.get(base_name + "_a")
            if name.endswith("_b") and slot_a and slot_a.num_bytes > 0:
                continue

            out_path = out_dir / f"{base_name}.img"
            if logger:
                logger(f"  [*] Extracting {name} -> {out_path.name} ({part.num_bytes / MB:.1f} MB)...")
            _write_partition(f, part, out_path)
            if out_path.is_file() and out_path.stat().st_size > 0:
                extracted.append(out_path)

    return extracted
