#!/usr/bin/env python3
"""
Android sparse image reader, virtual seekable view, and unsparser.
Adapted from MysticGSI tools/extractor/formats/sparse.py with SparseFileView
so LP partitions can be unpacked directly from a sparse super.img without
writing an intermediate raw super_raw.img to disk.
"""

import bisect
import os
import struct
import tempfile
from typing import List, Optional, Tuple, Union

SPARSE_HEADER_MAGIC = 0xED26FF3A
SPARSE_HEADER_FORMAT = "<I4H4I"
SPARSE_HEADER_SIZE = 28

CHUNK_HEADER_FORMAT = "<2H2I"
CHUNK_HEADER_SIZE = 12

CHUNK_TYPE_RAW = 0xCAC1
CHUNK_TYPE_FILL = 0xCAC2
CHUNK_TYPE_DONT_CARE = 0xCAC3
CHUNK_TYPE_CRC32 = 0xCAC4

BUFFER_SIZE = 1024 * 1024


def is_sparse(file_path: Union[str, os.PathLike]) -> bool:
    try:
        with open(file_path, "rb") as f:
            raw = f.read(4)
            return len(raw) == 4 and struct.unpack("<I", raw)[0] == SPARSE_HEADER_MAGIC
    except (OSError, struct.error):
        return False


class SparseFileView:
    """Read-only seekable file-like view over an Android sparse image."""

    def __init__(self, path: Union[str, os.PathLike]):
        self.path = str(path)
        self._fp = open(self.path, "rb")
        self._pos = 0
        self._starts: List[int] = []
        # Each entry: (start, end, chunk_type, data_or_pattern)
        # - RAW: data_or_pattern is file offset of raw payload
        # - FILL: data_or_pattern is 4-byte pattern
        # - DONT_CARE: data_or_pattern is None
        self._chunks: List[Tuple[int, int, int, Optional[Union[int, bytes]]]] = []
        self.supplied: List[Tuple[int, int]] = []
        self.size = 0
        self._parse_index()

    def _parse_index(self) -> None:
        self._fp.seek(0)
        hdr = self._fp.read(SPARSE_HEADER_SIZE)
        if len(hdr) != SPARSE_HEADER_SIZE:
            raise RuntimeError(f"Truncated sparse header in {self.path}")
        magic, major, _minor, file_hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks, _ = struct.unpack(
            SPARSE_HEADER_FORMAT, hdr
        )
        if (
            magic != SPARSE_HEADER_MAGIC
            or major != 1
            or file_hdr_sz < SPARSE_HEADER_SIZE
            or chunk_hdr_sz < CHUNK_HEADER_SIZE
            or blk_sz <= 0
            or blk_sz % 4 != 0
        ):
            raise RuntimeError(f"Invalid sparse image header in {self.path}")

        if file_hdr_sz > SPARSE_HEADER_SIZE:
            self._fp.seek(file_hdr_sz - SPARSE_HEADER_SIZE, os.SEEK_CUR)

        out_off = 0
        for _ in range(total_chunks):
            ch_raw = self._fp.read(CHUNK_HEADER_SIZE)
            if len(ch_raw) < CHUNK_HEADER_SIZE:
                raise RuntimeError(f"Truncated sparse chunk header in {self.path}")
            chunk_type, _, chunk_sz, total_sz = struct.unpack(CHUNK_HEADER_FORMAT, ch_raw)
            if chunk_hdr_sz > CHUNK_HEADER_SIZE:
                self._fp.seek(chunk_hdr_sz - CHUNK_HEADER_SIZE, os.SEEK_CUR)
            if total_sz < chunk_hdr_sz:
                raise RuntimeError(f"Invalid sparse chunk size in {self.path}")

            payload_len = total_sz - chunk_hdr_sz
            data_bytes = chunk_sz * blk_sz

            if chunk_type == CHUNK_TYPE_RAW:
                if payload_len != data_bytes:
                    raise RuntimeError(f"Invalid sparse RAW chunk size in {self.path}")
                file_data_off = self._fp.tell()
                self._starts.append(out_off)
                self._chunks.append((out_off, out_off + data_bytes, CHUNK_TYPE_RAW, file_data_off))
                self.supplied.append((out_off, out_off + data_bytes))
                self._fp.seek(payload_len, os.SEEK_CUR)
                out_off += data_bytes
            elif chunk_type == CHUNK_TYPE_FILL:
                if payload_len != 4:
                    raise RuntimeError(f"Invalid sparse FILL chunk size in {self.path}")
                pattern = self._fp.read(4)
                if len(pattern) != 4:
                    raise RuntimeError(f"Truncated sparse FILL chunk in {self.path}")
                self._starts.append(out_off)
                self._chunks.append((out_off, out_off + data_bytes, CHUNK_TYPE_FILL, pattern))
                self.supplied.append((out_off, out_off + data_bytes))
                out_off += data_bytes
            elif chunk_type == CHUNK_TYPE_DONT_CARE:
                if payload_len > 0:
                    self._fp.seek(payload_len, os.SEEK_CUR)
                self._starts.append(out_off)
                self._chunks.append((out_off, out_off + data_bytes, CHUNK_TYPE_DONT_CARE, None))
                out_off += data_bytes
            elif chunk_type == CHUNK_TYPE_CRC32:
                if chunk_sz != 0 or payload_len != 4:
                    raise RuntimeError(f"Invalid sparse CRC32 chunk in {self.path}")
                self._fp.seek(4, os.SEEK_CUR)
            else:
                raise RuntimeError(f"Unknown sparse chunk type {chunk_type:#x} in {self.path}")

        expected_size = total_blks * blk_sz
        if out_off != expected_size:
            raise RuntimeError(f"Sparse size mismatch in {self.path}: got {out_off}, expected {expected_size}")
        self.size = expected_size

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_SET:
            new_pos = offset
        elif whence == os.SEEK_CUR:
            new_pos = self._pos + offset
        elif whence == os.SEEK_END:
            new_pos = self.size + offset
        else:
            raise ValueError(f"Invalid whence: {whence}")
        if new_pos < 0:
            raise ValueError(f"Negative seek position: {new_pos}")
        self._pos = new_pos
        return self._pos

    def tell(self) -> int:
        return self._pos

    def read(self, size: int = -1) -> bytes:
        if self._pos >= self.size or size == 0:
            return b""
        if size is None or size < 0:
            end_pos = self.size
        else:
            end_pos = min(self.size, self._pos + size)
        remaining = end_pos - self._pos
        out = bytearray()

        while remaining > 0:
            idx = bisect.bisect_right(self._starts, self._pos) - 1
            if idx < 0:
                break
            c_start, c_end, c_type, c_data = self._chunks[idx]
            rel = self._pos - c_start
            avail = c_end - self._pos
            take = min(remaining, avail)

            if c_type == CHUNK_TYPE_RAW:
                self._fp.seek(int(c_data) + rel)
                buf = self._fp.read(take)
                if len(buf) != take:
                    raise RuntimeError(f"Truncated RAW read from sparse image {self.path}")
                out.extend(buf)
            elif c_type == CHUNK_TYPE_FILL:
                pat = c_data
                phase = rel % 4
                rotated = pat[phase:] + pat[:phase]
                reps = (take + 3) // 4
                out.extend((rotated * reps)[:take])
            else:
                out.extend(b"\x00" * take)

            self._pos += take
            remaining -= take

        return bytes(out)

    def close(self) -> None:
        if not self._fp.closed:
            self._fp.close()

    def __enter__(self) -> "SparseFileView":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()


def _copy(in_f, out_f, size: int, buffer_size: int) -> int:
    written = 0
    while written < size:
        buf = in_f.read(min(size - written, buffer_size))
        if not buf:
            break
        out_f.write(buf)
        written += len(buf)
    return written


def _copy_all(in_f, out_f, buffer_size: int) -> int:
    written = 0
    while True:
        buf = in_f.read(buffer_size)
        if not buf:
            return written
        out_f.write(buf)
        written += len(buf)


def _fill(out_f, pattern: bytes, size: int, buffer_size: int) -> int:
    expanded = pattern * (min(buffer_size, size) // 4 or 1)
    written = 0
    while written < size:
        to_write = min(size - written, len(expanded))
        out_f.write(expanded[:to_write])
        written += to_write
    return written


def _write_chunks(in_f, out_f, header, buffer_size: int, supplied=None):
    (_, _, _, file_hdr_sz, chunk_hdr_sz, blk_sz, _, total_chunks, _) = header
    written_blocks = 0
    output_start = out_f.tell()

    if file_hdr_sz > SPARSE_HEADER_SIZE:
        in_f.seek(file_hdr_sz - SPARSE_HEADER_SIZE, os.SEEK_CUR)

    for _ in range(total_chunks):
        chunk_hdr = in_f.read(CHUNK_HEADER_SIZE)
        if len(chunk_hdr) < CHUNK_HEADER_SIZE:
            raise RuntimeError("Truncated sparse chunk header")
        chunk_type, _, chunk_sz, total_sz = struct.unpack(CHUNK_HEADER_FORMAT, chunk_hdr)
        if chunk_hdr_sz > CHUNK_HEADER_SIZE:
            in_f.seek(chunk_hdr_sz - CHUNK_HEADER_SIZE, os.SEEK_CUR)

        data_bytes = chunk_sz * blk_sz
        if total_sz < chunk_hdr_sz:
            raise RuntimeError("Invalid sparse chunk size")
        if chunk_type == CHUNK_TYPE_RAW:
            if total_sz - chunk_hdr_sz != data_bytes:
                raise RuntimeError("Invalid sparse RAW chunk size")
            if _copy(in_f, out_f, data_bytes, buffer_size) != data_bytes:
                raise RuntimeError("Truncated sparse RAW chunk")
        elif chunk_type == CHUNK_TYPE_FILL:
            if total_sz - chunk_hdr_sz != 4:
                raise RuntimeError("Invalid sparse FILL chunk size")
            pattern = in_f.read(4)
            if len(pattern) != 4:
                raise RuntimeError("Truncated sparse FILL chunk")
            _fill(out_f, pattern, data_bytes, buffer_size)
        elif chunk_type == CHUNK_TYPE_DONT_CARE:
            if total_sz != chunk_hdr_sz:
                raise RuntimeError("Invalid sparse DONT_CARE chunk size")
            out_f.seek(data_bytes, os.SEEK_CUR)
        elif chunk_type == CHUNK_TYPE_CRC32:
            if chunk_sz or total_sz - chunk_hdr_sz != 4:
                raise RuntimeError("Invalid sparse CRC32 chunk size")
            if len(in_f.read(4)) != 4:
                raise RuntimeError("Truncated sparse CRC32 chunk")
        else:
            raise RuntimeError(f"Unknown sparse chunk type: {chunk_type}")
        if supplied is not None and chunk_type in (CHUNK_TYPE_RAW, CHUNK_TYPE_FILL):
            supplied.append(
                (
                    output_start + written_blocks * blk_sz,
                    output_start + (written_blocks + chunk_sz) * blk_sz,
                )
            )
        written_blocks += chunk_sz
    if written_blocks != header[6]:
        raise RuntimeError("Sparse block count does not match header")


def expand(in_f, out_f, offset: int = 0, buffer_size: int = BUFFER_SIZE, supplied=None) -> int:
    start = in_f.tell()
    header_data = in_f.read(SPARSE_HEADER_SIZE)
    out_f.seek(offset)
    header = None
    if len(header_data) == SPARSE_HEADER_SIZE:
        header = struct.unpack(SPARSE_HEADER_FORMAT, header_data)
    if header is None or header[0] != SPARSE_HEADER_MAGIC:
        if header_data[:4] == struct.pack("<I", SPARSE_HEADER_MAGIC):
            raise RuntimeError("Truncated sparse image header")
        in_f.seek(start)
        _copy_all(in_f, out_f, buffer_size)
        if supplied is not None:
            supplied.append((offset, out_f.tell()))
        return out_f.tell()

    if (
        header[1] != 1
        or header[3] < SPARSE_HEADER_SIZE
        or header[4] < CHUNK_HEADER_SIZE
        or header[5] <= 0
        or header[5] % 4
        or buffer_size < 4
    ):
        raise RuntimeError("Invalid sparse image header")
    _write_chunks(in_f, out_f, header, buffer_size, supplied)
    blk_sz, total_blks = header[5], header[6]
    return max(out_f.tell(), offset + blk_sz * total_blks)


def unsparse(
    input_files: Union[str, os.PathLike, List[Union[str, os.PathLike]]],
    output_file: Union[str, os.PathLike],
    buffer_size: int = BUFFER_SIZE,
    supplied: Optional[List[Tuple[int, int]]] = None,
) -> bool:
    """Unsparse one image or split sparse chunks into a raw image."""
    if isinstance(input_files, (str, os.PathLike)):
        input_files = [str(input_files)]
    else:
        input_files = [str(p) for p in input_files]
    output_file = str(output_file)
    if not input_files or not all(os.path.isfile(p) for p in input_files):
        return False

    out_dir = os.path.dirname(output_file)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    end = 0
    with tempfile.TemporaryDirectory(prefix="unsparse-", dir=out_dir or ".") as staging:
        converted = os.path.join(staging, "image.img")
        with open(converted, "wb") as out_f:
            for in_file in input_files:
                with open(in_file, "rb") as in_f:
                    offset = 0 if is_sparse(in_file) else end
                    end = max(end, expand(in_f, out_f, offset, buffer_size, supplied))
            out_f.truncate(end)
        if end == 0:
            return False
        os.replace(converted, output_file)

    return os.path.getsize(output_file) > 0
