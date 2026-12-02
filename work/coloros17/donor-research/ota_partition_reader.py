"""Read selected bytes from source-independent OTA operations on demand.

This verifies each fetched blob against its manifest hash. It does not verify
the OTA signature or the hash of an entire partition.
"""

import bz2
import hashlib
import lzma
from bisect import bisect_right
from dataclasses import dataclass
from functools import lru_cache

from oplus_tool.payload import fields, first


MAX_OPERATION_BYTES = 64 * 1024 * 1024
MAX_READ_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class Operation:
    kind: int
    offset: int
    length: int
    digest: bytes
    output_size: int


@dataclass(frozen=True)
class Extent:
    start: int
    end: int
    operation: int
    operation_offset: int


class OtaPartitionReader:
    """A file-like view of destination extents from an upstream parsed OTA."""

    def __init__(self, source, info, partition):
        if info.compressed:
            raise ValueError("Random access needs a raw payload or stored ZIP member")
        self.source = source
        self.size = partition.size
        self.position = 0
        self.downloaded_bytes = 0
        self.verified_operations = 0
        self.operations = []
        self.extents = []
        block_size = first(fields(info.manifest), 3, 4096)
        if not isinstance(block_size, int) or not 0 < block_size <= 65536:
            raise ValueError("Invalid OTA block size")

        for index, raw in enumerate(partition.operations):
            metadata = fields(raw["raw"])
            output_size = 0
            for field, _, raw_extent in metadata:
                if field != 6:
                    continue
                extent = fields(raw_extent)
                start = first(extent, 1, 0) * block_size
                length = first(extent, 2, 0) * block_size
                if length <= 0 or start + length > self.size:
                    raise ValueError("Unexpected OTA destination extent")
                self.extents.append(Extent(start, start + length, index, output_size))
                output_size += length
            self.operations.append(Operation(
                raw["type"], info.payload_offset + info.data_offset + raw["offset"],
                raw["length"], first(metadata, 8, b""), output_size,
            ))

        self.extents.sort(key=lambda extent: extent.start)
        self.starts = [extent.start for extent in self.extents]
        if any(left.end > right.start for left, right in zip(self.extents, self.extents[1:])):
            raise ValueError("Overlapping OTA destination extents have unsupported ordering")
        self._cached_operation = lru_cache(maxsize=8)(self._read_operation)

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        if whence == 1:
            offset += self.position
        elif whence == 2:
            offset += self.size
        elif whence != 0:
            raise ValueError("Invalid seek origin")
        if not 0 <= offset <= self.size:
            raise ValueError("Seek outside OTA partition")
        self.position = offset
        return offset

    def _read_operation(self, index):
        operation = self.operations[index]
        if not 0 < operation.output_size <= MAX_OPERATION_BYTES:
            raise ValueError("OTA destination exceeds the supported operation size")
        if operation.kind == 6 and operation.length == 0:
            return bytes(operation.output_size)
        if operation.kind not in (0, 1, 8, 14):
            raise ValueError(f"Unsupported OTA operation kind {operation.kind}")
        if not 0 < operation.length <= MAX_OPERATION_BYTES or len(operation.digest) != 32:
            raise ValueError("OTA operation has no usable size or SHA-256")

        self.source.seek(operation.offset)
        encoded = self.source.read(operation.length)
        self.downloaded_bytes += len(encoded)
        if len(encoded) != operation.length or hashlib.sha256(encoded).digest() != operation.digest:
            raise ValueError("OTA operation SHA-256 does not match its manifest")
        self.verified_operations += 1

        if operation.kind == 14:
            try:
                import zstandard
            except ImportError as error:
                raise ValueError("Reading OTA Zstandard operations requires the zstandard package") from error
            with zstandard.ZstdDecompressor().stream_reader(encoded) as decoder:
                decoded = decoder.read(operation.output_size + 1)
        elif operation.kind in (1, 8):
            decoder = bz2.BZ2Decompressor() if operation.kind == 1 else lzma.LZMADecompressor()
            decoded = decoder.decompress(encoded, max_length=operation.output_size + 1)
            if not decoder.eof or decoder.unused_data:
                raise ValueError("OTA operation has an invalid compressed stream")
        else:
            decoded = encoded

        if len(decoded) > operation.output_size:
            raise ValueError("OTA operation expands beyond its destination extents")
        return decoded.ljust(operation.output_size, b"\0")

    def read(self, size=-1):
        available = self.size - self.position
        size = available if size < 0 else min(size, available)
        if size > MAX_READ_BYTES:
            raise ValueError("Read is too large for the on-demand metadata reader")
        result = bytearray()
        while size:
            index = bisect_right(self.starts, self.position) - 1
            if index < 0 or self.position >= self.extents[index].end:
                raise ValueError("Requested partition bytes are not backed by an OTA operation")
            extent = self.extents[index]
            operation_start = extent.operation_offset + self.position - extent.start
            count = min(size, extent.end - self.position)
            operation = self._cached_operation(extent.operation)
            result.extend(operation[operation_start:operation_start + count])
            size -= count
            self.position += count
        return bytes(result)
