"""Select members of the official AOSP OTA host-tools ZIP using HTTP ranges."""

import argparse
import functools
import io
from pathlib import Path, PurePosixPath
import re
import shutil
from urllib import request
from urllib.parse import urlparse
import zipfile


ARTIFACT = (
    "https://ci.android.com/builds/submitted/16968706/"
    "aosp_cf_x86_64_only_phone-userdebug/latest/raw/otatools.zip"
)
BLOCK_SIZE = 512 * 1024
MAX_TRANSFER = 96 * 1024 * 1024


class NoRedirect(request.HTTPRedirectHandler):
    def http_error_307(self, req, fp, code, msg, hdrs):
        return fp


class CloudZip(io.RawIOBase):
    def __init__(self):
        super().__init__()
        with request.build_opener(NoRedirect()).open(ARTIFACT, timeout=25) as response:
            self.url = response.headers["Location"]
        parsed = urlparse(self.url)
        if parsed.scheme != "https" or parsed.hostname != "storage.googleapis.com":
            raise ValueError("Unexpected storage origin for the published AOSP artifact")
        with request.urlopen(request.Request(self.url, method="HEAD"), timeout=25) as response:
            self.length = int(response.headers["Content-Length"])
            self.etag = response.headers["ETag"]
        self.offset = 0
        self.transferred = 0

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.offset

    def seek(self, offset, whence=io.SEEK_SET):
        bases = {io.SEEK_SET: 0, io.SEEK_CUR: self.offset, io.SEEK_END: self.length}
        position = bases[whence] + offset
        if position < 0:
            raise ValueError("Negative position in ZIP")
        self.offset = position
        return position

    @functools.lru_cache(maxsize=12)
    def block(self, index):
        start = index * BLOCK_SIZE
        end = min(start + BLOCK_SIZE, self.length) - 1
        size = end - start + 1
        if self.transferred + size > MAX_TRANSFER:
            raise ValueError("AOSP tool retrieval reached its bounded transfer limit")
        headers = {"Range": f"bytes={start}-{end}", "If-Match": self.etag}
        req = request.Request(self.url, headers=headers)
        with request.urlopen(req, timeout=30) as response:
            expected = f"bytes {start}-{end}/{self.length}"
            if response.status != 206 or response.headers["Content-Range"] != expected:
                raise ValueError("Unexpected HTTP range response from AOSP artifact host")
            data = response.read(size + 1)
        if len(data) != size:
            raise ValueError("AOSP tool ZIP range returned an unexpected byte count")
        self.transferred += size
        return data

    def read(self, size=-1):
        available = max(0, self.length - self.offset)
        remaining = available if size < 0 else min(size, available)
        parts = []
        while remaining:
            index, within_block = divmod(self.offset, BLOCK_SIZE)
            piece = self.block(index)[within_block : within_block + remaining]
            parts.append(piece)
            self.offset += len(piece)
            remaining -= len(piece)
        return b"".join(parts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--list", type=re.compile)
    parser.add_argument("members", nargs="*")
    args = parser.parse_args()
    source = CloudZip()
    with zipfile.ZipFile(source) as archive:
        if args.list:
            for entry in archive.infolist():
                if args.list.search(entry.filename):
                    print(entry.filename, entry.file_size, entry.compress_size, sep="\t")
        for member in args.members:
            relative = PurePosixPath(member)
            if relative.is_absolute() or ".." in relative.parts or "\\" in member:
                raise ValueError(f"Unsafe artifact member name: {member}")
            target = args.out.joinpath(*relative.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as stream, target.open("xb") as output:
                shutil.copyfileobj(stream, output)
            print(f"Extracted and CRC-checked {member}")
    print(f"Public build 16968706, {source.transferred:,} ZIP bytes fetched")


if __name__ == "__main__":
    main()
