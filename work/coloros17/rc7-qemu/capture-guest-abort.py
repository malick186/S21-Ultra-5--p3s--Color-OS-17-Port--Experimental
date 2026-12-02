#!/usr/bin/env python3
"""Recover Bionic abort messages from an isolated QEMU guest at lmkd's crash."""

import argparse
import json
import mmap
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import time


ARM_VIRT_RAM_BASE = 0x40000000
GUEST_RAM_BYTES = 5120 * 1024 * 1024
ABORT_MAGIC = struct.pack("<2Q", 0xB18E40886AC388F0, 0xC6DFBA755A1DE0B5)
LMKD_ABORT = re.compile(rb"Service 'lmkd' \(pid (\d+)\) received SIGABRT")


def command(stream, name, arguments=None):
    request = {"execute": name}
    if arguments:
        request["arguments"] = arguments
    stream.write(json.dumps(request).encode() + b"\n")
    stream.flush()
    while line := stream.readline():
        reply = json.loads(line)
        if "return" in reply:
            return reply["return"]
        if "error" in reply:
            raise RuntimeError(reply["error"])
    raise EOFError("QEMU monitor closed")


def scan(path):
    messages = set()
    log_records = set()
    with path.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as image:
        if len(image) != GUEST_RAM_BYTES:
            raise ValueError("Incomplete QEMU physical memory capture")
        offset = image.find(ABORT_MAGIC)
        while offset >= 0:
            if offset + 24 <= len(image):
                length = struct.unpack_from("<Q", image, offset + 16)[0]
                if 25 <= length <= 4096 and offset + length <= len(image):
                    raw = image[offset + 24:offset + length]
                    message = raw[:-1].decode("utf-8", errors="replace")
                    if raw.endswith(b"\0") and all(c.isprintable() or c in "\t\n" for c in message):
                        messages.add(message)
            offset = image.find(ABORT_MAGIC, offset + len(ABORT_MAGIC))
        for tag in (b"lmkd", b"libc", b"DEBUG"):
            marker = tag + b"\0"
            offset = image.find(marker)
            while offset >= 0:
                if offset > 0 and image[offset - 1] in (6, 7):
                    start = offset + len(marker)
                    end = image.find(b"\0", start, start + 1024)
                    if end > start:
                        message = image[start:end].decode("utf-8", errors="replace")
                        if message and all(c.isprintable() or c in "\t\n" for c in message):
                            log_records.add((tag.decode(), message))
                offset = image.find(marker, offset + len(marker))
    return messages, log_records


def capture(scratch, args):
    with tempfile.TemporaryDirectory(prefix="p3s-qmp-") as socket_dir, tempfile.TemporaryDirectory(
            prefix="abort-data-", dir=scratch) as snapshot_dir:
        socket_path = str(Path(socket_dir) / "qmp.sock")
        snapshot = Path(snapshot_dir).resolve() / "memory.bin"
        args += ["-qmp", f"unix:{socket_path},server=on,wait=off"]
        with subprocess.Popen(args, stdout=subprocess.PIPE) as guest, socket.socket(socket.AF_UNIX) as connection:
            try:
                for _ in range(100):
                    try:
                        connection.connect(socket_path)
                        break
                    except (FileNotFoundError, ConnectionRefusedError):
                        if guest.poll() is not None:
                            return guest.returncode
                        time.sleep(0.1)
                else:
                    raise TimeoutError("QEMU monitor did not start")
                with connection.makefile("rwb") as stream:
                    if "QMP" not in json.loads(stream.readline()):
                        raise ValueError("Invalid QEMU monitor greeting")
                    command(stream, "qmp_capabilities")
                    scanned = False
                    for line in guest.stdout:
                        print(line.decode("utf-8", errors="replace"), end="", flush=True)
                        match = LMKD_ABORT.search(line)
                        if match and not scanned:
                            command(stream, "stop")
                            try:
                                command(stream, "pmemsave", {"val": ARM_VIRT_RAM_BASE,
                                    "size": GUEST_RAM_BYTES, "filename": str(snapshot)})
                            finally:
                                command(stream, "cont")
                            messages, log_records = scan(snapshot)
                            snapshot.unlink()
                            for message in sorted(messages):
                                print(f"GUEST_RAM_ABORT message={message!r}", flush=True)
                            for tag, message in sorted(log_records):
                                print(f"GUEST_RAM_LOG tag={tag} message={message!r}", flush=True)
                            print(f"GUEST_TRACE lmkd_pid={int(match[1])} physical_abort_records={len(messages)}", flush=True)
                            scanned = True
                return guest.wait()
            finally:
                if guest.poll() is None:
                    guest.terminate()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    raise SystemExit(capture(args.scratch, args.command))
