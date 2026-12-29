"""Offline SHNGDATA v1 pages for a private Madrid Data image.

Layout follows UniXNU_dodge_SM8750/scripts/qemu_store_image.py. The v1 CRC
covers only the header. Compare the complete store digest across a VM run.
Call commit only after the guest has closed its working copy.
"""
from contextlib import ExitStack, contextmanager
from hashlib import file_digest, sha256
import os
from pathlib import Path
import stat
import struct
import tempfile
import zlib


PAGE = 4096
IMAGE_BYTES = 512 << 20
CHUNK = 1 << 20


def _bitmap_bytes():
    return ((IMAGE_BYTES // PAGE + 32767) // 32768) * PAGE


def _header(seed_hash, generation):
    body = struct.pack("<8sIIQ32sI", b"SHNGDATA", 1, 64, IMAGE_BYTES // PAGE, seed_hash, generation)
    return (body + struct.pack("<I", zlib.crc32(body))).ljust(PAGE, b"\0")


def _stamp(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("Data images must be private regular files")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def _reader(path, size):
    before = _stamp(path)
    if before[2] != size:
        raise ValueError("Unexpected Data image capacity")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != before[:2]:
            raise ValueError("Data path changed during open")
        yield stream
        if before != _stamp(path):
            raise ValueError("Data image changed while reading")


@contextmanager
def _transaction(seed, store, output):
    # Serialize publication, never hold the lock while QEMU runs.
    lock = store.with_name(store.name + ".lock")
    paths = [p.absolute() for p in (seed, store, output, lock)]
    if len(set(paths)) != len(paths):
        raise ValueError("Data paths must be distinct")
    for path in paths:
        if (path.as_posix().startswith("//") or path.parent.resolve().as_posix().startswith("//")
                or (os.name == "nt" and (path.is_reserved() or ":" in str(path)[2:]))):
            raise ValueError("Expected a local Data path")
    store.parent.mkdir(parents=True, exist_ok=True)
    try:
        lock.touch(exist_ok=False)
    except FileExistsError as exc:
        raise ValueError("Data store is busy") from exc
    try:
        yield
    finally:
        lock.unlink()


def _digest(stream):
    stream.seek(0)
    return file_digest(stream, "sha256").digest()


def _working_id(stream):
    info = os.fstat(stream.fileno())
    return f"{info.st_dev:x}-{info.st_ino:x}"


def _snapshot(base, store, destination=None):
    """Read the current store and optionally materialize its logical image."""
    bitmap_size = _bitmap_bytes()
    with _reader(store, PAGE + bitmap_size + IMAGE_BYTES) as source:
        header = source.read(PAGE)
        generation = int.from_bytes(header[56:60], "little")
        if header != _header(header[24:56], generation):
            raise ValueError("Invalid SHNGDATA v1 header or CRC")
        bitmap = source.read(bitmap_size)
        if len(bitmap) != bitmap_size or int.from_bytes(bitmap, "little").bit_length() > IMAGE_BYTES // PAGE:
            raise ValueError("Invalid SHNGDATA bitmap")
        seed, snapshot, overlay = sha256(), sha256(), sha256(header + bitmap)
        for offset in range(0, IMAGE_BYTES, CHUNK):
            size = min(CHUNK, IMAGE_BYTES - offset)
            chunk, saved = base.read(size), source.read(size)
            if len(chunk) != size or len(saved) != size:
                raise ValueError("Short Data image read")
            seed.update(chunk)
            overlay.update(saved)
            first = offset // PAGE
            if any(bitmap[first // 8:(first + size // PAGE + 7) // 8]):
                chunk = bytearray(chunk)
                for pos in range(0, size, PAGE):
                    page = first + pos // PAGE
                    if bitmap[page >> 3] & (1 << (page & 7)):
                        chunk[pos:pos + PAGE] = saved[pos:pos + PAGE]
            snapshot.update(chunk)
            if destination is not None:
                destination.write(chunk)
        if seed.digest() != header[24:56]:
            raise ValueError("Foreign Data seed")
        return dict(image_bytes=IMAGE_BYTES, generation=generation, saved_pages=sum(b.bit_count() for b in bitmap),
                    seed_sha256=seed.hexdigest(), snapshot_sha256=snapshot.hexdigest(), overlay_sha256=overlay.hexdigest())


@contextmanager
def _stage(store, previous=None):
    """Publish only after all input handles closed and their metadata checks passed."""
    staged = tempfile.NamedTemporaryFile(dir=store.parent, delete=False)
    path = Path(staged.name)
    try:
        with staged:
            yield staged
            staged.flush()
            os.fsync(staged.fileno())
        if previous is None:
            os.link(path, store)  # Publish once without replacing any existing path.
        else:
            if _stamp(store) != previous:
                raise ValueError("Data store changed during commit")
            os.replace(path, store)
    finally:
        path.unlink(missing_ok=True)


def _write(staged, base, state=None, working=None):
    """Write a fresh header, bitmap and sparse page slots relative to the seed."""
    bitmap = bytearray(_bitmap_bytes())
    data = PAGE + len(bitmap)
    generation = 0 if state is None else state["generation"] + 1
    if generation > 0xffffffff:
        raise ValueError("SHNGDATA generation exhausted")
    seed_hash = _digest(base) if state is None else bytes.fromhex(state["seed_sha256"])
    staged.truncate(data + IMAGE_BYTES)
    if working is not None:
        base.seek(0)
        working.seek(0)
        for page in range(IMAGE_BYTES // PAGE):
            before, after = base.read(PAGE), working.read(PAGE)
            if len(before) != PAGE or len(after) != PAGE:
                raise ValueError("Short Data page read")
            if before != after:
                bitmap[page >> 3] |= 1 << (page & 7)
                staged.seek(data + page * PAGE)
                staged.write(after)
    staged.seek(0)
    staged.write(_header(seed_hash, generation) + bitmap)
    if state is not None:
        state.update(generation=generation, overlay_sha256=_digest(staged).hex(),
                     saved_pages=sum(b.bit_count() for b in bitmap))


def prepare(seed: Path, store: Path, output: Path) -> dict:
    """Create an exclusive raw working file and return its commit preconditions."""
    with _transaction(seed, store, output):
        output.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as destination:
                if not os.path.lexists(store):
                    with _stage(store) as staged, _reader(seed, IMAGE_BYTES) as base:
                        _write(staged, base)
                with _reader(seed, IMAGE_BYTES) as base:
                    state = _snapshot(base, store, destination)
                    return dict(state, working_id=_working_id(destination))
        except BaseException:
            output.unlink(missing_ok=True)
            raise


def commit(seed: Path, store: Path, output: Path, expected: dict) -> dict:
    """Reject stale snapshots and save only pages different from the immutable seed."""
    with _transaction(seed, store, output), ExitStack() as publication:
        previous = _stamp(store)
        with _reader(seed, IMAGE_BYTES) as base, _reader(output, IMAGE_BYTES) as working:
            current = dict(_snapshot(base, store), working_id=_working_id(working))
            if any(expected.get(key) != value for key, value in current.items()):
                raise ValueError("Stale SHNGDATA store or foreign working image")
            snapshot = _digest(working).hex()
            if snapshot != current["snapshot_sha256"]:
                staged = publication.enter_context(_stage(store, previous))
                _write(staged, base, current, working)
                current["snapshot_sha256"] = snapshot
            return current
