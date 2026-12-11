from contextlib import contextmanager
from pathlib import Path
import tarfile
import tempfile

from .evidence import InputError, MAX_CAPTURE_BYTES, MAX_METADATA_BYTES

PHASE_FIELDS = frozenset({
    "slog2.log", "pidin-qtime.txt", "boot-id.txt", "pid.txt", "anchor.txt",
    "event.txt", "release.txt", "command.txt", "epoch.txt", "utc.txt", "platform.txt",
})
REQUIRED = frozenset({"run-id.txt"}) | {
    f"{phase}/{field}" for phase in ("before", "after") for field in PHASE_FIELDS
}
OPTIONAL = frozenset({"mode.txt", "exit-status.txt", "termination.txt"})
DIRECTORIES = frozenset({"before", "after"})
MAX_ARCHIVE_BYTES = 2 * MAX_CAPTURE_BYTES + 2 * 1024 * 1024


def unpack_capture(archive, directory):
    if not archive.is_file() or archive.stat().st_size > MAX_ARCHIVE_BYTES:
        raise InputError("expected a regular capture tar of at most 34 MiB")
    seen = set()
    try:
        with tarfile.open(archive, mode="r:") as packet:
            for member in packet:
                name = member.name
                if name in seen:
                    raise InputError(f"duplicate archive member: {name}")
                seen.add(name)
                if name in DIRECTORIES and member.isdir():
                    continue
                if not member.isfile() or name not in REQUIRED | OPTIONAL:
                    raise InputError(f"unexpected archive member: {name}")
                limit = MAX_CAPTURE_BYTES if name.endswith("/slog2.log") else MAX_METADATA_BYTES
                if not 0 < member.size <= limit:
                    raise InputError(f"{name}: capture member is empty or too large")
                destination = directory / name
                destination.parent.mkdir(exist_ok=True)
                with packet.extractfile(member) as stream:
                    data = stream.read(limit + 1)
                if len(data) != member.size:
                    raise InputError(f"{name}: truncated capture member")
                destination.write_bytes(data)
    except (tarfile.TarError, UnicodeError, EOFError, ValueError) as error:
        if isinstance(error, InputError):
            raise
        raise InputError(f"invalid capture tar: {error}") from error
    if REQUIRED - seen:
        raise InputError(f"archive is missing: {', '.join(sorted(REQUIRED - seen))}")


@contextmanager
def capture_input(path):
    if not path.exists():
        raise InputError(f"{path}: capture archive or directory not found")
    if path.is_dir():
        yield path
        return
    with tempfile.TemporaryDirectory(prefix="incident-handoff-packet-") as staging:
        directory = Path(staging)
        unpack_capture(path, directory)
        yield directory
