import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

MAX_CAPTURE_BYTES = 16 * 1024 * 1024
MAX_METADATA_BYTES = 64 * 1024
IDENTITY_FIELDS = ("target", "session", "instance")
RECORD = re.compile(
    r"(?P<time>[0-9]+\.[0-9]{3})[ \t]+"
    r"(?P<set>[^\s*]+\.(?P<pid>[1-9][0-9]*))[ \t]+"
    r"(?P<buffer>[^\s*]+)(?P<oldest>\*)?[ \t]+"
    r"(?P<code>[0-9]{1,10})[ \t]+(?P<message>[^\r\n]*)"
)


class InputError(ValueError):
    """An input cannot be used as evidence."""


@dataclass(frozen=True)
class Identity:
    target: str
    session: str
    instance: str

    @classmethod
    def from_dict(cls, data):
        return cls(*(required_text(data, field) for field in IDENTITY_FIELDS))


@dataclass(frozen=True)
class Request:
    identity: Identity
    event: str
    code: int

    @classmethod
    def read(cls, path):
        return cls.from_dict(read_metadata(path))

    @classmethod
    def from_dict(cls, data):
        code = data.get("code")
        if type(code) is not int or not 0 <= code <= 65535:
            raise InputError("code must be an integer from 0 to 65535")
        return cls(Identity.from_dict(data), required_text(data, "event"), code)


@dataclass(frozen=True)
class Record:
    line: int
    time: str
    buffer_set: str
    pid: int
    buffer: str
    oldest: bool
    code: int
    message: str
    raw: str


@dataclass
class Capture:
    name: str
    identity: Identity
    release: str
    origin: str
    kind: str
    log: str
    digest: str
    anchor: Record
    records: list[Record]

    def summary(self):
        return {
            "capture": self.name,
            "identity": vars(self.identity),
            "kind": self.kind,
            "release": self.release,
            "origin": self.origin,
            "source": self.log,
            "sha256": self.digest,
            "anchor_line": self.anchor.line,
            "pid": self.anchor.pid,
            "buffer_set": self.anchor.buffer_set,
        }


def required_text(data, key):
    value = data.get(key)
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 1024
        or value != value.strip()
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise InputError(f"{key} must be nonempty single-line text (up to 1024 characters)")
    return value


def bounded_read(path, limit):
    if not path.is_file():
        raise InputError(f"{path.name}: expected a regular file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise InputError(f"{path.name}: file exceeds the {limit:,}-byte limit")
    return data


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError(f"duplicate metadata field: {key}")
        result[key] = value
    return result


def read_metadata(path):
    try:
        data = json.loads(bounded_read(path, MAX_METADATA_BYTES), object_pairs_hook=unique_fields)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise InputError(f"{path.name}: {error}") from error
    if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1:
        raise InputError(f"{path.name}: expected a version 1 metadata object")
    return data


def parse_capture(path):
    raw = bounded_read(path, MAX_CAPTURE_BYTES)
    try:
        contents = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise InputError(f"{path.name}: expected a UTF-8 text export") from error

    records = []
    unsupported = 0
    for number, line in enumerate(contents.split("\n"), 1):
        line = line.removesuffix("\r")
        if not line.strip():
            continue
        # Some slog2info invocations print these headers before their record rows.
        if re.fullmatch(r"[ \t]*(?:buffer_set_name=\S+, num_buffers=[0-9]+|buffer_name=\S+)[ \t]*", line):
            continue
        match = RECORD.fullmatch(line)
        if (
            not match
            or len(line) > 8192
            or len(match["pid"]) > 16
            or int(match["code"]) > 65535
            or any(ord(character) < 32 and character != "\t" for character in line)
        ):
            unsupported += 1
            continue
        records.append(
            Record(number, match["time"], match["set"], int(match["pid"]),
                   match["buffer"], bool(match["oldest"]), int(match["code"]),
                   match["message"], line)
        )
    if unsupported:
        raise InputError(f"{path.name}: {unsupported} unsupported line(s); use plain slog2info -f")
    if not records:
        raise InputError(f"{path.name}: no slog2 records")
    return hashlib.sha256(raw).hexdigest(), records


def find_anchor(records, message):
    matches = [record for record in records if record.message == message]
    if len(matches) != 1:
        raise InputError(f"expected one exact instance anchor; found {len(matches)}")
    return matches[0]


def read_capture(manifest):
    data = read_metadata(manifest)
    identity = Identity.from_dict(data)
    log = required_text(data, "log")
    if Path(log).name != log or log in (".", ".."):
        raise InputError("log must name a file beside the manifest")
    log_path = (manifest.parent / log).resolve()
    if log_path.parent != manifest.parent.resolve():
        raise InputError("log must resolve inside the manifest directory")
    expected_digest = required_text(data, "sha256")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise InputError("sha256 must be a lowercase SHA-256 digest")

    digest, records = parse_capture(log_path)
    if digest != expected_digest:
        raise InputError("export SHA-256 differs from the capture manifest")
    kind = required_text(data, "kind")
    if kind not in ("sample", "recorded"):
        raise InputError("kind must be sample or recorded")
    release = required_text(data, "release")
    if kind == "recorded" and not re.fullmatch(r"8\.0(?:\.[0-9]+)?", release):
        raise InputError("recorded captures require QNX 8.0 release metadata")
    origin = required_text(data, "origin")
    anchor = find_anchor(records, required_text(data, "anchor"))
    return Capture(manifest.name, identity, release, origin, kind, log, digest, anchor, records)


def correlate(request, manifests):
    captures = []
    findings = {}
    invalid = False

    for manifest in manifests:
        try:
            capture = read_capture(manifest)
        except InputError as error:
            invalid = True
            captures.append({"capture": manifest.name, "decision": "invalid", "reason": str(error)})
            continue
        except OSError:
            invalid = True
            captures.append({"capture": manifest.name, "decision": "invalid",
                             "reason": "Could not read the manifest or its export."})
            continue

        summary = capture.summary()
        captures.append(summary)
        if capture.identity != request.identity:
            different = [
                field for field in IDENTITY_FIELDS
                if getattr(capture.identity, field) != getattr(request.identity, field)
            ]
            summary.update(decision="excluded", reason=f"Different {', '.join(different)}")
            continue

        anchor = capture.anchor
        anchored_buffer = [
            record for record in capture.records
            if (record.buffer_set, record.buffer) == (anchor.buffer_set, anchor.buffer)
        ]
        if any(record.oldest for record in anchored_buffer[1:]):
            invalid = True
            summary.update(decision="invalid", reason="An oldest-record marker appears after the first record of the same buffer.")
            continue
        matches = [
            record for record in anchored_buffer
            if record.line > anchor.line
            and record.code == request.code
            and record.message == request.event
        ]
        summary.update(decision="matched" if matches else "checked",
                       reason=f"{len(matches)} exact match(es) after the instance anchor")
        for record in matches:
            key = (capture.digest, record.line, capture.kind)
            findings[key] = {
                "capture": capture.name,
                "source": capture.log,
                "sha256": capture.digest,
                "line": record.line,
                "anchor_line": anchor.line,
                "anchor_raw": anchor.raw,
                "timestamp": record.time,
                "pid": record.pid,
                "buffer": record.buffer,
                "buffer_set": record.buffer_set,
                "oldest_present": record.oldest,
                "raw": record.raw,
            }

    if invalid:
        status, reason = "unresolved", "At least one supplied capture could not be verified."
    elif len(findings) > 1:
        status, reason = "unresolved", "More than one distinct record matches. Narrow the input packet."
    elif findings:
        status, reason = "present", "One exact record matches the requested instance and event."
    else:
        status, reason = "missing", "The supplied captures do not establish this incident."

    return {
        "version": 1,
        "status": status,
        "reason": reason,
        "identity": vars(request.identity),
        "event": request.event,
        "code": request.code,
        "sample": any(capture.get("kind") == "sample" for capture in captures),
        "recorded": any(capture.get("kind") == "recorded" for capture in captures),
        "capture_count": len(captures),
        "captures": captures,
        "record": next(iter(findings.values())) if status == "present" else None,
    }
