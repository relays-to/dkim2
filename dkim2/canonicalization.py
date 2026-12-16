import hashlib
import re

_UNFOLD = re.compile(rb"\r?\n([ \t])")
_WSP_RUN = re.compile(rb"[ \t]+")
_FIELD_START = re.compile(rb"[^\s:]+[ \t]*:")
_LINE_TERMINATOR = re.compile(rb"\r\n|\n|\r")
_IGNORED_NAMES = {
    b"apparently-to",
    b"arc-authentication-results",
    b"arc-message-signature",
    b"arc-seal",
    b"authentication-results",
    b"delivered-to",
    b"dkim-signature",
    b"dkim2-signature",
    b"dl-expansion-history",
    b"message-instance",
    b"original-recipient",
    b"received",
    b"return-path",
    b"sio-label-history",
    b"x400-received",
    b"x400-trace",
}
_IGNORED_PREFIXES = (b"x-", b"received-")
HASH_ALGORITHMS = {"sha512": hashlib.sha512}


def parse_message(raw: bytes) -> tuple[list[bytes], bytes]:
    if raw.startswith(b"\r\n"):
        return [], raw[2:]
    if raw.startswith((b"\n", b"\r")):
        return [], raw[1:]
    header_block = raw
    body = b""
    for match in _LINE_TERMINATOR.finditer(raw):
        line_end = match.end()
        if raw.startswith(b"\r\n", line_end):
            next_end = line_end + 2
        elif raw[line_end : line_end + 1] in (b"\n", b"\r"):
            next_end = line_end + 1
        else:
            continue
        header_block = raw[: match.start()]
        body = raw[next_end:]
        break
    fields: list[bytes] = []
    field_start: int | None = None
    field_end = 0
    position = 0
    for match in _LINE_TERMINATOR.finditer(header_block):
        line = header_block[position : match.start()]
        if line and line[0] in (0x20, 0x09) and field_start is not None:
            field_end = match.start()
        elif line:
            if field_start is not None:
                fields.append(header_block[field_start:field_end])
            field_start = position
            field_end = match.start()
        position = match.end()
    if position < len(header_block):
        line = header_block[position:]
        if line and line[0] in (0x20, 0x09) and field_start is not None:
            field_end = len(header_block)
        elif line:
            if field_start is not None:
                fields.append(header_block[field_start:field_end])
            field_start = position
            field_end = len(header_block)
    if field_start is not None:
        fields.append(header_block[field_start:field_end])
    return fields, body


def malformed_header_field(field: bytes) -> bool:
    return _FIELD_START.match(field) is None


def malformed_header(headers: list[bytes]) -> bool:
    return any(malformed_header_field(field) for field in headers)


def header_name(field: bytes) -> bytes:
    colon = field.find(b":")
    name = field[:colon] if colon != -1 else field
    return name.strip(b" \t").lower()


def should_exclude_header(name: bytes) -> bool:
    return name in _IGNORED_NAMES or name.startswith(_IGNORED_PREFIXES)


def canonicalize_header_field(raw: bytes) -> bytes:
    unfolded = _UNFOLD.sub(rb"\1", raw)
    colon = unfolded.find(b":")
    if colon == -1:
        name, value = unfolded, b""
    else:
        name, value = unfolded[:colon], unfolded[colon + 1 :]
    name = _WSP_RUN.sub(b" ", name).strip(b" \t").lower()
    value = _WSP_RUN.sub(b" ", value).rstrip(b" \t").lstrip(b" \t")
    return name + b":" + value


def hash_bytes(data: bytes, algorithm: str = "sha512") -> bytes:
    try:
        return HASH_ALGORITHMS[algorithm](data).digest()
    except KeyError as exc:
        raise ValueError(f"unsupported hash algorithm: {algorithm}") from exc


def compute_header_hash(headers: list[bytes], algorithm: str = "sha512") -> bytes:
    included: list[tuple[bytes, bytes]] = []
    for raw in headers:
        name = header_name(raw)
        if should_exclude_header(name):
            continue
        included.append((name, canonicalize_header_field(raw)))
    included.reverse()
    included.sort(key=lambda item: item[0])
    data = b"".join(field + b"\r\n" for _, field in included)
    return hash_bytes(data, algorithm)


def compute_body_hash(body: bytes, algorithm: str = "sha512") -> bytes:
    end = len(body)
    while end >= 2 and body[end - 2 : end] == b"\r\n":
        end -= 2
    return hash_bytes(body[:end] + b"\r\n", algorithm)


def _as_bytes(raw: bytes | str) -> bytes:
    return (
        raw.encode("utf-8", errors="surrogateescape") if isinstance(raw, str) else raw
    )


def canonicalize_signature_header(raw: bytes | str) -> bytes:
    unfolded = _UNFOLD.sub(rb"\1", _as_bytes(raw))
    colon = unfolded.find(b":")
    if colon == -1:
        name, value = unfolded, b""
    else:
        name, value = unfolded[:colon], unfolded[colon + 1 :]
    name = name.strip(b" \t\r\n").lower()
    value = re.sub(rb"[ \t\r\n]+", b"", value)
    return name + b":" + value + b"\r\n"


def blank_signature_values(raw: bytes | str) -> bytes:
    raw_bytes = _as_bytes(raw)
    colon = raw_bytes.find(b":")
    prefix = raw_bytes[: colon + 1] if colon != -1 else b""
    rest = raw_bytes[colon + 1 :] if colon != -1 else raw_bytes
    segments = rest.split(b";")
    for index, segment in enumerate(segments):
        name, separator, value = segment.partition(b"=")
        if not separator or name.strip(b" \t\r\n") != b"s":
            continue
        pieces = re.split(rb"([,|])", value)
        segments[index] = (
            name
            + b"="
            + b"".join(
                piece
                if piece in (b",", b"|")
                else (
                    b":".join(piece.split(b":", 2)[:2]) + b":"
                    if piece.count(b":") >= 2
                    else piece
                )
                for piece in pieces
            )
        )
        break
    return prefix + b";".join(segments)
