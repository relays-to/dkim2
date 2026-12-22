import hashlib
import re

from .exceptions import UnsupportedHashAlgorithmError
from .keys import HashAlgorithm


class MessageCanonicalizer:
    UNFOLD_PATTERN = re.compile(rb"\r?\n([ \t])")
    WHITESPACE_RUN_PATTERN = re.compile(rb"[ \t]+")
    FIELD_START_PATTERN = re.compile(rb"[!-9;-~]+:")
    LINE_TERMINATOR_PATTERN = re.compile(rb"\r\n|\n|\r")
    IGNORED_NAMES = {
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
    IGNORED_PREFIXES = (b"x-", b"received-")
    HASH_ALGORITHMS = {HashAlgorithm.SHA512: hashlib.sha512}

    @classmethod
    def find_body_split(cls, raw: bytes) -> tuple[bytes, bytes]:
        for match in cls.LINE_TERMINATOR_PATTERN.finditer(raw):
            line_end = match.end()
            if raw.startswith(b"\r\n", line_end):
                return raw[: match.start()], raw[line_end + 2 :]
            if raw[line_end : line_end + 1] in (b"\n", b"\r"):
                return raw[: match.start()], raw[line_end + 1 :]
        return raw, b""

    @classmethod
    def split_header_fields(cls, header_block: bytes) -> list[bytes]:
        lines: list[tuple[int, int]] = []
        position = 0
        for match in cls.LINE_TERMINATOR_PATTERN.finditer(header_block):
            lines.append((position, match.start()))
            position = match.end()
        if position < len(header_block):
            lines.append((position, len(header_block)))
        fields: list[bytes] = []
        field_start: int | None = None
        field_end = 0
        for line_start, line_end in lines:
            line = header_block[line_start:line_end]
            is_continuation = bool(line) and line[0] in (0x20, 0x09)
            if is_continuation and field_start is not None:
                field_end = line_end
            elif line:
                if field_start is not None:
                    fields.append(header_block[field_start:field_end])
                field_start = line_start
                field_end = line_end
        if field_start is not None:
            fields.append(header_block[field_start:field_end])
        return fields

    @classmethod
    def parse_message(cls, raw: bytes) -> tuple[list[bytes], bytes]:
        if raw.startswith(b"\r\n"):
            return [], raw[2:]
        if raw.startswith((b"\n", b"\r")):
            return [], raw[1:]
        header_block, body = cls.find_body_split(raw)
        return cls.split_header_fields(header_block), body

    @classmethod
    def has_malformed_header_field(cls, field: bytes) -> bool:
        return cls.FIELD_START_PATTERN.match(field) is None

    @classmethod
    def has_malformed_header(cls, headers: list[bytes]) -> bool:
        return any(cls.has_malformed_header_field(field) for field in headers)

    @classmethod
    def get_header_name(cls, field: bytes) -> bytes:
        colon = field.find(b":")
        name = field[:colon] if colon != -1 else field
        return name.strip(b" \t").lower()

    @classmethod
    def is_header_hashed(cls, name: bytes) -> bool:
        return name not in cls.IGNORED_NAMES and not name.startswith(
            cls.IGNORED_PREFIXES
        )

    @classmethod
    def canonicalize_header_field(cls, raw: bytes) -> bytes:
        unfolded = cls.UNFOLD_PATTERN.sub(rb"\1", raw)
        colon = unfolded.find(b":")
        if colon == -1:
            name, value = unfolded, b""
        else:
            name, value = unfolded[:colon], unfolded[colon + 1 :]
        name = cls.WHITESPACE_RUN_PATTERN.sub(b" ", name).strip(b" \t").lower()
        value = (
            cls.WHITESPACE_RUN_PATTERN.sub(b" ", value).rstrip(b" \t").lstrip(b" \t")
        )
        return name + b":" + value

    @classmethod
    def calculate_hash(
        cls, data: bytes, algorithm: str = HashAlgorithm.SHA512
    ) -> bytes:
        try:
            return cls.HASH_ALGORITHMS[algorithm](data).digest()
        except KeyError as exc:
            raise UnsupportedHashAlgorithmError(algorithm) from exc

    @classmethod
    def calculate_header_hash(
        cls, headers: list[bytes], algorithm: str = HashAlgorithm.SHA512
    ) -> bytes:
        included: list[tuple[bytes, bytes]] = []
        for raw in headers:
            name = cls.get_header_name(raw)
            if not cls.is_header_hashed(name):
                continue
            included.append((name, cls.canonicalize_header_field(raw)))
        included.reverse()
        included.sort(key=lambda item: item[0])
        data = b"".join(field + b"\r\n" for _, field in included)
        return cls.calculate_hash(data, algorithm)

    @classmethod
    def calculate_body_hash(
        cls, body: bytes, algorithm: str = HashAlgorithm.SHA512
    ) -> bytes:
        end = len(body)
        while end >= 2 and body[end - 2 : end] == b"\r\n":
            end -= 2
        return cls.calculate_hash(body[:end] + b"\r\n", algorithm)

    @classmethod
    def convert_to_bytes(cls, raw: bytes | str) -> bytes:
        return (
            raw.encode("utf-8", errors="surrogateescape")
            if isinstance(raw, str)
            else raw
        )

    @classmethod
    def canonicalize_signature_header(cls, raw: bytes | str) -> bytes:
        unfolded = cls.UNFOLD_PATTERN.sub(rb"\1", cls.convert_to_bytes(raw))
        colon = unfolded.find(b":")
        if colon == -1:
            name, value = unfolded, b""
        else:
            name, value = unfolded[:colon], unfolded[colon + 1 :]
        name = name.strip(b" \t\r\n").lower()
        value = re.sub(rb"[ \t\r\n]+", b"", value)
        return name + b":" + value + b"\r\n"

    @classmethod
    def blank_signature_values(cls, raw: bytes | str) -> bytes:
        raw_bytes = cls.convert_to_bytes(raw)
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


def parse_message(raw: bytes) -> tuple[list[bytes], bytes]:
    return MessageCanonicalizer.parse_message(raw)


def has_malformed_header_field(field: bytes) -> bool:
    return MessageCanonicalizer.has_malformed_header_field(field)


def has_malformed_header(headers: list[bytes]) -> bool:
    return MessageCanonicalizer.has_malformed_header(headers)


def get_header_name(field: bytes) -> bytes:
    return MessageCanonicalizer.get_header_name(field)


def is_header_hashed(name: bytes) -> bool:
    return MessageCanonicalizer.is_header_hashed(name)


def canonicalize_header_field(raw: bytes) -> bytes:
    return MessageCanonicalizer.canonicalize_header_field(raw)


def calculate_header_hash(
    headers: list[bytes], algorithm: str = HashAlgorithm.SHA512
) -> bytes:
    return MessageCanonicalizer.calculate_header_hash(headers, algorithm)


def calculate_body_hash(body: bytes, algorithm: str = HashAlgorithm.SHA512) -> bytes:
    return MessageCanonicalizer.calculate_body_hash(body, algorithm)


def canonicalize_signature_header(raw: bytes | str) -> bytes:
    return MessageCanonicalizer.canonicalize_signature_header(raw)


def blank_signature_values(raw: bytes | str) -> bytes:
    return MessageCanonicalizer.blank_signature_values(raw)
