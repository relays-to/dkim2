import base64
import binascii
import logging
import re

from .exceptions import DuplicateTag, InvalidTagSpec

_FWS_TABLE = str.maketrans("", "", " \t\r\n")
_TAG_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
_LOWER_TAG_NAME = re.compile(r"[a-z][a-z0-9_]*")
_UNFOLD = re.compile(rb"\r?\n([ \t])")
_KEY_BYTES = re.compile(rb"[a-zA-Z][A-Za-z0-9_]*")


def strip_fws(value: str) -> str:
    return value.translate(_FWS_TABLE)


def decode_base64(
    value: str, *, allow_fws: bool = True, require_nonempty: bool = True
) -> bytes:
    if allow_fws:
        cleaned = strip_fws(value)
    else:
        if any(character in " \t\r\n" for character in value):
            raise ValueError("folding whitespace is not allowed")
        cleaned = value
    if not cleaned:
        if require_nonempty:
            raise ValueError("empty base64 value")
        return b""
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64 value") from exc
    if base64.b64encode(raw).decode("ascii") != cleaned:
        raise ValueError("non-canonical base64 value")
    return raw


def parse_tag_list(value: str, *, lowercase_tags: bool = False) -> dict[str, str]:
    parts = value.split(";")
    if parts and all(character in " \t" for character in parts[-1]):
        parts.pop()
    if not parts or (
        len(parts) == 1 and all(character in " \t" for character in parts[0])
    ):
        return {}
    name_pattern = _LOWER_TAG_NAME if lowercase_tags else _TAG_NAME
    tags: dict[str, str] = {}
    for part in parts:
        spec = part.strip(" \t")
        if not spec or "=" not in spec:
            raise ValueError("invalid tag spec")
        name, raw_value = spec.split("=", 1)
        name = name.strip(" \t")
        if not name_pattern.fullmatch(name) or name in tags:
            raise ValueError("invalid tag name")
        tag_value = raw_value.strip(" \t")
        for character in tag_value:
            if character in " \t":
                continue
            codepoint = ord(character)
            if not (0x21 <= codepoint <= 0x3A or 0x3C <= codepoint <= 0x7E):
                raise ValueError("invalid tag value")
        tags[name] = tag_value
    return tags


def header_field_value_bytes(raw_field: bytes) -> bytes:
    colon = raw_field.find(b":")
    value = raw_field[colon + 1 :] if colon != -1 else raw_field
    return _UNFOLD.sub(rb"\1", value)


def parse_header_tags(
    raw_field: bytes, *, lowercase_tags: bool = True
) -> dict[str, str]:
    value = header_field_value_bytes(raw_field).decode("ascii")
    return parse_tag_list(value, lowercase_tags=lowercase_tags)


def loose_tag_value(raw_field: bytes, tag: str) -> str | None:
    try:
        value = header_field_value_bytes(raw_field).decode("ascii")
    except UnicodeDecodeError:
        return None
    for part in value.split(";"):
        if "=" not in part:
            continue
        name, raw_value = part.split("=", 1)
        if name.strip(" \t") == tag:
            return raw_value.strip(" \t")
    return None


def parse_tag_value(tag_list: bytes) -> dict[bytes, bytes]:
    tags: dict[bytes, bytes] = {}
    tag_specs = tag_list.strip().split(b";")
    if not tag_specs[-1]:
        tag_specs.pop()
    for tag_spec in tag_specs:
        if b"=" not in tag_spec:
            raise InvalidTagSpec(tag_spec)
        key, value = (item.strip() for item in tag_spec.split(b"=", 1))
        if _KEY_BYTES.fullmatch(key) is None:
            raise InvalidTagSpec(tag_spec)
        if key in tags:
            raise DuplicateTag(key)
        tags[key] = value
    return tags


def get_default_logger() -> logging.Logger:
    logger = logging.getLogger("dkim2")
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    return logger


def get_linesep(msg: bytes) -> bytes:
    if msg[-2:] != b"\r\n" and msg[-1:] == b"\n":
        return b"\n"
    return b"\r\n"
