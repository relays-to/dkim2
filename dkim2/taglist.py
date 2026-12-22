import base64
import binascii
import logging
import re

from .exceptions import DuplicateTag, InvalidTagSpec, TagValueError


class TagList:
    FWS_TRANSLATION = str.maketrans("", "", " \t\r\n")
    TAG_NAME_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
    LOWER_TAG_NAME_PATTERN = re.compile(r"[a-z][a-z0-9_]*")
    UNFOLD_PATTERN = re.compile(rb"\r?\n([ \t])")
    KEY_BYTES_PATTERN = re.compile(rb"[a-zA-Z][A-Za-z0-9_]*")

    @classmethod
    def strip_fws(cls, value: str) -> str:
        return value.translate(cls.FWS_TRANSLATION)

    @classmethod
    def decode_base64(
        cls, value: str, *, allow_fws: bool = True, require_nonempty: bool = True
    ) -> bytes:
        if allow_fws:
            cleaned = cls.strip_fws(value)
        else:
            if any(character in " \t\r\n" for character in value):
                raise TagValueError(TagValueError.FOLDING_WHITESPACE)
            cleaned = value
        if not cleaned:
            if require_nonempty:
                raise TagValueError(TagValueError.EMPTY_BASE64)
            return b""
        try:
            raw = base64.b64decode(cleaned, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise TagValueError(TagValueError.INVALID_BASE64) from exc
        if base64.b64encode(raw).decode("ascii") != cleaned:
            raise TagValueError(TagValueError.NON_CANONICAL_BASE64)
        return raw

    @classmethod
    def parse(cls, value: str, *, lowercase_tags: bool = False) -> dict[str, str]:
        parts = value.split(";")
        if parts and all(character in " \t" for character in parts[-1]):
            parts.pop()
        if not parts or (
            len(parts) == 1 and all(character in " \t" for character in parts[0])
        ):
            return {}
        name_pattern = (
            cls.LOWER_TAG_NAME_PATTERN if lowercase_tags else cls.TAG_NAME_PATTERN
        )
        tags: dict[str, str] = {}
        for part in parts:
            spec = part.strip(" \t")
            if not spec or "=" not in spec:
                raise TagValueError(TagValueError.INVALID_TAG_SPEC)
            name, raw_value = spec.split("=", 1)
            name = name.strip(" \t")
            if not name_pattern.fullmatch(name) or name in tags:
                raise TagValueError(TagValueError.INVALID_TAG_NAME)
            tag_value = raw_value.strip(" \t")
            for character in tag_value:
                if character in " \t":
                    continue
                codepoint = ord(character)
                if not (0x21 <= codepoint <= 0x3A or 0x3C <= codepoint <= 0x7E):
                    raise TagValueError(TagValueError.INVALID_TAG_VALUE)
            tags[name] = tag_value
        return tags

    @classmethod
    def get_header_value(cls, raw_field: bytes) -> bytes:
        colon = raw_field.find(b":")
        value = raw_field[colon + 1 :] if colon != -1 else raw_field
        return cls.UNFOLD_PATTERN.sub(rb"\1", value)

    @classmethod
    def parse_header(
        cls, raw_field: bytes, *, lowercase_tags: bool = True
    ) -> dict[str, str]:
        value = cls.get_header_value(raw_field).decode("ascii")
        return cls.parse(value, lowercase_tags=lowercase_tags)

    @classmethod
    def get_loose_value(cls, raw_field: bytes, tag: str) -> str | None:
        try:
            value = cls.get_header_value(raw_field).decode("ascii")
        except UnicodeDecodeError:
            return None
        for part in value.split(";"):
            if "=" not in part:
                continue
            name, raw_value = part.split("=", 1)
            if name.strip(" \t") == tag:
                return raw_value.strip(" \t")
        return None

    @classmethod
    def parse_bytes(cls, tag_list: bytes) -> dict[bytes, bytes]:
        tags: dict[bytes, bytes] = {}
        tag_specs = tag_list.strip().split(b";")
        if not tag_specs[-1]:
            tag_specs.pop()
        for tag_spec in tag_specs:
            if b"=" not in tag_spec:
                raise InvalidTagSpec(tag_spec)
            key, value = (item.strip() for item in tag_spec.split(b"=", 1))
            if cls.KEY_BYTES_PATTERN.fullmatch(key) is None:
                raise InvalidTagSpec(tag_spec)
            if key in tags:
                raise DuplicateTag(key)
            tags[key] = value
        return tags


def parse_tag_value(tag_list: bytes) -> dict[bytes, bytes]:
    return TagList.parse_bytes(tag_list)


def get_default_logger() -> logging.Logger:
    logger = logging.getLogger("dkim2")
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    return logger


def get_linesep(message: bytes) -> bytes:
    if message[-2:] != b"\r\n" and message[-1:] == b"\n":
        return b"\n"
    return b"\r\n"
