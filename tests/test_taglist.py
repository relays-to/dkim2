import pytest

from dkim2 import DuplicateTag, InvalidTagSpec, TagList, get_linesep, parse_tag_value


def test_decode_base64() -> None:
    assert TagList.decode_base64("aGVsbG8=") == b"hello"
    assert TagList.decode_base64("aGVs bG8=") == b"hello"
    assert TagList.decode_base64("", require_nonempty=False) == b""


def test_decode_base64_errors() -> None:
    with pytest.raises(ValueError, match="folding whitespace"):
        TagList.decode_base64("aGVs bG8=", allow_fws=False)
    with pytest.raises(ValueError, match="empty base64"):
        TagList.decode_base64("")
    with pytest.raises(ValueError, match="invalid base64"):
        TagList.decode_base64("aGVsbG8")
    with pytest.raises(ValueError, match="non-canonical base64"):
        TagList.decode_base64("AB==")


def test_parse_tags() -> None:
    assert TagList.parse("v=1; a=b;") == {"v": "1", "a": "b"}
    assert TagList.parse("") == {}
    assert TagList.parse("  ") == {}
    with pytest.raises(ValueError, match="invalid tag spec"):
        TagList.parse("broken")
    with pytest.raises(ValueError, match="invalid tag name"):
        TagList.parse("1a=b")
    with pytest.raises(ValueError, match="invalid tag value"):
        TagList.parse("a=b\x00")


def test_parse_header_and_loose_value() -> None:
    raw = b"Message-Instance: m=1;\r\n h=sha512:abc:def;"
    assert TagList.parse_header(raw) == {"m": "1", "h": "sha512:abc:def"}
    assert TagList.get_loose_value(raw, "m") == "1"
    assert TagList.get_loose_value(raw, "missing") is None
    assert TagList.get_loose_value(b"X: \xff", "m") is None


def test_parse_bytes() -> None:
    assert parse_tag_value(b"a=1; b=2") == {b"a": b"1", b"b": b"2"}
    with pytest.raises(InvalidTagSpec):
        parse_tag_value(b"broken")
    with pytest.raises(DuplicateTag):
        parse_tag_value(b"a=1; a=2")


def test_get_linesep() -> None:
    assert get_linesep(b"body\n") == b"\n"
    assert get_linesep(b"body\r\n") == b"\r\n"
    assert get_linesep(b"body") == b"\r\n"
