import base64

import pytest

from dkim2 import (
    InvalidRecipeComplexityError,
    InvalidRecipeJsonError,
    InvalidRecipeStepError,
    RecipeBuilder,
    RecipeCodec,
    RecipeStepKind,
    build_recipe,
    decode_recipes,
    encode_recipe,
    parse_message,
    reconstruct_body,
    reconstruct_headers,
)


def test_codec_loads_rejects_invalid_json() -> None:
    with pytest.raises(InvalidRecipeJsonError, match="fractions"):
        RecipeCodec.loads(b'{"a": 1.5}')
    with pytest.raises(InvalidRecipeJsonError, match="lowercase"):
        RecipeCodec.loads(b'{"A": 1}')
    with pytest.raises(InvalidRecipeJsonError, match="lowercase"):
        RecipeCodec.loads(b'{"a": 1, "a": 2}')
    with pytest.raises(InvalidRecipeJsonError, match="UTF-8"):
        RecipeCodec.loads(b"\xff")
    with pytest.raises(InvalidRecipeComplexityError, match="nested too deeply"):
        RecipeCodec.loads(b"[" * 9 + b"]" * 9)


def test_codec_decode_document() -> None:
    document = RecipeCodec.decode(b'{"b": null}')
    assert document.null_body
    assert document.headers is None
    assert document.body is None
    with pytest.raises(InvalidRecipeStepError) as exc_info:
        RecipeCodec.decode(b"{}")
    assert exc_info.value.path == "root"
    with pytest.raises(InvalidRecipeStepError) as exc_info:
        RecipeCodec.decode(b'{"h": {}}')
    assert exc_info.value.path == "h"
    with pytest.raises(InvalidRecipeStepError) as exc_info:
        RecipeCodec.decode(b'{"h": {"bad name": [{"c": [1, 1]}]}}')
    assert exc_info.value.path == "h.bad name"


def test_codec_validate_steps() -> None:
    assert RecipeCodec.validate_steps([{"c": [1, 2]}, {"d": ["x"]}], "b") == [
        {"c": [1, 2]},
        {"d": ["x"]},
    ]
    invalid_steps = [
        "not a list",
        [{"x": [1]}],
        [{"c": [0, 1]}],
        [{"c": [1, 2]}, {"c": [1, 2]}],
        [{"d": []}],
        [{"d": ["a\rb"]}],
        [{"u": ["not base64"]}],
    ]
    for steps in invalid_steps:
        with pytest.raises(InvalidRecipeStepError):
            RecipeCodec.validate_steps(steps, "b")


def test_build_and_reconstruct_recipe() -> None:
    previous_headers, previous_body = parse_message(
        b"From: a@example.com\r\nSubject: old\r\n\r\nline1\r\nline2\r\n"
    )
    current_headers, current_body = parse_message(
        b"From: a@example.com\r\nSubject: new\r\nX-New: yes\r\n\r\nline1\r\nline3\r\n"
    )
    recipe = build_recipe(
        previous_headers, previous_body, current_headers, current_body
    )
    assert recipe is not None
    decoded = decode_recipes(base64.b64decode(encode_recipe(recipe)))
    assert reconstruct_headers(current_headers, decoded.headers) == [
        b"From: a@example.com",
        b"subject: old",
        b"X-New: yes",
    ]
    assert reconstruct_body(current_body, decoded.body) == b"line1\r\nline2\r\n"
    assert (
        build_recipe(previous_headers, previous_body, previous_headers, previous_body)
        is None
    )


def test_literal_steps_and_validation() -> None:
    assert RecipeBuilder.literal_steps([b"hello", b"\xff"]) == [
        {RecipeStepKind.DATA: ["hello"]},
        {RecipeStepKind.BASE64: ["/w=="]},
    ]
    with pytest.raises(InvalidRecipeJsonError, match="CR or LF"):
        RecipeBuilder.literal_steps([b"bad\r\n"])
    with pytest.raises(InvalidRecipeJsonError, match="CR or LF"):
        RecipeBuilder.get_header_value(b"Subject: a\r\nb")
    with pytest.raises(InvalidRecipeStepError):
        RecipeCodec.decode(b'{"h": {"subject": [{"c": [0, 1]}]}}')


def test_apply_steps_errors() -> None:
    from dkim2 import RecipeReconstructor

    with pytest.raises(InvalidRecipeStepError):
        RecipeReconstructor.apply_steps([b"line"], [{"c": [1, 2]}], "b")
    with pytest.raises(InvalidRecipeStepError):
        RecipeReconstructor.apply_steps([b"line"], [{"x": []}], "b")
    assert RecipeReconstructor.split_body_lines(b"a\r\nb\r\n") == [b"a", b"b"]
    assert RecipeReconstructor.split_body_lines(b"") == []
