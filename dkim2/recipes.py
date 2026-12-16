import base64
import json
import re
from bisect import bisect_left
from dataclasses import dataclass
from typing import Any

from .canonicalization import (
    canonicalize_header_field,
    compute_body_hash,
    header_name,
    should_exclude_header,
)
from .exceptions import InvalidRecipeJsonError, InvalidRecipeStepError
from .taglist import decode_base64, header_field_value_bytes

_HEADER_NAME = re.compile(r"[!-9;-~]+")
MAX_RECIPE_DEPTH = 8


@dataclass
class ParsedRecipes:
    headers: dict[str, list[dict[str, Any]]] | None = None
    body: list[dict[str, Any]] | None = None
    null_body: bool = False


def _reject_json_value(value: str) -> None:
    raise ValueError("JSON fractions, exponents, and constants are not allowed")


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key != key.lower() or key in result:
            raise ValueError("JSON keys must be lowercase and unique")
        try:
            key.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("JSON key is not valid UTF-8") from exc
        result[key] = value
    return result


def _check_depth(value: Any) -> None:
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_RECIPE_DEPTH:
            raise InvalidRecipeJsonError("JSON is nested too deeply")
        if isinstance(item, dict):
            stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            stack.extend((child, depth + 1) for child in item)


def loads_recipe(data: bytes) -> Any:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidRecipeJsonError("invalid UTF-8") from exc
    try:
        document = json.loads(
            text,
            parse_float=_reject_json_value,
            parse_constant=_reject_json_value,
            object_pairs_hook=_object_pairs,
        )
    except RecursionError as exc:
        raise InvalidRecipeJsonError("JSON is nested too deeply") from exc
    except ValueError as exc:
        raise InvalidRecipeJsonError(str(exc)) from exc
    _check_depth(document)
    return document


def _validate_step_value(kind: str, value: Any, path: str, last_end: int) -> None:
    if kind == "c":
        if (
            not isinstance(value, list)
            or len(value) != 2
            or any(not isinstance(item, int) or isinstance(item, bool) for item in value)
        ):
            raise InvalidRecipeStepError(path)
        start, end = value
        if start < 1 or end < start or start <= last_end:
            raise InvalidRecipeStepError(path)
        return
    if kind == "d":
        if not isinstance(value, list) or not value:
            raise InvalidRecipeStepError(path)
        for item in value:
            if not isinstance(item, str) or "\r" in item or "\n" in item:
                raise InvalidRecipeStepError(path)
            try:
                item.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise InvalidRecipeStepError(path) from exc
        return
    if kind == "u":
        if not isinstance(value, list) or not value:
            raise InvalidRecipeStepError(path)
        for item in value:
            if not isinstance(item, str):
                raise InvalidRecipeStepError(path)
            try:
                raw = decode_base64(item, allow_fws=False, require_nonempty=True)
            except ValueError as exc:
                raise InvalidRecipeStepError(path) from exc
            if b"\r" in raw or b"\n" in raw:
                raise InvalidRecipeStepError(path)
        return
    raise InvalidRecipeStepError(path)


def validate_steps(steps: Any, path: str) -> list[dict[str, Any]]:
    if not isinstance(steps, list):
        raise InvalidRecipeJsonError("recipe steps must be a list")
    last_end = 0
    validated: list[dict[str, Any]] = []
    for index, step in enumerate(steps):
        step_path = f"{path}[{index}]"
        if not isinstance(step, dict) or len(step) != 1:
            raise InvalidRecipeStepError(step_path)
        kind, value = next(iter(step.items()))
        if kind not in ("c", "d", "u"):
            raise InvalidRecipeStepError(step_path)
        _validate_step_value(kind, value, step_path, last_end)
        if kind == "c":
            last_end = value[1]
        validated.append(step)
    return validated


def decode_recipes(data: bytes) -> ParsedRecipes:
    document = loads_recipe(data)
    if not isinstance(document, dict) or ("h" not in document and "b" not in document):
        raise InvalidRecipeJsonError("recipe must contain h or b")
    parsed = ParsedRecipes()
    if "h" in document:
        header_recipes = document["h"]
        if not isinstance(header_recipes, dict) or not header_recipes:
            raise InvalidRecipeJsonError("h must be a non-empty object")
        parsed.headers = {}
        for name, steps in header_recipes.items():
            if not name or not _HEADER_NAME.fullmatch(name):
                raise InvalidRecipeJsonError("invalid header field name")
            if should_exclude_header(name.encode("ascii")):
                raise InvalidRecipeJsonError("excluded header field name")
            parsed.headers[name] = validate_steps(steps, f"h.{name}")
    if "b" in document:
        body = document["b"]
        if body is None:
            parsed.null_body = True
        else:
            parsed.body = validate_steps(body, "b")
    return parsed


def _body_lines(body: bytes) -> list[bytes]:
    if not body:
        return []
    lines = body.split(b"\r\n")
    if lines and lines[-1] == b"":
        lines.pop()
    return lines


def _apply_steps(
    source: list[bytes],
    steps: list[dict[str, Any]],
    path: str,
    prefix: bytes = b"",
) -> list[bytes]:
    emitted: list[bytes] = []
    last_end = 0
    for index, step in enumerate(steps):
        kind = next(iter(step))
        value = step[kind]
        if kind == "c":
            start, end = value
            if (
                start < 1
                or end < start
                or start <= last_end
                or end > len(source)
            ):
                raise InvalidRecipeJsonError(
                    f"{path}[{index}] copy range is out of bounds"
                )
            last_end = end
            emitted.extend(source[start - 1 : end])
        elif kind == "d":
            emitted.extend(prefix + item.encode("utf-8") for item in value)
        else:
            emitted.extend(
                prefix + decode_base64(item, allow_fws=False) for item in value
            )
    return emitted


def reconstruct_headers(
    headers: list[bytes], header_recipes: dict[str, list[dict[str, Any]]]
) -> list[bytes]:
    by_name: dict[bytes, list[bytes]] = {}
    for raw in headers:
        by_name.setdefault(header_name(raw), []).append(raw)
    reconstructed: dict[bytes, list[bytes]] = {}
    for name, steps in header_recipes.items():
        name_bytes = name.encode("ascii")
        numbered = list(reversed(by_name.get(name_bytes, [])))
        emitted = _apply_steps(
            numbered, steps, f"h.{name}", prefix=name_bytes + b":"
        )
        reconstructed[name_bytes] = list(reversed(emitted))
    result: list[bytes] = []
    remaining = dict(reconstructed)
    for raw in headers:
        name = header_name(raw)
        if name in reconstructed:
            if name in remaining:
                result.extend(remaining.pop(name))
        else:
            result.append(raw)
    for fields in remaining.values():
        result.extend(fields)
    return result


def reconstruct_body(body: bytes, body_recipes: list[dict[str, Any]]) -> bytes:
    lines = _body_lines(body)
    emitted = _apply_steps(lines, body_recipes, "b")
    return b"".join(line + b"\r\n" for line in emitted)


def literal_steps(values: list[bytes]) -> list[dict[str, list[str]]]:
    steps: list[dict[str, list[str]]] = []
    for value in values:
        if b"\r" in value or b"\n" in value:
            raise InvalidRecipeJsonError("recipe literal contains CR or LF")
        try:
            kind, item = "d", value.decode("utf-8")
        except UnicodeDecodeError:
            kind = "u"
            item = base64.b64encode(value).decode("ascii")
        if steps and kind in steps[-1]:
            steps[-1][kind].append(item)
        else:
            steps.append({kind: [item]})
    return steps


def _header_recipe_value(raw: bytes) -> bytes:
    value = header_field_value_bytes(raw)
    if b"\r" in value or b"\n" in value:
        raise InvalidRecipeJsonError("header value contains CR or LF")
    return value


def _recipe_steps(
    source: list[bytes], target: list[bytes], *, header: bool = False
) -> list[dict[str, Any]]:
    positions: dict[bytes, list[int]] = {}
    for index, value in enumerate(source):
        positions.setdefault(value, []).append(index)
    steps: list[dict[str, Any]] = []
    pending: list[bytes] = []
    minimum = 0

    def flush_pending() -> None:
        if pending:
            steps.extend(literal_steps(pending))
            pending.clear()

    for item in target:
        indexes = positions.get(item)
        match = None
        if indexes:
            at = bisect_left(indexes, minimum)
            if at < len(indexes):
                match = indexes[at]
        if match is None:
            pending.append(_header_recipe_value(item) if header else item)
            continue
        flush_pending()
        if steps and "c" in steps[-1] and steps[-1]["c"][1] == match:
            steps[-1]["c"][1] = match + 1
        else:
            steps.append({"c": [match + 1, match + 1]})
        minimum = match + 1
    flush_pending()
    return steps


def _group_headers(headers: list[bytes]) -> dict[bytes, list[bytes]]:
    grouped: dict[bytes, list[bytes]] = {}
    for raw in headers:
        name = header_name(raw)
        if not should_exclude_header(name):
            grouped.setdefault(name, []).append(raw)
    return grouped


def build_recipe(
    previous_headers: list[bytes],
    previous_body: bytes,
    current_headers: list[bytes],
    current_body: bytes,
) -> dict[str, Any] | None:
    previous_by_name = _group_headers(previous_headers)
    current_by_name = _group_headers(current_headers)
    header_recipes: dict[str, list[dict[str, Any]]] = {}
    for name in sorted(set(previous_by_name) | set(current_by_name)):
        previous = previous_by_name.get(name, [])
        current = current_by_name.get(name, [])
        if [canonicalize_header_field(item) for item in previous] == [
            canonicalize_header_field(item) for item in current
        ]:
            continue
        try:
            name_text = name.decode("ascii")
        except UnicodeDecodeError as exc:
            raise InvalidRecipeJsonError("header name is not ASCII") from exc
        header_recipes[name_text] = _recipe_steps(
            list(reversed(current)), list(reversed(previous)), header=True
        )
    recipe: dict[str, Any] = {}
    if header_recipes:
        recipe["h"] = header_recipes
    if compute_body_hash(previous_body) != compute_body_hash(current_body):
        recipe["b"] = _recipe_steps(
            _body_lines(current_body), _body_lines(previous_body)
        )
    return recipe or None


def encode_recipe(recipe: dict[str, Any]) -> str:
    raw = json.dumps(recipe, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")
