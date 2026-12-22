import base64
import json
import re
from bisect import bisect_left
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from .canonicalization import (
    MessageCanonicalizer,
    calculate_body_hash,
    canonicalize_header_field,
)
from .exceptions import (
    InvalidRecipeComplexityError,
    InvalidRecipeJsonError,
    InvalidRecipeStepError,
    RecipeValueError,
)
from .taglist import TagList


class RecipeStepKind(StrEnum):
    COPY = "c"
    DATA = "d"
    BASE64 = "u"


@dataclass
class RecipeDocument:
    headers: dict[str, list[dict[str, Any]]] | None = None
    body: list[dict[str, Any]] | None = None
    null_body: bool = False


class RecipeCodec:
    HEADER_NAME_PATTERN = re.compile(r"[!-9;-~]+")
    MAX_DEPTH = 8
    STEP_KINDS = tuple(RecipeStepKind)

    @staticmethod
    def reject_json_value(value: str) -> None:
        raise RecipeValueError(RecipeValueError.FRACTIONS)

    @staticmethod
    def collect_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key != key.lower() or key in result:
                raise RecipeValueError(RecipeValueError.LOWERCASE_KEYS)
            try:
                key.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise RecipeValueError(RecipeValueError.INVALID_UTF8_KEY) from exc
            result[key] = value
        return result

    @classmethod
    def check_depth(cls, value: Any) -> None:
        stack = [(value, 1)]
        while stack:
            item, depth = stack.pop()
            if depth > cls.MAX_DEPTH:
                raise InvalidRecipeComplexityError(
                    InvalidRecipeComplexityError.NESTED_TOO_DEEPLY
                )
            if isinstance(item, dict):
                stack.extend((child, depth + 1) for child in item.values())
            elif isinstance(item, list):
                stack.extend((child, depth + 1) for child in item)

    @classmethod
    def loads(cls, data: bytes) -> Any:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidRecipeJsonError(InvalidRecipeJsonError.INVALID_UTF8) from exc
        try:
            document = json.loads(
                text,
                parse_float=cls.reject_json_value,
                parse_constant=cls.reject_json_value,
                object_pairs_hook=cls.collect_object_pairs,
            )
        except RecursionError as exc:
            raise InvalidRecipeComplexityError(
                InvalidRecipeComplexityError.NESTED_TOO_DEEPLY
            ) from exc
        except ValueError as exc:
            raise InvalidRecipeJsonError(str(exc)) from exc
        cls.check_depth(document)
        return document

    @staticmethod
    def validate_copy_step(value: Any, path: str, last_end: int) -> None:
        if (
            not isinstance(value, list)
            or len(value) != 2
            or any(
                not isinstance(item, int) or isinstance(item, bool) for item in value
            )
        ):
            raise InvalidRecipeStepError(path)
        start, end = value
        if start < 1 or end < start or start <= last_end:
            raise InvalidRecipeStepError(path)

    @staticmethod
    def validate_data_step(value: Any, path: str) -> None:
        if not isinstance(value, list) or not value:
            raise InvalidRecipeStepError(path)
        for item in value:
            if not isinstance(item, str) or "\r" in item or "\n" in item:
                raise InvalidRecipeStepError(path)
            try:
                item.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise InvalidRecipeStepError(path) from exc

    @staticmethod
    def validate_base64_step(value: Any, path: str) -> None:
        if not isinstance(value, list) or not value:
            raise InvalidRecipeStepError(path)
        for item in value:
            if not isinstance(item, str):
                raise InvalidRecipeStepError(path)
            try:
                raw = TagList.decode_base64(
                    item, allow_fws=False, require_nonempty=True
                )
            except ValueError as exc:
                raise InvalidRecipeStepError(path) from exc
            if b"\r" in raw or b"\n" in raw:
                raise InvalidRecipeStepError(path)

    @classmethod
    def validate_step_value(
        cls, kind: str, value: Any, path: str, last_end: int
    ) -> None:
        match kind:
            case RecipeStepKind.COPY:
                cls.validate_copy_step(value, path, last_end)
            case RecipeStepKind.DATA:
                cls.validate_data_step(value, path)
            case RecipeStepKind.BASE64:
                cls.validate_base64_step(value, path)
            case _:
                raise InvalidRecipeStepError(path)

    @classmethod
    def validate_steps(cls, steps: Any, path: str) -> list[dict[str, Any]]:
        if not isinstance(steps, list):
            raise InvalidRecipeStepError(path)
        last_end = 0
        validated: list[dict[str, Any]] = []
        for index, step in enumerate(steps):
            step_path = f"{path}[{index}]"
            if not isinstance(step, dict) or len(step) != 1:
                raise InvalidRecipeStepError(step_path)
            kind, value = next(iter(step.items()))
            if kind not in cls.STEP_KINDS:
                raise InvalidRecipeStepError(step_path)
            cls.validate_step_value(kind, value, step_path, last_end)
            match kind:
                case RecipeStepKind.COPY:
                    last_end = value[1]
                case _:
                    pass
            validated.append(step)
        return validated

    @classmethod
    def decode(cls, data: bytes) -> RecipeDocument:
        document = cls.loads(data)
        if not isinstance(document, dict) or (
            "h" not in document and "b" not in document
        ):
            raise InvalidRecipeStepError(InvalidRecipeStepError.ROOT)
        parsed = RecipeDocument()
        if "h" in document:
            header_recipes = document["h"]
            if not isinstance(header_recipes, dict) or not header_recipes:
                raise InvalidRecipeStepError(InvalidRecipeStepError.HEADERS)
            parsed.headers = {}
            for name, steps in header_recipes.items():
                if not name or not cls.HEADER_NAME_PATTERN.fullmatch(name):
                    raise InvalidRecipeStepError.for_header(name)
                if not MessageCanonicalizer.is_header_hashed(name.encode("ascii")):
                    raise InvalidRecipeStepError.for_header(name)
                parsed.headers[name] = cls.validate_steps(steps, f"h.{name}")
        if "b" in document:
            body = document["b"]
            if body is None:
                parsed.null_body = True
            else:
                parsed.body = cls.validate_steps(body, "b")
        return parsed

    @staticmethod
    def encode(recipe: dict[str, Any]) -> str:
        raw = json.dumps(recipe, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        return base64.b64encode(raw).decode("ascii")


class RecipeReconstructor:
    @staticmethod
    def split_body_lines(body: bytes) -> list[bytes]:
        if not body:
            return []
        lines = body.split(b"\r\n")
        if lines and lines[-1] == b"":
            lines.pop()
        return lines

    @classmethod
    def apply_steps(
        cls,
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
            match kind:
                case RecipeStepKind.COPY:
                    start, end = value
                    if (
                        start < 1
                        or end < start
                        or start <= last_end
                        or end > len(source)
                    ):
                        raise InvalidRecipeStepError.for_step(path, index)
                    last_end = end
                    emitted.extend(source[start - 1 : end])
                case RecipeStepKind.DATA:
                    emitted.extend(prefix + item.encode("utf-8") for item in value)
                case RecipeStepKind.BASE64:
                    emitted.extend(
                        prefix + TagList.decode_base64(item, allow_fws=False)
                        for item in value
                    )
                case _:
                    raise InvalidRecipeStepError.for_step(path, index)
        return emitted

    @classmethod
    def reconstruct_headers(
        cls,
        headers: list[bytes],
        header_recipes: dict[str, list[dict[str, Any]]],
    ) -> list[bytes]:
        by_name: dict[bytes, list[bytes]] = {}
        for raw in headers:
            by_name.setdefault(MessageCanonicalizer.get_header_name(raw), []).append(
                raw
            )
        reconstructed: dict[bytes, list[bytes]] = {}
        for name, steps in header_recipes.items():
            name_bytes = name.encode("ascii")
            numbered = list(reversed(by_name.get(name_bytes, [])))
            emitted = cls.apply_steps(
                numbered, steps, f"h.{name}", prefix=name_bytes + b":"
            )
            reconstructed[name_bytes] = list(reversed(emitted))
        result: list[bytes] = []
        remaining = dict(reconstructed)
        for raw in headers:
            name = MessageCanonicalizer.get_header_name(raw)
            if name in reconstructed:
                if name in remaining:
                    result.extend(remaining.pop(name))
            else:
                result.append(raw)
        for fields in remaining.values():
            result.extend(fields)
        return result

    @classmethod
    def reconstruct_body(cls, body: bytes, body_recipes: list[dict[str, Any]]) -> bytes:
        lines = cls.split_body_lines(body)
        emitted = cls.apply_steps(lines, body_recipes, "b")
        return b"".join(line + b"\r\n" for line in emitted)


class RecipeBuilder:
    @staticmethod
    def literal_steps(values: list[bytes]) -> list[dict[str, list[str]]]:
        steps: list[dict[str, list[str]]] = []
        for value in values:
            if b"\r" in value or b"\n" in value:
                raise InvalidRecipeJsonError(InvalidRecipeJsonError.RECIPE_LITERAL_CRLF)
            try:
                kind, item = RecipeStepKind.DATA, value.decode("utf-8")
            except UnicodeDecodeError:
                kind = RecipeStepKind.BASE64
                item = base64.b64encode(value).decode("ascii")
            if steps and kind in steps[-1]:
                steps[-1][kind].append(item)
            else:
                steps.append({kind: [item]})
        return steps

    @staticmethod
    def get_header_value(raw: bytes) -> bytes:
        value = TagList.get_header_value(raw)
        if b"\r" in value or b"\n" in value:
            raise InvalidRecipeJsonError(InvalidRecipeJsonError.HEADER_VALUE_CRLF)
        return value

    @classmethod
    def recipe_steps(
        cls, source: list[bytes], target: list[bytes], *, header: bool = False
    ) -> list[dict[str, Any]]:
        positions: dict[bytes, list[int]] = {}
        for index, value in enumerate(source):
            positions.setdefault(value, []).append(index)
        steps: list[dict[str, Any]] = []
        pending: list[bytes] = []
        minimum = 0

        def flush_pending() -> None:
            if pending:
                steps.extend(cls.literal_steps(pending))
                pending.clear()

        for item in target:
            indexes = positions.get(item)
            match = None
            if indexes:
                at = bisect_left(indexes, minimum)
                if at < len(indexes):
                    match = indexes[at]
            if match is None:
                pending.append(cls.get_header_value(item) if header else item)
                continue
            flush_pending()
            if (
                steps
                and RecipeStepKind.COPY in steps[-1]
                and steps[-1][RecipeStepKind.COPY][1] == match
            ):
                steps[-1][RecipeStepKind.COPY][1] = match + 1
            else:
                steps.append({RecipeStepKind.COPY: [match + 1, match + 1]})
            minimum = match + 1
        flush_pending()
        return steps

    @staticmethod
    def group_headers(headers: list[bytes]) -> dict[bytes, list[bytes]]:
        grouped: dict[bytes, list[bytes]] = {}
        for raw in headers:
            name = MessageCanonicalizer.get_header_name(raw)
            if MessageCanonicalizer.is_header_hashed(name):
                grouped.setdefault(name, []).append(raw)
        return grouped

    @classmethod
    def build(
        cls,
        previous_headers: list[bytes],
        previous_body: bytes,
        current_headers: list[bytes],
        current_body: bytes,
    ) -> dict[str, Any] | None:
        previous_by_name = cls.group_headers(previous_headers)
        current_by_name = cls.group_headers(current_headers)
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
                raise InvalidRecipeJsonError(
                    InvalidRecipeJsonError.HEADER_NAME_NOT_ASCII
                ) from exc
            header_recipes[name_text] = cls.recipe_steps(
                list(reversed(current)), list(reversed(previous)), header=True
            )
        recipe: dict[str, Any] = {}
        if header_recipes:
            recipe["h"] = header_recipes
        if calculate_body_hash(previous_body) != calculate_body_hash(current_body):
            recipe["b"] = cls.recipe_steps(
                RecipeReconstructor.split_body_lines(current_body),
                RecipeReconstructor.split_body_lines(previous_body),
            )
        return recipe or None


def decode_recipes(data: bytes) -> RecipeDocument:
    return RecipeCodec.decode(data)


def reconstruct_headers(
    headers: list[bytes], header_recipes: dict[str, list[dict[str, Any]]]
) -> list[bytes]:
    return RecipeReconstructor.reconstruct_headers(headers, header_recipes)


def reconstruct_body(body: bytes, body_recipes: list[dict[str, Any]]) -> bytes:
    return RecipeReconstructor.reconstruct_body(body, body_recipes)


def build_recipe(
    previous_headers: list[bytes],
    previous_body: bytes,
    current_headers: list[bytes],
    current_body: bytes,
) -> dict[str, Any] | None:
    return RecipeBuilder.build(
        previous_headers, previous_body, current_headers, current_body
    )


def encode_recipe(recipe: dict[str, Any]) -> str:
    return RecipeCodec.encode(recipe)
