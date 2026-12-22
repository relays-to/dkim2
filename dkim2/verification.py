import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from .canonicalization import (
    blank_signature_values,
    calculate_body_hash,
    calculate_header_hash,
    canonicalize_signature_header,
    get_header_name,
    has_malformed_header,
    parse_message,
)
from .dns import get_txt_records, lookup_txt_records
from .domains import DomainName, EnvelopePath, FromMailbox, FromMailboxStatus
from .exceptions import (
    DKIMException,
    DnsTimeoutError,
    InvalidRecipeComplexityError,
    InvalidRecipeJsonError,
    InvalidRecipeStepError,
    KeyRecordError,
    ParameterError,
)
from .keys import (
    AlgorithmStatus,
    KeyPolicy,
    KeyRecord,
    fetch_public_key,
    verify_data,
)
from .recipes import RecipeCodec, RecipeDocument, RecipeReconstructor
from .taglist import TagList


class VerificationStatus(StrEnum):
    NONE = "none"
    PASS = "pass"
    FAIL = "fail"
    PERMERROR = "permerror"
    TEMPERROR = "temperror"


class PolicyState(StrEnum):
    OPEN = "open"
    MULTIPLE = "multiple"
    STRICT = "strict"
    TEMPERROR = "temperror"


class ParseErrorCode(StrEnum):
    SYNTAX = "syntax"
    DUPLICATE = "duplicate"


class GroupParseError(ValueError):
    def __init__(self, code: ParseErrorCode) -> None:
        super().__init__(code)
        self.code = code


class VerificationParseError(ValueError):
    pass


class VerificationPolicy:
    MAX_AGE_SECONDS = 14 * 24 * 3600
    MAX_FUTURE_SECONDS = 24 * 3600
    NONE_MESSAGE = "NONE: No DKIM2 header fields found"
    NAME_PATTERN = re.compile(r"[A-Za-z0-9_-]+")
    SELECTOR_PATTERN = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")
    NONCE_PATTERN = re.compile(r"[\x21-\x3a\x3c-\x7e]{0,64}")
    POLICY_FLAG_PATTERN = re.compile(r"[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?")
    WHITESPACE = " \t\r\n"
    FAILING_SEQUENCE_PATTERN = re.compile(r"\bi=(\d{1,9})\b")


@dataclass
class VerifyResult:
    ok: bool
    status: VerificationStatus
    failing_sequence: int | None
    domain: str | None
    message: str
    errors: list[str] = field(default_factory=list)

    def __bool__(self) -> bool:
        return self.ok


@dataclass
class HashSet:
    algorithm: str
    header_hash: bytes
    body_hash: bytes


@dataclass
class MessageInstance:
    raw: bytes
    version: int
    tags: dict[str, str]
    hash_groups: list[list[HashSet]]
    recipes: RecipeDocument | None


@dataclass
class SignatureItem:
    selector: str
    algorithm: str
    value: bytes


@dataclass
class SignatureField:
    raw: bytes
    sequence: int
    message_instance_version: int
    timestamp_seconds: int
    domain: str
    tags: dict[str, str]
    groups: list[list[SignatureItem]]
    mail_from_path: str | None
    recipient_paths: list[str]
    next_domain: str | None
    flags: list[str]


class Verifier:
    @staticmethod
    def parse_positive_integer(value: str | None) -> int:
        if value is None:
            raise ValueError("missing number")
        text = value.strip(" \t")
        if not text or not text.isascii() or not text.isdigit():
            raise ValueError("invalid number")
        significant = text.lstrip("0")
        if not significant or len(significant) > 9:
            raise ValueError("invalid number")
        return int(significant)

    @staticmethod
    def make_permanent_error(message: str) -> VerifyResult:
        return VerifyResult(
            ok=False,
            status=VerificationStatus.PERMERROR,
            failing_sequence=None,
            domain=None,
            message=message,
            errors=[message],
        )

    @staticmethod
    def make_permanent_error_list(errors: list[str]) -> VerifyResult:
        return VerifyResult(
            ok=False,
            status=VerificationStatus.PERMERROR,
            failing_sequence=Verifier.extract_failing_sequence(errors),
            domain=None,
            message=errors[0],
            errors=errors,
        )

    @staticmethod
    def make_none_result() -> VerifyResult:
        return VerifyResult(
            ok=False,
            status=VerificationStatus.NONE,
            failing_sequence=None,
            domain=None,
            message=VerificationPolicy.NONE_MESSAGE,
            errors=[],
        )

    @staticmethod
    def classify_status(errors: list[str]) -> VerificationStatus:
        states: list[VerificationStatus] = []
        for error in errors:
            match error.partition(":")[0].lower():
                case VerificationStatus.TEMPERROR:
                    states.append(VerificationStatus.TEMPERROR)
                case VerificationStatus.FAIL:
                    states.append(VerificationStatus.FAIL)
                case _:
                    states.append(VerificationStatus.PERMERROR)
        return Verifier.combine_all(states)

    @staticmethod
    def extract_failing_sequence(errors: list[str]) -> int | None:
        for error in errors:
            match = VerificationPolicy.FAILING_SEQUENCE_PATTERN.search(error)
            if match:
                return int(match.group(1))
        return None

    @staticmethod
    def make_result(
        errors: list[str], top_signature_sequence: int, top_signing_domain: str
    ) -> VerifyResult:
        if not errors:
            return VerifyResult(
                ok=True,
                status=VerificationStatus.PASS,
                failing_sequence=None,
                domain=top_signing_domain,
                message=f"{VerificationStatus.PASS}: "
                f"DKIM2-Signature i={top_signature_sequence} d={top_signing_domain}",
                errors=[],
            )
        status = Verifier.classify_status(errors)
        failing_sequence = Verifier.extract_failing_sequence(errors)
        return VerifyResult(
            ok=False,
            status=status,
            failing_sequence=failing_sequence,
            domain=top_signing_domain
            if failing_sequence == top_signature_sequence
            else None,
            message=errors[0],
            errors=errors,
        )

    @staticmethod
    def combine_all(states: list[VerificationStatus]) -> VerificationStatus:
        match set(states):
            case states_set if not states_set or states_set == {
                VerificationStatus.PASS
            }:
                return VerificationStatus.PASS
            case states_set if all(
                state == VerificationStatus.TEMPERROR
                for state in states_set
                if state != VerificationStatus.PASS
            ):
                return VerificationStatus.TEMPERROR
            case states_set if VerificationStatus.FAIL in states_set:
                return VerificationStatus.FAIL
            case _:
                return VerificationStatus.PERMERROR

    @staticmethod
    def combine_any(states: list[VerificationStatus]) -> VerificationStatus:
        states_set = set(states)
        match states_set:
            case states_set if VerificationStatus.PASS in states_set:
                return VerificationStatus.PASS
            case states_set if VerificationStatus.TEMPERROR in states_set:
                return VerificationStatus.TEMPERROR
            case states_set if VerificationStatus.FAIL in states_set:
                return VerificationStatus.FAIL
            case _:
                return VerificationStatus.PERMERROR

    @staticmethod
    def combine_groups(
        groups: list[list[tuple[VerificationStatus, str | None]]],
        no_group_passed: str,
    ) -> str | None:
        state = Verifier.combine_any([
            Verifier.combine_all([item_state for item_state, _ in group])
            for group in groups
        ])
        match state:
            case VerificationStatus.PASS:
                return None
            case VerificationStatus.FAIL if len(groups) > 1:
                return no_group_passed
            case _:
                pass
        return next(
            (
                error
                for group in groups
                for item_state, error in group
                if item_state == state
            ),
            no_group_passed,
        )

    @staticmethod
    def parse_group_items(value: str) -> list[list[list[str]]]:
        groups: list[list[list[str]]] = []
        for group_text in value.split("|"):
            if not group_text.strip(" \t"):
                raise ValueError("invalid group")
            items: list[list[str]] = []
            for item_text in group_text.split(","):
                item = item_text.strip(" \t")
                if not item:
                    raise ValueError("invalid group item")
                parts = item.split(":")
                if len(parts) != 3:
                    raise ValueError("invalid group item")
                items.append(parts)
            groups.append(items)
        return groups

    @staticmethod
    def parse_hash_groups(value: str) -> list[list[HashSet]]:
        try:
            parsed = Verifier.parse_group_items(value)
        except ValueError as exc:
            raise GroupParseError(ParseErrorCode.SYNTAX) from exc
        groups: list[list[HashSet]] = []
        algorithms: list[str] = []
        for parts_list in parsed:
            items: list[HashSet] = []
            for parts in parts_list:
                algorithm = parts[0].strip(" \t")
                if not VerificationPolicy.NAME_PATTERN.fullmatch(algorithm):
                    raise GroupParseError(ParseErrorCode.SYNTAX)
                try:
                    header_hash = TagList.decode_base64(
                        parts[1], allow_fws=True, require_nonempty=True
                    )
                    body_hash = TagList.decode_base64(
                        parts[2], allow_fws=True, require_nonempty=True
                    )
                except ValueError as exc:
                    raise GroupParseError(ParseErrorCode.SYNTAX) from exc
                algorithms.append(algorithm)
                items.append(HashSet(algorithm, header_hash, body_hash))
            groups.append(items)
        if len(set(algorithms)) != len(algorithms):
            raise GroupParseError(ParseErrorCode.DUPLICATE)
        return groups

    @staticmethod
    def parse_signature_groups(value: str) -> list[list[SignatureItem]]:
        try:
            parsed = Verifier.parse_group_items(value)
        except ValueError as exc:
            raise GroupParseError(ParseErrorCode.SYNTAX) from exc
        groups: list[list[SignatureItem]] = []
        for parts_list in parsed:
            items: list[SignatureItem] = []
            for parts in parts_list:
                selector = parts[0].strip(" \t")
                algorithm = parts[1].strip(" \t")
                if not VerificationPolicy.SELECTOR_PATTERN.fullmatch(
                    selector
                ) or not VerificationPolicy.NAME_PATTERN.fullmatch(algorithm):
                    raise GroupParseError(ParseErrorCode.SYNTAX)
                try:
                    signature = TagList.decode_base64(
                        parts[2], allow_fws=True, require_nonempty=True
                    )
                except ValueError as exc:
                    raise GroupParseError(ParseErrorCode.SYNTAX) from exc
                items.append(SignatureItem(selector, algorithm, signature))
            groups.append(items)
        return groups

    @staticmethod
    def parse_message_instance(
        raw: bytes, *, allow_null_body: bool = False
    ) -> MessageInstance:
        loose_m = TagList.get_loose_value(raw, "m")
        ident = loose_m or ""
        try:
            tags = TagList.parse_header(raw, lowercase_tags=True)
        except (ValueError, UnicodeDecodeError) as exc:
            raise VerificationParseError(
                f"PERMERROR: Message-Instance m={ident} syntax error"
            ) from exc
        m_value = tags.get("m")
        if m_value is None:
            raise VerificationParseError(
                f"PERMERROR: Message-Instance m={ident} tag=m missing"
            )
        try:
            version = Verifier.parse_positive_integer(m_value)
        except ValueError as exc:
            raise VerificationParseError(
                f"PERMERROR: Message-Instance m={m_value} syntax error"
            ) from exc
        if "h" not in tags:
            raise VerificationParseError(
                f"PERMERROR: Message-Instance m={version} tag=h missing"
            )
        if not tags["h"]:
            raise VerificationParseError(
                f"PERMERROR: Message-Instance m={version} syntax error"
            )
        try:
            hash_groups = Verifier.parse_hash_groups(tags["h"])
        except GroupParseError as exc:
            match exc.code:
                case ParseErrorCode.SYNTAX:
                    raise VerificationParseError(
                        f"PERMERROR: Message-Instance m={version} syntax error"
                    ) from exc
                case ParseErrorCode.DUPLICATE:
                    raise VerificationParseError(
                        f"PERMERROR: Message-Instance m={version} "
                        f"has a duplicate hash algorithm"
                    ) from exc
                case _:
                    raise
        recipes: RecipeDocument | None = None
        if "r" in tags:
            try:
                recipe_bytes = TagList.decode_base64(
                    tags["r"], allow_fws=True, require_nonempty=True
                )
            except ValueError as exc:
                raise VerificationParseError(
                    f"PERMERROR: Message-Instance m={version} syntax error"
                ) from exc
            try:
                recipes = RecipeCodec.decode(recipe_bytes)
            except InvalidRecipeComplexityError as exc:
                raise VerificationParseError(
                    f"PERMERROR: Message-Instance m={version} "
                    f"JSON is unacceptably complex"
                ) from exc
            except InvalidRecipeJsonError as exc:
                raise VerificationParseError(
                    f"PERMERROR: Message-Instance m={version} contains invalid JSON"
                ) from exc
            except InvalidRecipeStepError as exc:
                raise VerificationParseError(
                    f"PERMERROR: Message-Instance m={version} "
                    f"recipe {exc.path} is invalid"
                ) from exc
            if recipes.null_body and not allow_null_body:
                raise VerificationParseError(
                    f"PERMERROR: Message-Instance m={version} has a null recipe"
                )
        return MessageInstance(raw, version, tags, hash_groups, recipes)

    @staticmethod
    def decode_path_tag(value: str) -> str:
        try:
            raw = TagList.decode_base64(value, allow_fws=True, require_nonempty=True)
            text = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("invalid path tag") from exc
        if any(ord(character) < 0x20 or ord(character) == 0x7F for character in text):
            raise ValueError("invalid path tag")
        if not (text.startswith("<") and text.endswith(">")):
            raise ValueError("invalid path tag")
        return text

    @staticmethod
    def parse_signature_field(raw: bytes) -> SignatureField:
        loose_i = TagList.get_loose_value(raw, "i") or ""
        try:
            tags = TagList.parse_header(raw, lowercase_tags=True)
        except (ValueError, UnicodeDecodeError) as exc:
            raise VerificationParseError(
                f"PERMERROR: DKIM2-Signature i={loose_i} syntax error"
            ) from exc
        if "i" not in tags:
            raise VerificationParseError(
                f"PERMERROR: DKIM2-Signature i={loose_i} tag=i missing"
            )
        i_value = tags["i"]
        if not i_value:
            raise VerificationParseError(
                f"PERMERROR: DKIM2-Signature i={loose_i} syntax error"
            )
        try:
            sequence = Verifier.parse_positive_integer(i_value)
        except ValueError as exc:
            raise VerificationParseError(
                f"PERMERROR: DKIM2-Signature i={i_value} syntax error"
            ) from exc
        who = f"DKIM2-Signature i={sequence}"
        for name in ("i", "m", "t", "d", "s"):
            if name not in tags:
                raise VerificationParseError(f"PERMERROR: {who} tag={name} missing")
            if not tags[name]:
                raise VerificationParseError(f"PERMERROR: {who} syntax error")
        try:
            message_instance_version = Verifier.parse_positive_integer(tags["m"])
        except ValueError as exc:
            raise VerificationParseError(f"PERMERROR: {who} syntax error") from exc
        timestamp_seconds_text = tags["t"]
        if not timestamp_seconds_text.isascii() or not timestamp_seconds_text.isdigit():
            raise VerificationParseError(f"PERMERROR: {who} syntax error")
        digits = timestamp_seconds_text.lstrip("0") or "0"
        timestamp_seconds = int(digits) if len(digits) <= 20 else 10**20
        if not DomainName.is_valid(tags["d"]):
            raise VerificationParseError(f"PERMERROR: {who} syntax error")
        try:
            domain = DomainName.parse(tags["d"])
        except ValueError as exc:
            raise VerificationParseError(f"PERMERROR: {who} syntax error") from exc
        next_domain: str | None = None
        mail_from_path: str | None = None
        recipient_paths: list[str] = []
        if "nd" in tags:
            next_domain_value = tags["nd"]
            if not next_domain_value or not DomainName.is_valid(next_domain_value):
                raise VerificationParseError(f"PERMERROR: {who} syntax error")
            if "mf" in tags or "rt" in tags:
                unexpected = "mf" if "mf" in tags else "rt"
                raise VerificationParseError(
                    f"PERMERROR: {who} tag={unexpected} was unexpected"
                )
            try:
                next_domain = DomainName.parse(next_domain_value)
            except ValueError as exc:
                raise VerificationParseError(f"PERMERROR: {who} syntax error") from exc
        else:
            if "mf" not in tags:
                raise VerificationParseError(f"PERMERROR: {who} tag=mf missing")
            mf_value = tags["mf"]
            if not mf_value:
                raise VerificationParseError(f"PERMERROR: {who} syntax error")
            if "rt" not in tags:
                raise VerificationParseError(f"PERMERROR: {who} tag=rt missing")
            rt_value = tags["rt"]
            if not rt_value:
                raise VerificationParseError(f"PERMERROR: {who} syntax error")
            try:
                mail_from_path = Verifier.decode_path_tag(mf_value)
                if not EnvelopePath.is_valid(mail_from_path, allow_null=True):
                    raise ValueError("invalid path")
            except ValueError as exc:
                raise VerificationParseError(f"PERMERROR: {who} syntax error") from exc
            for part in rt_value.split(","):
                if not part.strip(" \t"):
                    raise VerificationParseError(f"PERMERROR: {who} syntax error")
                try:
                    decoded = Verifier.decode_path_tag(part)
                    if not EnvelopePath.is_valid(decoded, allow_null=False):
                        raise ValueError("invalid path")
                except ValueError as exc:
                    raise VerificationParseError(
                        f"PERMERROR: {who} syntax error"
                    ) from exc
                recipient_paths.append(decoded)
        try:
            groups = Verifier.parse_signature_groups(tags["s"])
        except GroupParseError as exc:
            raise VerificationParseError(f"PERMERROR: {who} syntax error") from exc
        selectors = [item.selector.lower() for group in groups for item in group]
        if len(set(selectors)) != len(selectors):
            raise VerificationParseError(f"PERMERROR: {who} has a duplicate selector")
        flags: list[str] = []
        if "f" in tags:
            flags_value = tags["f"]
            if not flags_value:
                raise VerificationParseError(f"PERMERROR: {who} syntax error")
            for part in flags_value.split(","):
                flag = part.strip(" \t")
                if not VerificationPolicy.NAME_PATTERN.fullmatch(flag):
                    raise VerificationParseError(f"PERMERROR: {who} syntax error")
                flags.append(flag)
        if sequence == 1 and "exploded" in flags:
            raise VerificationParseError(
                "PERMERROR: DKIM2-Signature i=1 has an exploded flag"
            )
        if "n" in tags:
            nonce = tags["n"]
            if len(nonce) > 64:
                raise VerificationParseError(
                    f"PERMERROR: {who} n= nonce exceeds 64 characters ({len(nonce)})"
                )
            if not VerificationPolicy.NONCE_PATTERN.fullmatch(nonce):
                raise VerificationParseError(f"PERMERROR: {who} syntax error")
        return SignatureField(
            raw,
            sequence,
            message_instance_version,
            timestamp_seconds,
            domain,
            tags,
            groups,
            mail_from_path,
            recipient_paths,
            next_domain,
            flags,
        )

    @staticmethod
    def get_smallest_duplicate(numbers: list[int]) -> int | None:
        seen: set[int] = set()
        duplicate: int | None = None
        for number in numbers:
            if number in seen and (duplicate is None or number < duplicate):
                duplicate = number
            seen.add(number)
        return duplicate

    @staticmethod
    def check_structure(
        headers: list[bytes],
        message_instance_headers: list[bytes],
        signature_headers: list[bytes],
    ) -> VerifyResult | None:
        if has_malformed_header(headers):
            return Verifier.make_permanent_error("PERMERROR: malformed header field")
        message_instance_versions: list[int] = []
        for raw in message_instance_headers:
            m_text = TagList.get_loose_value(raw, "m")
            if m_text is None:
                return Verifier.make_permanent_error(
                    "PERMERROR: Message-Instance m= tag=m missing"
                )
            try:
                number = Verifier.parse_positive_integer(m_text)
            except ValueError:
                return Verifier.make_permanent_error(
                    f"PERMERROR: Message-Instance m={m_text} syntax error"
                )
            message_instance_versions.append(number)
        duplicate = Verifier.get_smallest_duplicate(message_instance_versions)
        if duplicate is not None:
            return Verifier.make_permanent_error(
                f"PERMERROR: Message-Instance m={duplicate} is duplicated"
            )
        signature_entries: list[tuple[int, int]] = []
        signature_sequences: list[int] = []
        for raw in signature_headers:
            i_text = TagList.get_loose_value(raw, "i")
            if i_text is None:
                return Verifier.make_permanent_error(
                    "PERMERROR: DKIM2-Signature i= tag=i missing"
                )
            try:
                sequence = Verifier.parse_positive_integer(i_text)
            except ValueError:
                return Verifier.make_permanent_error(
                    f"PERMERROR: DKIM2-Signature i={i_text} syntax error"
                )
            signature_sequences.append(sequence)
            m_text = TagList.get_loose_value(raw, "m")
            if m_text is None:
                return Verifier.make_permanent_error(
                    f"PERMERROR: DKIM2-Signature i={sequence} tag=m missing"
                )
            try:
                message_instance_version = Verifier.parse_positive_integer(m_text)
            except ValueError:
                return Verifier.make_permanent_error(
                    f"PERMERROR: DKIM2-Signature i={sequence} syntax error"
                )
            signature_entries.append((sequence, message_instance_version))
        duplicate_i = Verifier.get_smallest_duplicate(signature_sequences)
        if duplicate_i is not None:
            return Verifier.make_permanent_error(
                f"PERMERROR: DKIM2-Signature i={duplicate_i} is duplicated"
            )
        message_instance_version_set = set(message_instance_versions)
        signature_sequence_set = set(signature_sequences)
        if message_instance_version_set and max(message_instance_version_set) != len(
            message_instance_version_set
        ):
            for number in range(1, len(message_instance_version_set) + 2):
                if number not in message_instance_version_set:
                    return Verifier.make_permanent_error(
                        f"PERMERROR: Message-Instance m={number} missing"
                    )
        for _sequence, message_instance_version in signature_entries:
            if message_instance_version not in message_instance_version_set:
                return Verifier.make_permanent_error(
                    f"PERMERROR: Message-Instance m={message_instance_version} missing"
                )
        if signature_sequence_set and max(signature_sequence_set) != len(
            signature_sequence_set
        ):
            for number in range(1, len(signature_sequence_set) + 2):
                if number not in signature_sequence_set:
                    return Verifier.make_permanent_error(
                        f"PERMERROR: DKIM2-Signature i={number} missing"
                    )
        if message_instance_version_set:
            signed_max = max(
                (
                    message_instance_version
                    for _sequence, message_instance_version in signature_entries
                ),
                default=0,
            )
            if max(message_instance_version_set) > signed_max:
                return Verifier.make_permanent_error(
                    f"PERMERROR: Message-Instance m={max(message_instance_version_set)} is not signed"
                )
        return None

    @staticmethod
    def check_message_instance_hashes(
        instance: MessageInstance, headers: list[bytes], body: bytes
    ) -> list[str]:
        no_group_passed = (
            f"FAIL: Message-Instance m={instance.version} no group of hashes passed"
        )
        groups: list[list[tuple[VerificationStatus, str | None]]] = []
        for group in instance.hash_groups:
            results: list[tuple[VerificationStatus, str | None]] = []
            for hash_set in group:
                classification = KeyPolicy.classify_hash(hash_set.algorithm)
                match classification:
                    case AlgorithmStatus.INSECURE:
                        results.append((
                            VerificationStatus.PERMERROR,
                            f"PERMERROR: Message-Instance m={instance.version} "
                            f"algorithm {hash_set.algorithm} insecure",
                        ))
                        continue
                    case AlgorithmStatus.UNKNOWN:
                        results.append((
                            VerificationStatus.PERMERROR,
                            f"PERMERROR: Message-Instance m={instance.version} "
                            f"algorithm {hash_set.algorithm} unknown",
                        ))
                        continue
                    case _:
                        pass
                if (
                    calculate_header_hash(headers, hash_set.algorithm)
                    != hash_set.header_hash
                ):
                    results.append((
                        VerificationStatus.FAIL,
                        f"FAIL: Message-Instance m={instance.version} "
                        f"header hash {hash_set.algorithm} mismatch",
                    ))
                    break
                if calculate_body_hash(body, hash_set.algorithm) != hash_set.body_hash:
                    results.append((
                        VerificationStatus.FAIL,
                        f"FAIL: Message-Instance m={instance.version} "
                        f"body hash {hash_set.algorithm} mismatch",
                    ))
                    break
                results.append((VerificationStatus.PASS, None))
            groups.append(results)
            match Verifier.combine_groups([results], no_group_passed):
                case None:
                    return []
                case _:
                    pass
        error = Verifier.combine_groups(groups, no_group_passed)
        return [error] if error else []

    @staticmethod
    def get_top_signature(signature_headers: list[bytes]) -> tuple[int, str]:
        best_i = 0
        best_domain = ""
        for raw in signature_headers:
            i_text = TagList.get_loose_value(raw, "i")
            try:
                sequence = Verifier.parse_positive_integer(i_text)
            except ValueError:
                continue
            if sequence < best_i:
                continue
            best_i = sequence
            d_text = TagList.get_loose_value(raw, "d")
            try:
                best_domain = (
                    DomainName.parse(d_text, allow_trailing_dot=False) if d_text else ""
                )
            except ValueError:
                best_domain = ""
        return best_i, best_domain

    @staticmethod
    def get_recipient_domains(signature: SignatureField) -> list[str]:
        domains: list[str] = []
        for rt in signature.recipient_paths:
            try:
                domains.append(EnvelopePath.get_domain(rt))
            except ValueError:
                continue
        return domains

    @staticmethod
    def get_custody_errors(signatures: list[SignatureField]) -> list[str]:
        errors: list[str] = []
        for index, signature in enumerate(signatures):
            if index > 0:
                previous = signatures[index - 1]
                if previous.next_domain is not None:
                    if previous.next_domain != signature.domain:
                        errors.append(
                            f"FAIL: DKIM2-Signature i={previous.sequence} nd= does not match"
                        )
                elif signature.next_domain is not None or (
                    signature.mail_from_path is not None
                    and signature.mail_from_path.strip() == "<>"
                ):
                    recipient_domains = Verifier.get_recipient_domains(previous)
                    if not any(
                        DomainName.matches(rt_domain, signature.domain)
                        for rt_domain in recipient_domains
                    ):
                        errors.append(
                            f"FAIL: DKIM2-Signature i={signature.sequence} d= does not "
                            f"match the rt= of i={previous.sequence}"
                        )
                else:
                    try:
                        mail_from_domain = (
                            EnvelopePath.get_domain(signature.mail_from_path)
                            if signature.mail_from_path is not None
                            else None
                        )
                    except ValueError:
                        mail_from_domain = None
                    recipient_domains = Verifier.get_recipient_domains(previous)
                    if mail_from_domain is None or not any(
                        DomainName.matches(mail_from_domain, rt_domain)
                        for rt_domain in recipient_domains
                    ):
                        errors.append(
                            f"FAIL: DKIM2-Signature i={signature.sequence} mf= does not "
                            f"match the rt= of i={previous.sequence}"
                        )
            if (
                signature.mail_from_path is not None
                and signature.mail_from_path.strip() != "<>"
                and signature.next_domain is None
            ):
                try:
                    mail_from_domain = EnvelopePath.get_domain(signature.mail_from_path)
                except ValueError:
                    mail_from_domain = None
                if mail_from_domain is None or not DomainName.matches(
                    mail_from_domain, signature.domain
                ):
                    errors.append(
                        f"FAIL: DKIM2-Signature i={signature.sequence} "
                        f"mf= and d= do not match"
                    )
        return errors

    @staticmethod
    def verify_signature_item(
        signature: SignatureField,
        item: SignatureItem,
        data: bytes,
        dnsfunc: Callable[..., object],
        timeout: float,
        min_bits: int,
    ) -> tuple[VerificationStatus, str | None]:
        who = f"DKIM2-Signature i={signature.sequence}"
        classification = KeyPolicy.classify_signature(item.algorithm)
        match classification:
            case AlgorithmStatus.OK:
                pass
            case AlgorithmStatus.INSECURE:
                return (
                    VerificationStatus.PERMERROR,
                    f"PERMERROR: {who} selector {item.selector} algorithm insecure",
                )
            case _:
                return (
                    VerificationStatus.PERMERROR,
                    f"PERMERROR: {who} selector {item.selector} algorithm unknown",
                )
        try:
            public_key, _keysize, key_type = fetch_public_key(
                signature.domain,
                item.selector,
                dnsfunc,
                timeout,
                min_bits=min_bits,
            )
        except KeyRecordError as exc:
            return (
                VerificationStatus.PERMERROR,
                f"PERMERROR: {who} public key {item.selector} {exc.what}",
            )
        except DnsTimeoutError:
            return (
                VerificationStatus.TEMPERROR,
                f"TEMPERROR: {who} public key {item.selector} could not be fetched",
            )
        except KeyError:
            return (
                VerificationStatus.PERMERROR,
                f"PERMERROR: {who} public key {item.selector} does not exist",
            )
        expected_key_type = KeyPolicy.SIGNATURE_ALGORITHMS[item.algorithm]
        if key_type != expected_key_type:
            return (
                VerificationStatus.PERMERROR,
                f"PERMERROR: {who} public key {item.selector} algorithm mismatch",
            )
        if verify_data(public_key, item.algorithm, data, item.value):
            return VerificationStatus.PASS, None
        return (
            VerificationStatus.FAIL,
            f"FAIL: {who} selector {item.selector} incorrect signature",
        )

    @staticmethod
    def get_from_pair_error(
        sequence: int,
        headers: list[bytes],
        domain: str,
        policy: PolicyCache | None,
    ) -> str | None:
        who = f"DKIM2-Signature i={sequence}"
        kind, from_domain = FromMailbox.parse(headers)
        match kind:
            case FromMailboxStatus.MANY:
                return f"FAIL: {who} From has more than one address"
            case FromMailboxStatus.NONE:
                return f"FAIL: {who} matching From is not authentic"
            case FromMailboxStatus.LITERAL:
                return f"FAIL: {who} From uses a domain literal"
            case FromMailboxStatus.OK:
                pass
        if DomainName.matches(from_domain, domain):
            return None
        if not DomainName.matches(domain, from_domain):
            return f"FAIL: {who} matching From is not authentic"
        if policy is None:
            return None
        state = policy.get_state(from_domain)
        match state:
            case PolicyState.TEMPERROR:
                return f"TEMPERROR: {who} policy for {from_domain} unavailable"
            case PolicyState.MULTIPLE:
                return f"PERMERROR: {who} multiple records for {from_domain} policy"
            case PolicyState.STRICT:
                return f"FAIL: {who} From {from_domain} forbids subdomain signing"
            case _:
                return None

    @staticmethod
    def get_from_authentic_errors(
        states: dict[int, list[bytes]],
        changes_from: set[int],
        signatures: list[SignatureField],
        policy: PolicyCache | None,
    ) -> list[str]:
        ordered_signatures = sorted(signatures, key=lambda item: item.sequence)
        errors: list[str] = []
        for version in sorted({1, *changes_from}):
            if (
                version in states
                and (
                    signature := next(
                        (
                            candidate
                            for candidate in ordered_signatures
                            if candidate.message_instance_version >= version
                        ),
                        None,
                    )
                )
                is not None
                and (
                    error := Verifier.get_from_pair_error(
                        signature.sequence,
                        states[version],
                        signature.domain,
                        policy,
                    )
                )
            ):
                errors.append(error)
        return errors[:1]

    @staticmethod
    def decode_text(value: object) -> str:
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="surrogateescape")
        return str(value)

    @staticmethod
    def decode_envelope(
        mail_from: str | bytes | None, recipients: object
    ) -> tuple[str | None, list[str]]:
        mail_from_text = None if mail_from is None else Verifier.decode_text(mail_from)
        if recipients is None:
            recipient_texts: list[str] = []
        elif isinstance(recipients, (str, bytes)):
            recipient_texts = [Verifier.decode_text(recipients)]
        else:
            recipient_texts = [Verifier.decode_text(item) for item in recipients]
        return mail_from_text, recipient_texts

    @staticmethod
    def verify_parsed(
        headers: list[bytes],
        body: bytes,
        dnsfunc: Callable[..., object],
        timeout: float,
        min_bits: int,
        mail_from: str | bytes | None,
        recipients: object,
        skip_timestamp_check: bool,
        now: float | None,
        policy_source: Callable[[str], object] | None,
        accept_next_domain: str | None = None,
    ) -> VerifyResult:
        message_instance_headers = [
            raw for raw in headers if get_header_name(raw) == b"message-instance"
        ]
        signature_headers = [
            raw for raw in headers if get_header_name(raw) == b"dkim2-signature"
        ]
        if not message_instance_headers and not signature_headers:
            return Verifier.make_none_result()
        structure_error = Verifier.check_structure(
            headers, message_instance_headers, signature_headers
        )
        if structure_error is not None:
            return structure_error
        message_instance_entries = sorted(
            (
                (
                    Verifier.parse_positive_integer(TagList.get_loose_value(raw, "m")),
                    raw,
                )
                for raw in message_instance_headers
            ),
            key=lambda item: item[0],
        )
        parsed_message_instances: dict[int, MessageInstance] = {}
        content_errors: list[str] = []
        for _number, raw in message_instance_entries:
            try:
                instance = Verifier.parse_message_instance(raw)
            except VerificationParseError as exc:
                content_errors.append(str(exc))
            else:
                parsed_message_instances[instance.version] = instance
        if content_errors:
            return Verifier.make_permanent_error_list(content_errors)
        content_headers = [
            raw
            for raw in headers
            if get_header_name(raw) not in (b"message-instance", b"dkim2-signature")
        ]
        current_headers = list(content_headers)
        current_body = body
        states: dict[int, list[bytes]] = {}
        changes_from: set[int] = set()
        walk_errors: list[str] = []
        for version in sorted(parsed_message_instances, reverse=True):
            instance = parsed_message_instances[version]
            states[version] = list(current_headers)
            walk_errors.extend(
                Verifier.check_message_instance_hashes(
                    instance, current_headers, current_body
                )
            )
            if version == 1:
                continue
            recipes = instance.recipes
            if recipes is None:
                continue
            try:
                if recipes.headers is not None:
                    if "from" in recipes.headers:
                        changes_from.add(version)
                    current_headers = RecipeReconstructor.reconstruct_headers(
                        current_headers, recipes.headers
                    )
                if recipes.body is not None:
                    current_body = RecipeReconstructor.reconstruct_body(
                        current_body, recipes.body
                    )
            except InvalidRecipeJsonError:
                walk_errors.append(
                    f"PERMERROR: Message-Instance m={version} contains invalid JSON"
                )
                break
            except InvalidRecipeStepError as exc:
                walk_errors.append(
                    f"PERMERROR: Message-Instance m={version} "
                    f"recipe {exc.path} is invalid"
                )
                break
        if walk_errors:
            top_sequence, top_signing_domain = Verifier.get_top_signature(
                signature_headers
            )
            return Verifier.make_result(walk_errors, top_sequence, top_signing_domain)
        signature_entries = sorted(
            (
                (
                    Verifier.parse_positive_integer(TagList.get_loose_value(raw, "i")),
                    raw,
                )
                for raw in signature_headers
            ),
            key=lambda item: item[0],
        )
        parsed_signatures: dict[int, SignatureField] = {}
        signature_content_errors: list[str] = []
        for _number, raw in signature_entries:
            try:
                signature = Verifier.parse_signature_field(raw)
            except VerificationParseError as exc:
                signature_content_errors.append(str(exc))
            else:
                parsed_signatures[signature.sequence] = signature
        if signature_content_errors:
            return Verifier.make_permanent_error_list(signature_content_errors)
        signatures = [parsed_signatures[key] for key in sorted(parsed_signatures)]
        if not signatures:
            return Verifier.make_permanent_error(
                "PERMERROR: DKIM2-Signature i=1 missing"
            )
        top_signature = signatures[-1]
        timestamp_errors: list[str] = []
        if not skip_timestamp_check:
            current_time = int(time.time()) if now is None else int(now)
            for signature in signatures:
                if (
                    signature.timestamp_seconds
                    > current_time + VerificationPolicy.MAX_FUTURE_SECONDS
                ):
                    timestamp_errors.append(
                        f"FAIL: DKIM2-Signature i={signature.sequence} "
                        f"signature is from the future"
                    )
                if (
                    current_time
                    > signature.timestamp_seconds + VerificationPolicy.MAX_AGE_SECONDS
                ):
                    timestamp_errors.append(
                        f"FAIL: DKIM2-Signature i={signature.sequence} signature expired"
                    )
        envelope_errors: list[str] = []
        if top_signature.next_domain is not None:
            try:
                accepted_next_domain = (
                    DomainName.parse(accept_next_domain)
                    if accept_next_domain is not None
                    else ""
                )
            except ValueError:
                accepted_next_domain = ""
            if (
                not accepted_next_domain
                or accepted_next_domain != top_signature.next_domain
            ):
                envelope_errors.append(
                    f"FAIL: DKIM2-Signature i={top_signature.sequence} "
                    f"unexpected nd= tag"
                )
        mail_from_text, recipient_texts = Verifier.decode_envelope(
            mail_from, recipients
        )
        if mail_from_text is not None:
            if top_signature.mail_from_path is None or not EnvelopePath.addresses_equal(
                mail_from_text, top_signature.mail_from_path, allow_null=True
            ):
                envelope_errors.append(
                    f"FAIL: DKIM2-Signature i={top_signature.sequence} "
                    f"MAIL FROM {mail_from_text} did not match"
                )
        for recipient in recipient_texts:
            if not any(
                EnvelopePath.addresses_equal(recipient, rt)
                for rt in top_signature.recipient_paths
            ):
                envelope_errors.append(
                    f"FAIL: DKIM2-Signature i={top_signature.sequence} "
                    f"RCPT TO {recipient} did not match"
                )
        custody_errors = Verifier.get_custody_errors(signatures)
        signature_errors: list[str] = []
        for signature in signatures:
            relevant_message_instances = [
                parsed_message_instances[version].raw
                for version in sorted(parsed_message_instances)
                if version <= signature.message_instance_version
            ]
            prior_signatures = [
                other.raw for other in signatures if other.sequence < signature.sequence
            ]
            incomplete = blank_signature_values(signature.raw)
            data = b"".join(
                canonicalize_signature_header(header)
                for header in [
                    *relevant_message_instances,
                    *prior_signatures,
                    incomplete,
                ]
            )
            no_group_passed = (
                f"FAIL: DKIM2-Signature i={signature.sequence} "
                f"no group of signatures passed"
            )
            group_results: list[list[tuple[VerificationStatus, str | None]]] = []
            passed = False
            for group in signature.groups:
                item_results: list[tuple[VerificationStatus, str | None]] = []
                for item in group:
                    result = Verifier.verify_signature_item(
                        signature, item, data, dnsfunc, timeout, min_bits
                    )
                    item_results.append(result)
                    match result[0]:
                        case VerificationStatus.FAIL:
                            break
                        case _:
                            pass
                match Verifier.combine_groups([item_results], no_group_passed):
                    case None:
                        passed = True
                        break
                    case _:
                        pass
                group_results.append(item_results)
            if not passed:
                error = Verifier.combine_groups(group_results, no_group_passed)
                if error:
                    signature_errors.append(error)
        prior_errors = (
            timestamp_errors + envelope_errors + custody_errors + signature_errors
        )
        policy = (
            PolicyCache(dnsfunc, timeout, policy_source) if not prior_errors else None
        )
        from_errors = Verifier.get_from_authentic_errors(
            states, changes_from, signatures, policy
        )
        errors = prior_errors + from_errors
        return Verifier.make_result(
            errors, top_signature.sequence, top_signature.domain
        )


class PolicyCache:
    def __init__(
        self,
        dnsfunc: Callable[..., object],
        timeout: float,
        source: Callable[[str], object] | None = None,
    ) -> None:
        self.dnsfunc = dnsfunc
        self.timeout = timeout
        self.source = source
        self.states: dict[str, PolicyState] = {}

    def get_records(self, domain: str) -> list[bytes]:
        if self.source is not None:
            result = self.source(domain) or []
            if isinstance(result, (bytes, str)):
                result = [result]
        else:
            name = f"_domainkey.{domain}.".encode("ascii")
            result = lookup_txt_records(self.dnsfunc, name, self.timeout)
        records: list[bytes] = []
        for item in result:
            if isinstance(item, bytes):
                records.append(item)
            else:
                records.append(str(item).encode("latin-1"))
        return records

    def get_state(self, domain: str) -> PolicyState:
        if domain in self.states:
            return self.states[domain]
        try:
            records = self.get_records(domain)
        except DnsTimeoutError:
            self.states[domain] = PolicyState.TEMPERROR
            return PolicyState.TEMPERROR
        texts = [record.decode("latin-1") for record in records]
        matching = [text for text in texts if KeyRecord.get_version(text) == "DKIM1"]
        match len(matching):
            case 0:
                state = PolicyState.OPEN
            case 1:
                try:
                    tags = KeyRecord.parse(matching[0])
                except ValueError:
                    state = PolicyState.STRICT
                else:
                    flags_value = tags.get("f", "")
                    if flags_value == "":
                        state = PolicyState.OPEN
                    else:
                        flags = [
                            flag.strip(VerificationPolicy.WHITESPACE)
                            for flag in flags_value.split(":")
                        ]
                        match (
                            all(
                                VerificationPolicy.POLICY_FLAG_PATTERN.fullmatch(flag)
                                for flag in flags
                            ),
                            PolicyState.STRICT in flags,
                        ):
                            case (True, False):
                                state = PolicyState.OPEN
                            case _:
                                state = PolicyState.STRICT
            case _:
                state = PolicyState.MULTIPLE
        self.states[domain] = state
        return state


def parse_message_instance(
    raw: bytes, *, allow_null_body: bool = False
) -> MessageInstance:
    return Verifier.parse_message_instance(raw, allow_null_body=allow_null_body)


def parse_signature_field(raw: bytes) -> SignatureField:
    return Verifier.parse_signature_field(raw)


def verify_result(
    message: bytes,
    logger: Any = None,
    dnsfunc: Callable[..., object] | None = None,
    minkey: int = KeyPolicy.MIN_RSA_BITS,
    timeout: float = 5,
    tlsrpt: bool = False,
    *,
    mail_from: str | bytes | None = None,
    recipients: object = None,
    skip_timestamp_check: bool = False,
    now: float | None = None,
    policy_source: Callable[[str], object] | None = None,
    accept_next_domain: str | None = None,
) -> VerifyResult:
    if tlsrpt:
        raise ParameterError("DKIM2 does not support tlsrpt")
    resolver = get_txt_records if dnsfunc is None else dnsfunc
    raw = bytes(message)
    headers, body = parse_message(raw)
    min_bits = max(KeyPolicy.MIN_RSA_BITS, int(minkey))
    result = Verifier.verify_parsed(
        headers,
        body,
        resolver,
        timeout,
        min_bits,
        mail_from,
        recipients,
        skip_timestamp_check,
        now,
        policy_source,
        accept_next_domain,
    )
    if logger is not None and hasattr(logger, "debug"):
        logger.debug("DKIM2 verification %s: %s", result.status, result.message)
    return result


def verify(
    message: bytes,
    logger: Any = None,
    dnsfunc: Callable[..., object] | None = None,
    minkey: int = KeyPolicy.MIN_RSA_BITS,
    timeout: float = 5,
    tlsrpt: bool = False,
    *,
    mail_from: str | bytes | None = None,
    recipients: object = None,
    skip_timestamp_check: bool = False,
    now: float | None = None,
    policy_source: Callable[[str], object] | None = None,
    accept_next_domain: str | None = None,
) -> bool:
    try:
        result = verify_result(
            message,
            logger=logger,
            dnsfunc=dnsfunc,
            minkey=minkey,
            timeout=timeout,
            tlsrpt=tlsrpt,
            mail_from=mail_from,
            recipients=recipients,
            skip_timestamp_check=skip_timestamp_check,
            now=now,
            policy_source=policy_source,
            accept_next_domain=accept_next_domain,
        )
    except DKIMException as exc:
        if logger is not None and hasattr(logger, "debug"):
            logger.debug("DKIM2 verification failed: %s", exc)
        return False
    return result.ok


dkim_verify = verify
