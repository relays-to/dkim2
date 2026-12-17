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
from .domains import DomainName, EnvelopePath, FromMailbox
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
    failing_i: int | None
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
    mi_version: int
    timestamp: int
    domain: str
    tags: dict[str, str]
    groups: list[list[SignatureItem]]
    mf_path: str | None
    rt_paths: list[str]
    nd: str | None
    flags: list[str]


class Verifier:
    @staticmethod
    def parse_positive_number(value: str | None) -> int:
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
    def permanent_error(message: str) -> VerifyResult:
        return VerifyResult(
            ok=False,
            status=VerificationStatus.PERMERROR,
            failing_i=None,
            domain=None,
            message=message,
            errors=[message],
        )

    @staticmethod
    def permanent_error_list(errors: list[str]) -> VerifyResult:
        return VerifyResult(
            ok=False,
            status=VerificationStatus.PERMERROR,
            failing_i=Verifier.extract_failing_sequence(errors),
            domain=None,
            message=errors[0],
            errors=errors,
        )

    @staticmethod
    def none_result() -> VerifyResult:
        return VerifyResult(
            ok=False,
            status=VerificationStatus.NONE,
            failing_i=None,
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
    def make_result(errors: list[str], top_sig_i: int, top_domain: str) -> VerifyResult:
        if not errors:
            return VerifyResult(
                ok=True,
                status=VerificationStatus.PASS,
                failing_i=None,
                domain=top_domain,
                message=f"{VerificationStatus.PASS}: "
                f"DKIM2-Signature i={top_sig_i} d={top_domain}",
                errors=[],
            )
        status = Verifier.classify_status(errors)
        failing_i = Verifier.extract_failing_sequence(errors)
        return VerifyResult(
            ok=False,
            status=status,
            failing_i=failing_i,
            domain=top_domain if failing_i == top_sig_i else None,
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
    ) -> tuple[MessageInstance | None, str | None]:
        loose_m = TagList.get_loose_value(raw, "m")
        ident = loose_m or ""
        try:
            tags = TagList.parse_header(raw, lowercase_tags=True)
        except ValueError, UnicodeDecodeError:
            return None, f"PERMERROR: Message-Instance m={ident} syntax error"
        m_value = tags.get("m")
        if m_value is None:
            return None, f"PERMERROR: Message-Instance m={ident} tag=m missing"
        try:
            version = Verifier.parse_positive_number(m_value)
        except ValueError:
            return None, f"PERMERROR: Message-Instance m={m_value} syntax error"
        if "h" not in tags:
            return None, f"PERMERROR: Message-Instance m={version} tag=h missing"
        if not tags["h"]:
            return None, f"PERMERROR: Message-Instance m={version} syntax error"
        try:
            hash_groups = Verifier.parse_hash_groups(tags["h"])
        except GroupParseError as exc:
            match exc.code:
                case ParseErrorCode.SYNTAX:
                    return (
                        None,
                        f"PERMERROR: Message-Instance m={version} syntax error",
                    )
                case ParseErrorCode.DUPLICATE:
                    return (
                        None,
                        f"PERMERROR: Message-Instance m={version} "
                        f"has a duplicate hash algorithm",
                    )
                case _:
                    raise
        recipes: RecipeDocument | None = None
        if "r" in tags:
            try:
                recipe_bytes = TagList.decode_base64(
                    tags["r"], allow_fws=True, require_nonempty=True
                )
            except ValueError:
                return None, f"PERMERROR: Message-Instance m={version} syntax error"
            try:
                recipes = RecipeCodec.decode(recipe_bytes)
            except InvalidRecipeComplexityError:
                return (
                    None,
                    f"PERMERROR: Message-Instance m={version} "
                    f"JSON is unacceptably complex",
                )
            except InvalidRecipeJsonError:
                return (
                    None,
                    f"PERMERROR: Message-Instance m={version} contains invalid JSON",
                )
            except InvalidRecipeStepError as exc:
                return (
                    None,
                    f"PERMERROR: Message-Instance m={version} recipe {exc.path} is invalid",
                )
            if recipes.null_body and not allow_null_body:
                return (
                    None,
                    f"PERMERROR: Message-Instance m={version} has a null recipe",
                )
        return (
            MessageInstance(raw, version, tags, hash_groups, recipes),
            None,
        )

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
    def parse_signature_field(raw: bytes) -> tuple[SignatureField | None, str | None]:
        loose_i = TagList.get_loose_value(raw, "i") or ""
        try:
            tags = TagList.parse_header(raw, lowercase_tags=True)
        except ValueError, UnicodeDecodeError:
            return None, f"PERMERROR: DKIM2-Signature i={loose_i} syntax error"
        if "i" not in tags:
            return None, f"PERMERROR: DKIM2-Signature i={loose_i} tag=i missing"
        i_value = tags["i"]
        if not i_value:
            return None, f"PERMERROR: DKIM2-Signature i={loose_i} syntax error"
        try:
            sequence = Verifier.parse_positive_number(i_value)
        except ValueError:
            return None, f"PERMERROR: DKIM2-Signature i={i_value} syntax error"
        who = f"DKIM2-Signature i={sequence}"
        for name in ("i", "m", "t", "d", "s"):
            if name not in tags:
                return None, f"PERMERROR: {who} tag={name} missing"
            if not tags[name]:
                return None, f"PERMERROR: {who} syntax error"
        try:
            mi_version = Verifier.parse_positive_number(tags["m"])
        except ValueError:
            return None, f"PERMERROR: {who} syntax error"
        timestamp_text = tags["t"]
        if not timestamp_text.isascii() or not timestamp_text.isdigit():
            return None, f"PERMERROR: {who} syntax error"
        digits = timestamp_text.lstrip("0") or "0"
        timestamp = int(digits) if len(digits) <= 20 else 10**20
        if not DomainName.is_valid(tags["d"]):
            return None, f"PERMERROR: {who} syntax error"
        domain = DomainName.clean(tags["d"])
        if not domain or not DomainName.is_valid(domain, allow_trailing_dot=False):
            return None, f"PERMERROR: {who} syntax error"
        nd: str | None = None
        mf_path: str | None = None
        rt_paths: list[str] = []
        if "nd" in tags:
            nd_value = tags["nd"]
            if not nd_value or not DomainName.is_valid(nd_value):
                return None, f"PERMERROR: {who} syntax error"
            if "mf" in tags or "rt" in tags:
                unexpected = "mf" if "mf" in tags else "rt"
                return None, f"PERMERROR: {who} tag={unexpected} was unexpected"
            nd = DomainName.clean(nd_value)
            if not nd or not DomainName.is_valid(nd, allow_trailing_dot=False):
                return None, f"PERMERROR: {who} syntax error"
        else:
            if "mf" not in tags:
                return None, f"PERMERROR: {who} tag=mf missing"
            mf_value = tags["mf"]
            if not mf_value:
                return None, f"PERMERROR: {who} syntax error"
            if "rt" not in tags:
                return None, f"PERMERROR: {who} tag=rt missing"
            rt_value = tags["rt"]
            if not rt_value:
                return None, f"PERMERROR: {who} syntax error"
            try:
                mf_path = Verifier.decode_path_tag(mf_value)
                if not EnvelopePath.is_valid(mf_path, allow_null=True):
                    raise ValueError("invalid path")
            except ValueError:
                return None, f"PERMERROR: {who} syntax error"
            for part in rt_value.split(","):
                if not part.strip(" \t"):
                    return None, f"PERMERROR: {who} syntax error"
                try:
                    decoded = Verifier.decode_path_tag(part)
                    if not EnvelopePath.is_valid(decoded, allow_null=False):
                        raise ValueError("invalid path")
                except ValueError:
                    return None, f"PERMERROR: {who} syntax error"
                rt_paths.append(decoded)
        try:
            groups = Verifier.parse_signature_groups(tags["s"])
        except GroupParseError:
            return None, f"PERMERROR: {who} syntax error"
        selectors = [item.selector.lower() for group in groups for item in group]
        if len(set(selectors)) != len(selectors):
            return None, f"PERMERROR: {who} has a duplicate selector"
        flags: list[str] = []
        if "f" in tags:
            flags_value = tags["f"]
            if not flags_value:
                return None, f"PERMERROR: {who} syntax error"
            for part in flags_value.split(","):
                flag = part.strip(" \t")
                if not VerificationPolicy.NAME_PATTERN.fullmatch(flag):
                    return None, f"PERMERROR: {who} syntax error"
                flags.append(flag)
        if sequence == 1 and "exploded" in flags:
            return None, "PERMERROR: DKIM2-Signature i=1 has an exploded flag"
        if "n" in tags:
            nonce = tags["n"]
            if len(nonce) > 64:
                return (
                    None,
                    f"PERMERROR: {who} n= nonce exceeds 64 characters ({len(nonce)})",
                )
            if not VerificationPolicy.NONCE_PATTERN.fullmatch(nonce):
                return None, f"PERMERROR: {who} syntax error"
        return (
            SignatureField(
                raw,
                sequence,
                mi_version,
                timestamp,
                domain,
                tags,
                groups,
                mf_path,
                rt_paths,
                nd,
                flags,
            ),
            None,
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
        headers: list[bytes], mi_raws: list[bytes], sig_raws: list[bytes]
    ) -> VerifyResult | None:
        if has_malformed_header(headers):
            return Verifier.permanent_error("PERMERROR: malformed header field")
        mi_numbers: list[int] = []
        for raw in mi_raws:
            m_text = TagList.get_loose_value(raw, "m")
            if m_text is None:
                return Verifier.permanent_error(
                    "PERMERROR: Message-Instance m= tag=m missing"
                )
            try:
                number = Verifier.parse_positive_number(m_text)
            except ValueError:
                return Verifier.permanent_error(
                    f"PERMERROR: Message-Instance m={m_text} syntax error"
                )
            mi_numbers.append(number)
        duplicate = Verifier.get_smallest_duplicate(mi_numbers)
        if duplicate is not None:
            return Verifier.permanent_error(
                f"PERMERROR: Message-Instance m={duplicate} is duplicated"
            )
        sig_entries: list[tuple[int, int]] = []
        sig_numbers: list[int] = []
        for raw in sig_raws:
            i_text = TagList.get_loose_value(raw, "i")
            if i_text is None:
                return Verifier.permanent_error(
                    "PERMERROR: DKIM2-Signature i= tag=i missing"
                )
            try:
                sequence = Verifier.parse_positive_number(i_text)
            except ValueError:
                return Verifier.permanent_error(
                    f"PERMERROR: DKIM2-Signature i={i_text} syntax error"
                )
            sig_numbers.append(sequence)
            m_text = TagList.get_loose_value(raw, "m")
            if m_text is None:
                return Verifier.permanent_error(
                    f"PERMERROR: DKIM2-Signature i={sequence} tag=m missing"
                )
            try:
                mi_number = Verifier.parse_positive_number(m_text)
            except ValueError:
                return Verifier.permanent_error(
                    f"PERMERROR: DKIM2-Signature i={sequence} syntax error"
                )
            sig_entries.append((sequence, mi_number))
        duplicate_i = Verifier.get_smallest_duplicate(sig_numbers)
        if duplicate_i is not None:
            return Verifier.permanent_error(
                f"PERMERROR: DKIM2-Signature i={duplicate_i} is duplicated"
            )
        mi_set = set(mi_numbers)
        sig_set = set(sig_numbers)
        if mi_set and max(mi_set) != len(mi_set):
            for number in range(1, len(mi_set) + 2):
                if number not in mi_set:
                    return Verifier.permanent_error(
                        f"PERMERROR: Message-Instance m={number} missing"
                    )
        for _sequence, mi_number in sig_entries:
            if mi_number not in mi_set:
                return Verifier.permanent_error(
                    f"PERMERROR: Message-Instance m={mi_number} missing"
                )
        if sig_set and max(sig_set) != len(sig_set):
            for number in range(1, len(sig_set) + 2):
                if number not in sig_set:
                    return Verifier.permanent_error(
                        f"PERMERROR: DKIM2-Signature i={number} missing"
                    )
        if mi_set:
            signed_max = max(
                (mi_number for _sequence, mi_number in sig_entries),
                default=0,
            )
            if max(mi_set) > signed_max:
                return Verifier.permanent_error(
                    f"PERMERROR: Message-Instance m={max(mi_set)} is not signed"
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
    def get_top_signature(sig_raws: list[bytes]) -> tuple[int, str]:
        best_i = 0
        best_domain = ""
        for raw in sig_raws:
            i_text = TagList.get_loose_value(raw, "i")
            try:
                sequence = Verifier.parse_positive_number(i_text)
            except ValueError:
                continue
            if sequence < best_i:
                continue
            best_i = sequence
            d_text = TagList.get_loose_value(raw, "d")
            candidate = DomainName.clean(d_text) if d_text else ""
            best_domain = (
                candidate
                if DomainName.is_valid(candidate, allow_trailing_dot=False)
                else ""
            )
        return best_i, best_domain

    @staticmethod
    def get_recipient_domains(signature: SignatureField) -> list[str]:
        return [
            domain
            for rt in signature.rt_paths
            if (domain := EnvelopePath.get_domain(rt)) is not None
        ]

    @staticmethod
    def get_custody_errors(signatures: list[SignatureField]) -> list[str]:
        errors: list[str] = []
        for index, signature in enumerate(signatures):
            if index > 0:
                previous = signatures[index - 1]
                if previous.nd is not None:
                    if DomainName.clean(previous.nd) != signature.domain:
                        errors.append(
                            f"FAIL: DKIM2-Signature i={previous.sequence} nd= does not match"
                        )
                elif signature.nd is not None or (
                    signature.mf_path is not None and signature.mf_path.strip() == "<>"
                ):
                    rt_domains = Verifier.get_recipient_domains(previous)
                    if not any(
                        DomainName.matches(rt_domain, signature.domain)
                        for rt_domain in rt_domains
                    ):
                        errors.append(
                            f"FAIL: DKIM2-Signature i={signature.sequence} d= does not "
                            f"match the rt= of i={previous.sequence}"
                        )
                else:
                    mf_domain = (
                        EnvelopePath.get_domain(signature.mf_path)
                        if signature.mf_path is not None
                        else None
                    )
                    rt_domains = Verifier.get_recipient_domains(previous)
                    if mf_domain is None or not any(
                        DomainName.matches(mf_domain, rt_domain)
                        for rt_domain in rt_domains
                    ):
                        errors.append(
                            f"FAIL: DKIM2-Signature i={signature.sequence} mf= does not "
                            f"match the rt= of i={previous.sequence}"
                        )
            if (
                signature.mf_path is not None
                and signature.mf_path.strip() != "<>"
                and signature.nd is None
            ):
                mf_domain = EnvelopePath.get_domain(signature.mf_path)
                if mf_domain is None or not DomainName.matches(
                    mf_domain, signature.domain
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
            case FromMailbox.MANY:
                return f"FAIL: {who} From has more than one address"
            case FromMailbox.NONE:
                return f"FAIL: {who} matching From is not authentic"
            case FromMailbox.LITERAL:
                return f"FAIL: {who} From uses a domain literal"
            case _:
                pass
        signing_domain = DomainName.clean(domain)
        if DomainName.matches(from_domain, signing_domain):
            return None
        if not DomainName.matches(signing_domain, from_domain):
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
                            if candidate.mi_version >= version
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
    def normalize_envelope(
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
        accept_nd_domain: str | None = None,
    ) -> VerifyResult:
        mi_raws = [
            raw for raw in headers if get_header_name(raw) == b"message-instance"
        ]
        sig_raws = [
            raw for raw in headers if get_header_name(raw) == b"dkim2-signature"
        ]
        if not mi_raws and not sig_raws:
            return Verifier.none_result()
        structure_error = Verifier.check_structure(headers, mi_raws, sig_raws)
        if structure_error is not None:
            return structure_error
        mi_entries = sorted(
            (
                (
                    Verifier.parse_positive_number(TagList.get_loose_value(raw, "m")),
                    raw,
                )
                for raw in mi_raws
            ),
            key=lambda item: item[0],
        )
        parsed_mis: dict[int, MessageInstance] = {}
        content_errors: list[str] = []
        for _number, raw in mi_entries:
            instance, error = Verifier.parse_message_instance(raw)
            if error:
                content_errors.append(error)
            elif instance is not None:
                parsed_mis[instance.version] = instance
        if content_errors:
            return Verifier.permanent_error_list(content_errors)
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
        for version in sorted(parsed_mis, reverse=True):
            instance = parsed_mis[version]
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
            top_i, top_domain = Verifier.get_top_signature(sig_raws)
            return Verifier.make_result(walk_errors, top_i, top_domain)
        signature_entries = sorted(
            (
                (
                    Verifier.parse_positive_number(TagList.get_loose_value(raw, "i")),
                    raw,
                )
                for raw in sig_raws
            ),
            key=lambda item: item[0],
        )
        parsed_signatures: dict[int, SignatureField] = {}
        signature_content_errors: list[str] = []
        for _number, raw in signature_entries:
            signature, error = Verifier.parse_signature_field(raw)
            if error:
                signature_content_errors.append(error)
            elif signature is not None:
                parsed_signatures[signature.sequence] = signature
        if signature_content_errors:
            return Verifier.permanent_error_list(signature_content_errors)
        signatures = [parsed_signatures[key] for key in sorted(parsed_signatures)]
        if not signatures:
            return Verifier.permanent_error("PERMERROR: DKIM2-Signature i=1 missing")
        top_signature = signatures[-1]
        timestamp_errors: list[str] = []
        if not skip_timestamp_check:
            current_time = int(time.time()) if now is None else int(now)
            for signature in signatures:
                if (
                    signature.timestamp
                    > current_time + VerificationPolicy.MAX_FUTURE_SECONDS
                ):
                    timestamp_errors.append(
                        f"FAIL: DKIM2-Signature i={signature.sequence} "
                        f"signature is from the future"
                    )
                if (
                    current_time
                    > signature.timestamp + VerificationPolicy.MAX_AGE_SECONDS
                ):
                    timestamp_errors.append(
                        f"FAIL: DKIM2-Signature i={signature.sequence} signature expired"
                    )
        envelope_errors: list[str] = []
        if top_signature.nd is not None:
            accepted_nd = (
                DomainName.clean(accept_nd_domain)
                if accept_nd_domain is not None
                else ""
            )
            if not accepted_nd or accepted_nd != top_signature.nd:
                envelope_errors.append(
                    f"FAIL: DKIM2-Signature i={top_signature.sequence} "
                    f"unexpected nd= tag"
                )
        mail_from_text, recipient_texts = Verifier.normalize_envelope(
            mail_from, recipients
        )
        if mail_from_text is not None:
            if top_signature.mf_path is None or not EnvelopePath.addresses_equal(
                mail_from_text, top_signature.mf_path, allow_null=True
            ):
                envelope_errors.append(
                    f"FAIL: DKIM2-Signature i={top_signature.sequence} "
                    f"MAIL FROM {mail_from_text} did not match"
                )
        for recipient in recipient_texts:
            if not any(
                EnvelopePath.addresses_equal(recipient, rt)
                for rt in top_signature.rt_paths
            ):
                envelope_errors.append(
                    f"FAIL: DKIM2-Signature i={top_signature.sequence} "
                    f"RCPT TO {recipient} did not match"
                )
        custody_errors = Verifier.get_custody_errors(signatures)
        signature_errors: list[str] = []
        for signature in signatures:
            relevant_mi = [
                parsed_mis[version].raw
                for version in sorted(parsed_mis)
                if version <= signature.mi_version
            ]
            prior_signatures = [
                other.raw for other in signatures if other.sequence < signature.sequence
            ]
            incomplete = blank_signature_values(signature.raw)
            data = b"".join(
                canonicalize_signature_header(header)
                for header in [*relevant_mi, *prior_signatures, incomplete]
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
) -> tuple[MessageInstance | None, str | None]:
    return Verifier.parse_message_instance(raw, allow_null_body=allow_null_body)


def parse_signature_field(
    raw: bytes,
) -> tuple[SignatureField | None, str | None]:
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
    accept_nd_domain: str | None = None,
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
        accept_nd_domain,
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
    accept_nd_domain: str | None = None,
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
            accept_nd_domain=accept_nd_domain,
        )
    except DKIMException as exc:
        if logger is not None and hasattr(logger, "debug"):
            logger.debug("DKIM2 verification failed: %s", exc)
        return False
    return result.ok


dkim_verify = verify
