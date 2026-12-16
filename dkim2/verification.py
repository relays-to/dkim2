import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .canonicalization import (
    blank_signature_values,
    canonicalize_signature_header,
    compute_body_hash,
    compute_header_hash,
    header_name,
    malformed_header,
    parse_message,
)
from .dns import get_txt_records, lookup_txt_records
from .domains import (
    FROM_LITERAL,
    FROM_MANY,
    FROM_NONE,
    envelope_address_equal,
    from_mailbox,
    normalize_domain,
    path_domain,
    relaxed_match,
    valid_domain,
)
from .exceptions import (
    DKIMException,
    DnsTimeoutError,
    InvalidRecipeJsonError,
    InvalidRecipeStepError,
    KeyRecordError,
    ParameterError,
)
from .keys import (
    MIN_RSA_BITS,
    SIGNATURE_ALGORITHMS,
    classify_hash_algorithm,
    classify_signature_algorithm,
    fetch_public_key,
    first_tag_v,
    parse_key_record,
    verify_data,
)
from .recipes import (
    ParsedRecipes,
    decode_recipes,
    reconstruct_body,
    reconstruct_headers,
)
from .taglist import decode_base64, loose_tag_value, parse_header_tags

MAX_AGE = 14 * 24 * 3600
MAX_FUTURE = 24 * 3600
NONE_MESSAGE = "NONE: No DKIM2 header fields found"
_NAME_RE = re.compile(r"[A-Za-z0-9_-]+")
_SELECTOR_RE = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")
_NONCE_RE = re.compile(r"[\x21-\x3a\x3c-\x7e]{0,64}")
_POLICY_FLAG_RE = re.compile(r"[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?")
_WSP = " \t\r\n"
_FAILING_I_RE = re.compile(r"\bi=(\d{1,9})\b")


@dataclass
class VerifyResult:
    ok: bool
    status: str
    failing_i: int | None
    domain: str | None
    message: str
    errors: list[str] = field(default_factory=list)

    @property
    def state(self) -> str:
        return self.status.upper()

    result = state

    @property
    def fully_verified(self) -> bool:
        return self.ok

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
    recipes: ParsedRecipes | None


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


def _parse_positive_number(value: str | None) -> int | None:
    if value is None:
        return None
    text = value.strip(" \t")
    if not text or not text.isascii() or not text.isdigit():
        return None
    significant = text.lstrip("0")
    if not significant or len(significant) > 9:
        return None
    return int(significant)


def _permerror(message: str) -> VerifyResult:
    return VerifyResult(
        ok=False,
        status="permerror",
        failing_i=None,
        domain=None,
        message=message,
        errors=[message],
    )


def _permerror_errors(errors: list[str]) -> VerifyResult:
    return VerifyResult(
        ok=False,
        status="permerror",
        failing_i=_extract_failing_i(errors),
        domain=None,
        message=errors[0],
        errors=errors,
    )


def _none_result() -> VerifyResult:
    return VerifyResult(
        ok=False,
        status="none",
        failing_i=None,
        domain=None,
        message=NONE_MESSAGE,
        errors=[],
    )


def _classify_status(errors: list[str]) -> str:
    states = [
        "temperror"
        if error.startswith("TEMPERROR:")
        else "fail"
        if error.startswith("FAIL:")
        else "permerror"
        for error in errors
    ]
    return _all_state(states)


def _extract_failing_i(errors: list[str]) -> int | None:
    for error in errors:
        match = _FAILING_I_RE.search(error)
        if match:
            return int(match.group(1))
    return None


def _make_result(
    errors: list[str], top_sig_i: int, top_domain: str
) -> VerifyResult:
    if not errors:
        return VerifyResult(
            ok=True,
            status="pass",
            failing_i=None,
            domain=top_domain,
            message=f"pass: DKIM2-Signature i={top_sig_i} d={top_domain}",
            errors=[],
        )
    status = _classify_status(errors)
    failing_i = _extract_failing_i(errors)
    return VerifyResult(
        ok=False,
        status=status,
        failing_i=failing_i,
        domain=top_domain if failing_i == top_sig_i else None,
        message=errors[0],
        errors=errors,
    )


def _all_state(states: list[str]) -> str:
    if all(state == "pass" for state in states):
        return "pass"
    if all(state == "temperror" for state in states if state != "pass"):
        return "temperror"
    return "fail" if "fail" in states else "permerror"


def _any_state(states: list[str]) -> str:
    for state in ("pass", "temperror", "fail"):
        if state in states:
            return state
    return "permerror"


def _combine(
    groups: list[list[tuple[str, str | None]]], no_group_passed: str
) -> str | None:
    state = _any_state(
        [_all_state([item_state for item_state, _ in group]) for group in groups]
    )
    if state == "pass":
        return None
    if state == "fail" and len(groups) > 1:
        return no_group_passed
    for group in groups:
        for item_state, error in group:
            if item_state == state:
                return error
    return no_group_passed


def _parse_group_items(value: str) -> list[list[list[str]]] | None:
    groups: list[list[list[str]]] = []
    for group_text in value.split("|"):
        if not group_text.strip(" \t"):
            return None
        items: list[list[str]] = []
        for item_text in group_text.split(","):
            item = item_text.strip(" \t")
            if not item:
                return None
            parts = item.split(":")
            if len(parts) != 3:
                return None
            items.append(parts)
        groups.append(items)
    return groups


def _parse_hash_groups(
    value: str,
) -> tuple[list[list[HashSet]] | None, str | None]:
    parsed = _parse_group_items(value)
    if parsed is None:
        return None, "syntax"
    groups: list[list[HashSet]] = []
    algorithms: list[str] = []
    for parts_list in parsed:
        items: list[HashSet] = []
        for parts in parts_list:
            algorithm = parts[0].strip(" \t")
            if not _NAME_RE.fullmatch(algorithm):
                return None, "syntax"
            try:
                header_hash = decode_base64(
                    parts[1], allow_fws=True, require_nonempty=True
                )
                body_hash = decode_base64(
                    parts[2], allow_fws=True, require_nonempty=True
                )
            except ValueError:
                return None, "syntax"
            algorithms.append(algorithm)
            items.append(HashSet(algorithm, header_hash, body_hash))
        groups.append(items)
    if len(set(algorithms)) != len(algorithms):
        return None, "duplicate"
    return groups, None


def _parse_sig_groups(
    value: str,
) -> tuple[list[list[SignatureItem]] | None, str | None]:
    parsed = _parse_group_items(value)
    if parsed is None:
        return None, "syntax"
    groups: list[list[SignatureItem]] = []
    for parts_list in parsed:
        items: list[SignatureItem] = []
        for parts in parts_list:
            selector = parts[0].strip(" \t")
            algorithm = parts[1].strip(" \t")
            if (
                not _SELECTOR_RE.fullmatch(selector)
                or not _NAME_RE.fullmatch(algorithm)
            ):
                return None, "syntax"
            try:
                signature = decode_base64(
                    parts[2], allow_fws=True, require_nonempty=True
                )
            except ValueError:
                return None, "syntax"
            items.append(SignatureItem(selector, algorithm, signature))
        groups.append(items)
    return groups, None


def parse_message_instance(
    raw: bytes, *, allow_null_body: bool = False
) -> tuple[MessageInstance | None, str | None]:
    loose_m = loose_tag_value(raw, "m")
    ident = loose_m or ""
    try:
        tags = parse_header_tags(raw, lowercase_tags=True)
    except (ValueError, UnicodeDecodeError):
        return None, f"PERMERROR: Message-Instance m={ident} syntax error"
    m_value = tags.get("m")
    if m_value is None:
        return None, f"PERMERROR: Message-Instance m={ident} tag=m missing"
    version = _parse_positive_number(m_value)
    if version is None:
        return None, f"PERMERROR: Message-Instance m={m_value} syntax error"
    if not tags.get("h"):
        return None, f"PERMERROR: Message-Instance m={version} tag=h missing"
    hash_groups, error = _parse_hash_groups(tags["h"])
    if error == "syntax":
        return None, f"PERMERROR: Message-Instance m={version} syntax error"
    if error == "duplicate":
        return (
            None,
            f"PERMERROR: Message-Instance m={version} has a duplicate hash algorithm",
        )
    recipes: ParsedRecipes | None = None
    if "r" in tags:
        try:
            recipe_bytes = decode_base64(
                tags["r"], allow_fws=True, require_nonempty=True
            )
        except ValueError:
            return None, f"PERMERROR: Message-Instance m={version} syntax error"
        try:
            recipes = decode_recipes(recipe_bytes)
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
        MessageInstance(raw, version, tags, hash_groups or [], recipes),
        None,
    )


def _decode_path_tag(value: str) -> str | None:
    try:
        raw = decode_base64(value, allow_fws=True, require_nonempty=True)
        text = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in text):
        return None
    if not (text.startswith("<") and text.endswith(">")):
        return None
    return text


def parse_signature_field(raw: bytes) -> tuple[SignatureField | None, str | None]:
    loose_i = loose_tag_value(raw, "i") or ""
    try:
        tags = parse_header_tags(raw, lowercase_tags=True)
    except (ValueError, UnicodeDecodeError):
        return None, f"PERMERROR: DKIM2-Signature i={loose_i} syntax error"
    i_value = tags.get("i")
    if not i_value:
        return None, f"PERMERROR: DKIM2-Signature i={loose_i} tag=i missing"
    sequence = _parse_positive_number(i_value)
    if sequence is None:
        return None, f"PERMERROR: DKIM2-Signature i={i_value} syntax error"
    who = f"DKIM2-Signature i={sequence}"
    for name in ("i", "m", "t", "d", "s"):
        if not tags.get(name):
            return None, f"PERMERROR: {who} tag={name} missing"
    mi_version = _parse_positive_number(tags["m"])
    if mi_version is None:
        return None, f"PERMERROR: {who} syntax error"
    timestamp_text = tags["t"]
    if not timestamp_text.isascii() or not timestamp_text.isdigit():
        return None, f"PERMERROR: {who} syntax error"
    digits = timestamp_text.lstrip("0") or "0"
    timestamp = int(digits) if len(digits) <= 20 else 10**20
    if not valid_domain(tags["d"]):
        return None, f"PERMERROR: {who} syntax error"
    domain = normalize_domain(tags["d"])
    nd: str | None = None
    mf_path: str | None = None
    rt_paths: list[str] = []
    if "nd" in tags:
        nd_value = tags.get("nd")
        if not nd_value or not valid_domain(nd_value):
            return None, f"PERMERROR: {who} syntax error"
        if "mf" in tags or "rt" in tags:
            unexpected = "mf" if "mf" in tags else "rt"
            return None, f"PERMERROR: {who} tag={unexpected} was unexpected"
        nd = normalize_domain(nd_value)
    else:
        mf_value = tags.get("mf")
        rt_value = tags.get("rt")
        if not mf_value:
            return None, f"PERMERROR: {who} tag=mf missing"
        if not rt_value:
            return None, f"PERMERROR: {who} tag=rt missing"
        mf_path = _decode_path_tag(mf_value)
        if mf_path is None:
            return None, f"PERMERROR: {who} syntax error"
        for part in rt_value.split(","):
            if not part.strip(" \t"):
                return None, f"PERMERROR: {who} syntax error"
            decoded = _decode_path_tag(part)
            if decoded is None:
                return None, f"PERMERROR: {who} syntax error"
            rt_paths.append(decoded)
    groups, error = _parse_sig_groups(tags["s"])
    if error:
        return None, f"PERMERROR: {who} syntax error"
    selectors = [
        item.selector.lower() for group in (groups or []) for item in group
    ]
    if len(set(selectors)) != len(selectors):
        return None, f"PERMERROR: {who} has a duplicate selector"
    flags: list[str] = []
    if "f" in tags:
        flags_value = tags["f"]
        if not flags_value:
            return None, f"PERMERROR: {who} syntax error"
        for part in flags_value.split(","):
            flag = part.strip(" \t")
            if not _NAME_RE.fullmatch(flag):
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
        if not _NONCE_RE.fullmatch(nonce):
            return None, f"PERMERROR: {who} syntax error"
    return (
        SignatureField(
            raw,
            sequence,
            mi_version,
            timestamp,
            domain,
            tags,
            groups or [],
            mf_path,
            rt_paths,
            nd,
            flags,
        ),
        None,
    )


def _first_duplicate(numbers: list[int]) -> int | None:
    seen: set[int] = set()
    duplicate: int | None = None
    for number in numbers:
        if number in seen and (duplicate is None or number < duplicate):
            duplicate = number
        seen.add(number)
    return duplicate


def _check_structure(
    headers: list[bytes], mi_raws: list[bytes], sig_raws: list[bytes]
) -> VerifyResult | None:
    if malformed_header(headers):
        return _permerror("PERMERROR: malformed header field")
    mi_numbers: list[int] = []
    for raw in mi_raws:
        m_text = loose_tag_value(raw, "m")
        if m_text is None:
            return _permerror("PERMERROR: Message-Instance m= tag=m missing")
        number = _parse_positive_number(m_text)
        if number is None:
            return _permerror(f"PERMERROR: Message-Instance m={m_text} syntax error")
        mi_numbers.append(number)
    duplicate = _first_duplicate(mi_numbers)
    if duplicate is not None:
        return _permerror(
            f"PERMERROR: Message-Instance m={duplicate} is duplicated"
        )
    sig_entries: list[tuple[int, int | None]] = []
    sig_numbers: list[int] = []
    for raw in sig_raws:
        i_text = loose_tag_value(raw, "i")
        if i_text is None:
            return _permerror("PERMERROR: DKIM2-Signature i= tag=i missing")
        sequence = _parse_positive_number(i_text)
        if sequence is None:
            return _permerror(f"PERMERROR: DKIM2-Signature i={i_text} syntax error")
        sig_numbers.append(sequence)
        m_text = loose_tag_value(raw, "m")
        mi_number: int | None = None
        if m_text is not None:
            mi_number = _parse_positive_number(m_text)
            if mi_number is None:
                return _permerror(
                    f"PERMERROR: DKIM2-Signature i={sequence} syntax error"
                )
        sig_entries.append((sequence, mi_number))
    duplicate_i = _first_duplicate(sig_numbers)
    if duplicate_i is not None:
        return _permerror(
            f"PERMERROR: DKIM2-Signature i={duplicate_i} is duplicated"
        )
    mi_set = set(mi_numbers)
    sig_set = set(sig_numbers)
    if mi_set and max(mi_set) != len(mi_set):
        for number in range(1, len(mi_set) + 2):
            if number not in mi_set:
                return _permerror(
                    f"PERMERROR: Message-Instance m={number} missing"
                )
    for _sequence, mi_number in sig_entries:
        if mi_number is not None and mi_number not in mi_set:
            return _permerror(
                f"PERMERROR: Message-Instance m={mi_number} missing"
            )
    if sig_set and max(sig_set) != len(sig_set):
        for number in range(1, len(sig_set) + 2):
            if number not in sig_set:
                return _permerror(
                    f"PERMERROR: DKIM2-Signature i={number} missing"
                )
    if mi_set:
        signed_max = max(
            (mi_number for _sequence, mi_number in sig_entries if mi_number is not None),
            default=0,
        )
        if max(mi_set) > signed_max:
            return _permerror(
                f"PERMERROR: Message-Instance m={max(mi_set)} is not signed"
            )
    return None


def _check_mi_hashes(
    instance: MessageInstance, headers: list[bytes], body: bytes
) -> list[str]:
    no_group_passed = (
        f"FAIL: Message-Instance m={instance.version} no group of hashes passed"
    )
    groups: list[list[tuple[str, str | None]]] = []
    for group in instance.hash_groups:
        results: list[tuple[str, str | None]] = []
        for hash_set in group:
            classification = classify_hash_algorithm(hash_set.algorithm)
            if classification == "insecure":
                results.append(
                    (
                        "permerror",
                        f"PERMERROR: Message-Instance m={instance.version} "
                        f"algorithm {hash_set.algorithm} insecure",
                    )
                )
                continue
            if classification == "unknown":
                results.append(
                    (
                        "permerror",
                        f"PERMERROR: Message-Instance m={instance.version} "
                        f"algorithm {hash_set.algorithm} unknown",
                    )
                )
                continue
            if (
                compute_header_hash(headers, hash_set.algorithm)
                != hash_set.header_hash
            ):
                results.append(
                    (
                        "fail",
                        f"FAIL: Message-Instance m={instance.version} "
                        f"header hash {hash_set.algorithm} mismatch",
                    )
                )
                break
            if (
                compute_body_hash(body, hash_set.algorithm) != hash_set.body_hash
            ):
                results.append(
                    (
                        "fail",
                        f"FAIL: Message-Instance m={instance.version} "
                        f"body hash {hash_set.algorithm} mismatch",
                    )
                )
                break
            results.append(("pass", None))
        groups.append(results)
        if _combine([results], no_group_passed) is None:
            return []
    error = _combine(groups, no_group_passed)
    return [error] if error else []


def _loose_top_signature(sig_raws: list[bytes]) -> tuple[int, str]:
    best_i = 0
    best_domain = ""
    for raw in sig_raws:
        i_text = loose_tag_value(raw, "i")
        sequence = _parse_positive_number(i_text)
        if sequence is None or sequence < best_i:
            continue
        best_i = sequence
        d_text = loose_tag_value(raw, "d")
        best_domain = (
            normalize_domain(d_text) if d_text and valid_domain(d_text) else ""
        )
    return best_i, best_domain


def _rt_domains(signature: SignatureField) -> list[str]:
    return [
        domain
        for rt in signature.rt_paths
        if (domain := path_domain(rt)) is not None
    ]


def _chain_custody_errors(signatures: list[SignatureField]) -> list[str]:
    errors: list[str] = []
    for index, signature in enumerate(signatures):
        if index > 0:
            previous = signatures[index - 1]
            if previous.nd is not None:
                if normalize_domain(previous.nd) != signature.domain:
                    errors.append(
                        f"FAIL: DKIM2-Signature i={previous.sequence} nd= does not match"
                    )
            elif signature.nd is not None or (
                signature.mf_path is not None
                and signature.mf_path.strip() == "<>"
            ):
                rt_domains = _rt_domains(previous)
                if not any(
                    relaxed_match(rt_domain, signature.domain)
                    for rt_domain in rt_domains
                ):
                    errors.append(
                        f"FAIL: DKIM2-Signature i={signature.sequence} d= does not "
                        f"match the rt= of i={previous.sequence}"
                    )
            else:
                mf_domain = (
                    path_domain(signature.mf_path)
                    if signature.mf_path is not None
                    else None
                )
                rt_domains = _rt_domains(previous)
                if mf_domain is None or not any(
                    relaxed_match(mf_domain, rt_domain)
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
            mf_domain = path_domain(signature.mf_path)
            if mf_domain is None or not relaxed_match(mf_domain, signature.domain):
                errors.append(
                    f"FAIL: DKIM2-Signature i={signature.sequence} "
                    f"mf= and d= do not match"
                )
    return errors


def _verify_signature_item(
    signature: SignatureField,
    item: SignatureItem,
    data: bytes,
    dnsfunc: Callable[..., object],
    timeout: float,
    min_bits: int,
) -> tuple[str, str | None]:
    who = f"DKIM2-Signature i={signature.sequence}"
    classification = classify_signature_algorithm(item.algorithm)
    if classification != "ok":
        state = "insecure" if classification == "insecure" else "unknown"
        return (
            "permerror",
            f"PERMERROR: {who} selector {item.selector} algorithm {state}",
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
            "permerror",
            f"PERMERROR: {who} public key {item.selector} {exc.what}",
        )
    except DnsTimeoutError:
        return (
            "temperror",
            f"TEMPERROR: {who} public key {item.selector} could not be fetched",
        )
    except KeyError:
        return (
            "permerror",
            f"PERMERROR: {who} public key {item.selector} does not exist",
        )
    expected_key_type = SIGNATURE_ALGORITHMS[item.algorithm]
    if key_type != expected_key_type:
        return (
            "permerror",
            f"PERMERROR: {who} public key {item.selector} algorithm mismatch",
        )
    if verify_data(public_key, item.algorithm, data, item.value):
        return "pass", None
    return (
        "fail",
        f"FAIL: {who} selector {item.selector} incorrect signature",
    )


class _PolicyCache:
    def __init__(
        self,
        dnsfunc: Callable[..., object],
        timeout: float,
        source: Callable[[str], object] | None = None,
    ) -> None:
        self.dnsfunc = dnsfunc
        self.timeout = timeout
        self.source = source
        self.states: dict[str, str] = {}

    def _records(self, domain: str) -> list[bytes]:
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

    def __call__(self, domain: str) -> str:
        if domain in self.states:
            return self.states[domain]
        try:
            records = self._records(domain)
        except DnsTimeoutError:
            self.states[domain] = "temperror"
            return "temperror"
        texts = [record.decode("latin-1") for record in records]
        matching = [text for text in texts if first_tag_v(text) == "DKIM1"]
        if not matching:
            state = "open"
        elif len(matching) > 1:
            state = "multiple"
        else:
            tags = parse_key_record(matching[0])
            if tags is None:
                state = "strict"
            else:
                flags_value = tags.get("f", "")
                if flags_value == "":
                    state = "open"
                else:
                    flags = [
                        flag.strip(_WSP) for flag in flags_value.split(":")
                    ]
                    if not all(_POLICY_FLAG_RE.fullmatch(flag) for flag in flags):
                        state = "strict"
                    elif "strict" in flags:
                        state = "strict"
                    else:
                        state = "open"
        self.states[domain] = state
        return state


def _from_pair_error(
    sequence: int,
    headers: list[bytes],
    domain: str,
    policy: _PolicyCache | None,
) -> str | None:
    who = f"DKIM2-Signature i={sequence}"
    kind, from_domain = from_mailbox(headers)
    if kind == FROM_MANY:
        return f"FAIL: {who} From has more than one address"
    if kind == FROM_NONE:
        return f"FAIL: {who} matching From is not authentic"
    if kind == FROM_LITERAL:
        return f"FAIL: {who} From uses a domain literal"
    signing_domain = normalize_domain(domain)
    if relaxed_match(from_domain, signing_domain):
        return None
    if not relaxed_match(signing_domain, from_domain):
        return f"FAIL: {who} matching From is not authentic"
    if policy is None:
        return None
    state = policy(from_domain)
    if state == "temperror":
        return f"TEMPERROR: {who} policy for {from_domain} unavailable"
    if state == "multiple":
        return f"PERMERROR: {who} multiple records for {from_domain} policy"
    if state == "strict":
        return f"FAIL: {who} From {from_domain} forbids subdomain signing"
    return None


def _from_authentic_errors(
    states: dict[int, list[bytes]],
    changes_from: set[int],
    signatures: list[SignatureField],
    policy: _PolicyCache | None,
) -> list[str]:
    previous_m: int | None = None
    for signature in signatures:
        if signature.sequence == 1:
            due = True
        else:
            due = previous_m is not None and any(
                previous_m < version <= signature.mi_version
                for version in changes_from
            )
        previous_m = signature.mi_version
        if not due or signature.mi_version not in states:
            continue
        error = _from_pair_error(
            signature.sequence,
            states[signature.mi_version],
            signature.domain,
            policy,
        )
        if error:
            return [error]
    return []


def _decode_text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="surrogateescape")
    return str(value)


def _normalize_envelope(
    mail_from: str | bytes | None, rcpt_to: object
) -> tuple[str | None, list[str]]:
    mail_from_text = None if mail_from is None else _decode_text(mail_from)
    if rcpt_to is None:
        rcpt_texts: list[str] = []
    elif isinstance(rcpt_to, (str, bytes)):
        rcpt_texts = [_decode_text(rcpt_to)]
    else:
        rcpt_texts = [_decode_text(item) for item in rcpt_to]
    return mail_from_text, rcpt_texts


def _verify_parsed(
    headers: list[bytes],
    body: bytes,
    dnsfunc: Callable[..., object],
    timeout: float,
    min_bits: int,
    mail_from: str | bytes | None,
    rcpt_to: object,
    skip_timestamp_check: bool,
    now: float | int | None,
    policy_source: Callable[[str], object] | None,
) -> VerifyResult:
    mi_raws = [
        raw for raw in headers if header_name(raw) == b"message-instance"
    ]
    sig_raws = [
        raw for raw in headers if header_name(raw) == b"dkim2-signature"
    ]
    if not mi_raws and not sig_raws:
        return _none_result()
    structure_error = _check_structure(headers, mi_raws, sig_raws)
    if structure_error is not None:
        return structure_error
    mi_entries = sorted(
        (
            (_parse_positive_number(loose_tag_value(raw, "m")), raw)
            for raw in mi_raws
        ),
        key=lambda item: item[0] or 0,
    )
    parsed_mis: dict[int, MessageInstance] = {}
    content_errors: list[str] = []
    for _number, raw in mi_entries:
        instance, error = parse_message_instance(raw)
        if error:
            content_errors.append(error)
        elif instance is not None:
            parsed_mis[instance.version] = instance
    if content_errors:
        return _permerror_errors(content_errors)
    content_headers = [
        raw
        for raw in headers
        if header_name(raw) not in (b"message-instance", b"dkim2-signature")
    ]
    current_headers = list(content_headers)
    current_body = body
    states: dict[int, list[bytes]] = {}
    changes_from: set[int] = set()
    walk_errors: list[str] = []
    for version in sorted(parsed_mis, reverse=True):
        instance = parsed_mis[version]
        states[version] = list(current_headers)
        walk_errors.extend(_check_mi_hashes(instance, current_headers, current_body))
        if version == 1:
            continue
        recipes = instance.recipes
        if recipes is None:
            continue
        try:
            if recipes.headers is not None:
                if "from" in recipes.headers:
                    changes_from.add(version)
                current_headers = reconstruct_headers(
                    current_headers, recipes.headers
                )
            if recipes.body is not None:
                current_body = reconstruct_body(current_body, recipes.body)
        except InvalidRecipeJsonError:
            walk_errors.append(
                f"PERMERROR: Message-Instance m={version} contains invalid JSON"
            )
            break
    if walk_errors:
        top_i, top_domain = _loose_top_signature(sig_raws)
        return _make_result(walk_errors, top_i, top_domain)
    signature_entries = sorted(
        (
            (_parse_positive_number(loose_tag_value(raw, "i")), raw)
            for raw in sig_raws
        ),
        key=lambda item: item[0] or 0,
    )
    parsed_signatures: dict[int, SignatureField] = {}
    signature_content_errors: list[str] = []
    for _number, raw in signature_entries:
        signature, error = parse_signature_field(raw)
        if error:
            signature_content_errors.append(error)
        elif signature is not None:
            parsed_signatures[signature.sequence] = signature
    if signature_content_errors:
        return _permerror_errors(signature_content_errors)
    signatures = [parsed_signatures[key] for key in sorted(parsed_signatures)]
    if not signatures:
        return _permerror("PERMERROR: DKIM2-Signature i=1 missing")
    top_signature = signatures[-1]
    timestamp_errors: list[str] = []
    if not skip_timestamp_check:
        current_time = int(time.time()) if now is None else int(now)
        for signature in signatures:
            if signature.timestamp > current_time + MAX_FUTURE:
                timestamp_errors.append(
                    f"FAIL: DKIM2-Signature i={signature.sequence} "
                    f"signature is from the future"
                )
            if current_time > signature.timestamp + MAX_AGE:
                timestamp_errors.append(
                    f"FAIL: DKIM2-Signature i={signature.sequence} signature expired"
                )
    envelope_errors: list[str] = []
    if top_signature.nd is not None:
        envelope_errors.append(
            f"FAIL: DKIM2-Signature i={top_signature.sequence} unexpected nd= tag"
        )
    mail_from_text, rcpt_texts = _normalize_envelope(mail_from, rcpt_to)
    if mail_from_text is not None:
        if top_signature.mf_path is None or not envelope_address_equal(
            mail_from_text, top_signature.mf_path
        ):
            envelope_errors.append(
                f"FAIL: DKIM2-Signature i={top_signature.sequence} "
                f"MAIL FROM {mail_from_text} did not match"
            )
    for rcpt in rcpt_texts:
        if not any(
            envelope_address_equal(rcpt, rt) for rt in top_signature.rt_paths
        ):
            envelope_errors.append(
                f"FAIL: DKIM2-Signature i={top_signature.sequence} "
                f"RCPT TO {rcpt} did not match"
            )
    custody_errors = _chain_custody_errors(signatures)
    signature_errors: list[str] = []
    for signature in signatures:
        relevant_mi = [
            parsed_mis[version].raw
            for version in sorted(parsed_mis)
            if version <= signature.mi_version
        ]
        prior_signatures = [
            other.raw
            for other in signatures
            if other.sequence < signature.sequence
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
        group_results: list[list[tuple[str, str | None]]] = []
        passed = False
        for group in signature.groups:
            item_results: list[tuple[str, str | None]] = []
            for item in group:
                result = _verify_signature_item(
                    signature, item, data, dnsfunc, timeout, min_bits
                )
                item_results.append(result)
                if result[0] == "fail":
                    break
            if _combine([item_results], no_group_passed) is None:
                passed = True
                break
            group_results.append(item_results)
        if not passed:
            error = _combine(group_results, no_group_passed)
            if error:
                signature_errors.append(error)
    prior_errors = (
        timestamp_errors + envelope_errors + custody_errors + signature_errors
    )
    policy = (
        _PolicyCache(dnsfunc, timeout, policy_source)
        if not prior_errors
        else None
    )
    from_errors = _from_authentic_errors(
        states, changes_from, signatures, policy
    )
    errors = prior_errors + from_errors
    return _make_result(
        errors, top_signature.sequence, top_signature.domain
    )


def verify_result(
    message: bytes,
    logger: Any = None,
    dnsfunc: Callable[..., object] | None = None,
    minkey: int = MIN_RSA_BITS,
    timeout: float = 5,
    tlsrpt: bool = False,
    *,
    mail_from: str | bytes | None = None,
    rcpt_to: object = None,
    skip_timestamp_check: bool = False,
    now: float | int | None = None,
    policy_source: Callable[[str], object] | None = None,
) -> VerifyResult:
    if tlsrpt:
        raise ParameterError("DKIM2 does not support tlsrpt")
    resolver = get_txt_records if dnsfunc is None else dnsfunc
    raw = bytes(message)
    headers, body = parse_message(raw)
    min_bits = max(MIN_RSA_BITS, int(minkey)) if minkey is not None else MIN_RSA_BITS
    result = _verify_parsed(
        headers,
        body,
        resolver,
        timeout,
        min_bits,
        mail_from,
        rcpt_to,
        skip_timestamp_check,
        now,
        policy_source,
    )
    if logger is not None and hasattr(logger, "debug"):
        logger.debug("DKIM2 verification %s: %s", result.status, result.message)
    return result


def verify(
    message: bytes,
    logger: Any = None,
    dnsfunc: Callable[..., object] | None = None,
    minkey: int = MIN_RSA_BITS,
    timeout: float = 5,
    tlsrpt: bool = False,
    *,
    mail_from: str | bytes | None = None,
    rcpt_to: object = None,
    skip_timestamp_check: bool = False,
    now: float | int | None = None,
    policy_source: Callable[[str], object] | None = None,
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
            rcpt_to=rcpt_to,
            skip_timestamp_check=skip_timestamp_check,
            now=now,
            policy_source=policy_source,
        )
    except DKIMException as exc:
        if logger is not None and hasattr(logger, "debug"):
            logger.debug("DKIM2 verification failed: %s", exc)
        return False
    return result.ok


dkim_verify = verify
