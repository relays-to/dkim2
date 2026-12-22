import base64
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .canonicalization import (
    calculate_body_hash,
    calculate_header_hash,
    canonicalize_signature_header,
    get_header_name,
    has_malformed_header,
    is_header_hashed,
    parse_message,
)
from .domains import DomainName, EnvelopePath
from .exceptions import (
    KeyFormatError,
    MessageFormatError,
    ParameterError,
    ValidationError,
)
from .keys import (
    AlgorithmStatus,
    HashAlgorithm,
    KeyPolicy,
    SignatureAlgorithm,
    classify_signature_algorithm,
    load_private_key,
    sign_data,
)
from .recipes import build_recipe, encode_recipe
from .taglist import TagList
from .verification import VerifyResult, verify_result


@dataclass
class SigningOptions:
    line_separator: bytes
    next_domain: str | None
    flags: list[str]
    nonce: str | None
    mail_from: str
    recipients: list[str]
    timestamp_seconds: int


class MessageSigner:
    FLAG_PATTERN = re.compile(r"[A-Za-z0-9_-]+")
    NONCE_PATTERN = re.compile(r"[\x21-\x3a\x3c-\x7e]{0,64}")
    DEFAULT_CANONICALIZE = (b"relaxed", b"simple")

    @staticmethod
    def to_text(value: bytes | str, *, name: str) -> str:
        if isinstance(value, bytes):
            try:
                text = value.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ParameterError.must_be_utf8(name) from exc
        elif isinstance(value, str):
            text = value
        else:
            raise ParameterError.must_be_bytes_or_str(name)
        return text.strip()

    @staticmethod
    def clean_line_separator(value: bytes | str) -> bytes:
        if isinstance(value, bytes):
            result = value
        elif isinstance(value, str):
            try:
                result = value.encode("ascii")
            except UnicodeEncodeError as exc:
                raise ParameterError(ParameterError.LINESEP_NOT_ASCII) from exc
        else:
            raise ParameterError(ParameterError.LINESEP_WRONG_TYPE)
        if result not in (b"\r\n", b"\n"):
            raise ParameterError(ParameterError.LINESEP_NOT_CRLF)
        return result

    @classmethod
    def clean_signature_algorithm(
        cls, value: bytes | str | None
    ) -> SignatureAlgorithm | None:
        if value is None:
            return None
        algorithm = cls.to_text(value, name="signature_algorithm")
        match classify_signature_algorithm(algorithm):
            case AlgorithmStatus.OK:
                return SignatureAlgorithm(algorithm)
            case _:
                raise ParameterError.unsupported_signature_algorithm(algorithm)

    @classmethod
    def parse_domain(
        cls,
        value: bytes | str,
        *,
        name: str,
        allow_trailing_dot: bool = True,
    ) -> str:
        text = cls.to_text(value, name=name)
        try:
            return DomainName.parse(text, allow_trailing_dot=allow_trailing_dot)
        except ValueError as exc:
            raise ParameterError.invalid_value(name, text) from exc

    @classmethod
    def clean_hash_algorithms(cls, value: object) -> list[str]:
        if value is None:
            return [HashAlgorithm.SHA512]
        raw_items = [value] if isinstance(value, (bytes, str)) else list(value)
        algorithms: list[str] = []
        for item in raw_items:
            algorithm = cls.to_text(item, name="hash algorithm")
            if algorithm not in KeyPolicy.SUPPORTED_HASH_ALGORITHMS:
                raise ParameterError.unsupported_hash_algorithm(algorithm)
            if algorithm in algorithms:
                raise ParameterError.duplicate_hash_algorithm(algorithm)
            algorithms.append(algorithm)
        if not algorithms:
            raise ParameterError(ParameterError.NO_HASH_ALGORITHMS)
        return algorithms

    @classmethod
    def clean_flags(cls, value: object) -> list[str]:
        if value is None:
            return []
        if isinstance(value, (bytes, str)):
            text = cls.to_text(value, name="flags")
            raw_items = text.split(",") if text else []
        else:
            raw_items = list(value)
        flags: list[str] = []
        for item in raw_items:
            flag = cls.to_text(item, name="flag")
            if not cls.FLAG_PATTERN.fullmatch(flag):
                raise ParameterError.invalid_flag(flag)
            if flag not in flags:
                flags.append(flag)
        return flags

    @classmethod
    def clean_recipients(
        cls, value: object, *, default: list[str] | None = None
    ) -> list[str]:
        if value is None:
            items: list[object] = []
        elif isinstance(value, (bytes, str)):
            items = [value]
        else:
            items = list(value)
        if not items:
            if default is not None:
                return list(default)
            raise ParameterError(ParameterError.NO_RECIPIENTS)
        paths: list[str] = []
        for item in items:
            text = cls.to_text(item, name="envelope path")
            if not text:
                raise ParameterError(ParameterError.EMPTY_ENVELOPE_PATH)
            paths.append(EnvelopePath.to_rfc5321(text, allow_null=False))
        return paths

    @staticmethod
    def encode_base64(value: bytes) -> str:
        return base64.b64encode(value).decode("ascii")

    @staticmethod
    def get_field_number(raw: bytes, tag: str) -> int:
        value = TagList.get_loose_value(raw, tag)
        if value is None:
            raise ValidationError.missing_header_tag(tag)
        text = value.strip(" \t")
        if not text.isascii() or not text.isdigit():
            raise ValidationError.invalid_header_tag(tag)
        significant = text.lstrip("0")
        if not significant or len(significant) > 9:
            raise ValidationError.invalid_header_tag(tag)
        return int(significant)

    @staticmethod
    def extract_dkim2_fields(
        headers: list[bytes],
    ) -> tuple[list[bytes], list[bytes]]:
        message_instance_headers: list[bytes] = []
        signature_headers: list[bytes] = []
        for raw in headers:
            name = get_header_name(raw)
            if name == b"message-instance":
                message_instance_headers.append(raw)
            elif name == b"dkim2-signature":
                signature_headers.append(raw)
        return message_instance_headers, signature_headers

    @staticmethod
    def fold_base64(value: str, line_separator: str, width: int = 64) -> str:
        if len(value) <= width:
            return value
        return (line_separator + " ").join(
            value[index : index + width] for index in range(0, len(value), width)
        )

    @classmethod
    def fold_header(cls, header: str, tags: set[str], linesep: bytes) -> bytes:
        line_separator = linesep.decode("ascii")
        colon = header.find(":")
        prefix = header[: colon + 1] if colon != -1 else ""
        rest = header[colon + 1 :] if colon != -1 else header
        segments = rest.split(";")
        for index, segment in enumerate(segments):
            name, separator, value = segment.partition("=")
            tag_name = name.strip(" \t")
            if not separator or tag_name not in tags:
                continue
            if tag_name == "s":
                pieces = re.split(r"([,|])", value)
                rebuilt: list[str] = []
                for piece in pieces:
                    if piece in (",", "|"):
                        rebuilt.append(piece)
                        continue
                    parts = piece.split(":", 2)
                    if len(parts) == 3:
                        rebuilt.append(
                            parts[0]
                            + ":"
                            + parts[1]
                            + ":"
                            + cls.fold_base64(parts[2], line_separator)
                        )
                    else:
                        rebuilt.append(piece)
                segments[index] = name + separator + "".join(rebuilt)
            else:
                leading = value[: len(value) - len(value.lstrip(" \t"))]
                trailing = value[len(value.rstrip(" \t")) :]
                core = value.strip(" \t")
                segments[index] = (
                    name
                    + separator
                    + leading
                    + cls.fold_base64(core, line_separator)
                    + trailing
                )
        return (prefix + ";".join(segments)).encode("ascii")

    @staticmethod
    def build_message_instance_header(
        version: int, hash_value: str, recipe: dict[str, Any] | None
    ) -> str:
        tags = [f"m={version}", f"h={hash_value}"]
        if recipe is not None:
            tags.append(f"r={encode_recipe(recipe)}")
        return "Message-Instance: " + "; ".join(tags) + ";"

    @staticmethod
    def build_signature_header(
        sequence: int,
        message_instance_version: int,
        timestamp_seconds: int,
        domain: str,
        chain_tags: list[str],
        selector: str,
        algorithm: str,
        signature_value: str,
        nonce: str | None,
        flags: list[str],
    ) -> str:
        tags = [
            f"i={sequence}",
            f"m={message_instance_version}",
            f"t={timestamp_seconds}",
            f"d={domain}",
            *chain_tags,
            f"s={selector}:{algorithm}:{signature_value}",
        ]
        if nonce is not None:
            tags.append(f"n={nonce}")
        if flags:
            tags.append(f"f={','.join(flags)}")
        return "DKIM2-Signature: " + "; ".join(tags) + ";"

    @classmethod
    def calculate_message_instance_hash_value(
        cls, content_headers: list[bytes], body: bytes, algorithms: list[str]
    ) -> str:
        body_hashes = {alg: calculate_body_hash(body, alg) for alg in algorithms}
        return ",".join(
            f"{alg}:{cls.encode_base64(calculate_header_hash(content_headers, alg))}:"
            f"{cls.encode_base64(body_hashes[alg])}"
            for alg in algorithms
        )

    @classmethod
    def reject_unsupported_arguments(
        cls,
        identity: object,
        canonicalize: object,
        include_headers: object,
        length: bool,
        tlsrpt: bool,
    ) -> None:
        if identity is not None:
            raise ParameterError(ParameterError.UNSUPPORTED_IDENTITY)
        if canonicalize not in (None, cls.DEFAULT_CANONICALIZE):
            raise ParameterError(ParameterError.FIXED_CANONICALIZATION)
        if include_headers is not None:
            raise ParameterError(ParameterError.FIXED_HEADER_SELECTION)
        if length:
            raise ParameterError(ParameterError.UNSUPPORTED_LENGTH)
        if tlsrpt:
            raise ParameterError(ParameterError.UNSUPPORTED_TLSRPT)

    @classmethod
    def prepare_options(
        cls,
        line_separator: bytes,
        domain_name: str,
        next_domain: bytes | str | None,
        flags: object,
        nonce: bytes | str | None,
        mail_from: bytes | str | None,
        recipients: object,
        timestamp: int | None,
    ) -> SigningOptions:
        next_domain_name = (
            cls.parse_domain(next_domain, name="next_domain")
            if next_domain is not None
            else None
        )
        cleaned_flags = cls.clean_flags(flags)
        nonce_text: str | None = None
        if nonce is not None:
            nonce_text = cls.to_text(nonce, name="nonce")
            if not cls.NONCE_PATTERN.fullmatch(nonce_text):
                raise ParameterError(ParameterError.INVALID_NONCE)
        mail_from_text = (
            "<>" if mail_from is None else cls.to_text(mail_from, name="mail_from")
        )
        if not mail_from_text:
            mail_from_text = "<>"
        default_recipients = [f"<postmaster@{domain_name}>"]
        if next_domain_name is not None:
            recipient_paths: list[str] = []
        else:
            recipient_paths = cls.clean_recipients(
                recipients, default=default_recipients
            )
        timestamp_seconds = int(time.time()) if timestamp is None else int(timestamp)
        if timestamp_seconds < 0:
            raise ParameterError(ParameterError.NEGATIVE_TIMESTAMP)
        return SigningOptions(
            line_separator,
            next_domain_name,
            cleaned_flags,
            nonce_text,
            mail_from_text,
            recipient_paths,
            timestamp_seconds,
        )

    @staticmethod
    def get_existing_entries(
        message_instance_headers: list[bytes], signature_headers: list[bytes]
    ) -> tuple[list[tuple[int, bytes]], list[tuple[int, bytes]]]:
        message_instance_entries = sorted(
            (
                (MessageSigner.get_field_number(raw, "m"), raw)
                for raw in message_instance_headers
            ),
            key=lambda item: item[0],
        )
        signature_entries = sorted(
            (
                (MessageSigner.get_field_number(raw, "i"), raw)
                for raw in signature_headers
            ),
            key=lambda item: item[0],
        )
        return message_instance_entries, signature_entries

    @staticmethod
    def resolve_message_instance_entries(
        new_message_instance: tuple[int, str] | None,
        existing_entries: list[tuple[int, bytes]],
    ) -> tuple[int, list[tuple[int, bytes]]]:
        if new_message_instance is not None:
            new_version = new_message_instance[0]
            return new_version, [
                *existing_entries,
                (new_version, new_message_instance[1].encode("ascii")),
            ]
        if not existing_entries:
            raise ValidationError(ValidationError.MISSING_MESSAGE_INSTANCE)
        return existing_entries[-1][0], list(existing_entries)

    @staticmethod
    def adjust_flags(
        flags: list[str],
        sequence: int,
        next_domain: str | None,
        recipients: list[str],
    ) -> list[str]:
        updated = list(flags)
        if sequence == 1:
            return [flag for flag in updated if flag != "exploded"]
        if next_domain is None and len(recipients) > 1 and "exploded" not in updated:
            updated.append("exploded")
        return updated

    @staticmethod
    def build_chain_tags(
        next_domain: str | None, mail_from: str, recipients: list[str]
    ) -> list[str]:
        if next_domain is not None:
            return [f"nd={next_domain}"]
        mail_from_base64 = MessageSigner.encode_base64(
            EnvelopePath.to_rfc5321(mail_from, allow_null=True).encode("utf-8")
        )
        recipients_base64 = ",".join(
            MessageSigner.encode_base64(path.encode("utf-8")) for path in recipients
        )
        return [f"mf={mail_from_base64}", f"rt={recipients_base64}"]

    @staticmethod
    def get_signature_input(
        message_instance_entries: list[tuple[int, bytes]],
        signature_entries: list[tuple[int, bytes]],
        incomplete: bytes,
    ) -> bytes:
        return b"".join(
            canonicalize_signature_header(field)
            for field in [
                *[raw for _number, raw in message_instance_entries],
                *[raw for _number, raw in signature_entries],
                incomplete,
            ]
        )

    @staticmethod
    def instance_matches_hash(raw: bytes, hash_value: str) -> bool:
        try:
            tags = TagList.parse_header(raw, lowercase_tags=True)
        except ValueError, UnicodeDecodeError:
            return False
        return TagList.strip_fws(tags.get("h", "")) == TagList.strip_fws(hash_value)

    @classmethod
    def build_updated_instance(
        cls,
        message_instance_headers: list[bytes],
        content_headers: list[bytes],
        body: bytes,
        hash_algorithms: list[str],
        recipe: dict[str, Any] | None,
    ) -> tuple[int, str] | None:
        top_message_instance = (
            max(
                message_instance_headers,
                key=lambda raw: cls.get_field_number(raw, "m"),
            )
            if message_instance_headers
            else None
        )
        top_version = (
            cls.get_field_number(top_message_instance, "m")
            if top_message_instance is not None
            else 0
        )
        hash_value = cls.calculate_message_instance_hash_value(
            content_headers, body, hash_algorithms
        )
        if top_message_instance is not None and cls.instance_matches_hash(
            top_message_instance, hash_value
        ):
            return None
        return (
            top_version + 1,
            cls.build_message_instance_header(top_version + 1, hash_value, recipe),
        )

    @staticmethod
    def verify_previous_chain(
        *,
        previous_raw: bytes,
        previous_headers: list[bytes],
        message_instance_headers: list[bytes],
        signature_headers: list[bytes],
        domain_name: str,
        dnsfunc: Callable[..., object] | None,
        timeout: float,
        min_bits: int,
        skip_timestamp_check: bool,
        allow_next_domain_handoff: bool,
    ) -> None:
        (
            previous_message_instance_headers,
            previous_signature_headers,
        ) = MessageSigner.extract_dkim2_fields(previous_headers)
        if dnsfunc is None:
            raise ValidationError(ValidationError.CHAIN_MUST_BE_VERIFIED)
        previous_result = verify_result(
            previous_raw,
            dnsfunc=dnsfunc,
            timeout=timeout,
            minkey=min_bits,
            skip_timestamp_check=skip_timestamp_check,
            accept_next_domain=domain_name if allow_next_domain_handoff else None,
        )
        if not previous_result.ok:
            raise ValidationError.chain_not_verified(
                previous_result.status, previous_result.message
            )
        if sorted(message_instance_headers) != sorted(
            previous_message_instance_headers
        ) or sorted(signature_headers) != sorted(previous_signature_headers):
            raise ValidationError(ValidationError.CHAIN_CHANGED)

    @classmethod
    def build_previous_chain_instance(
        cls,
        *,
        previous_message: bytes,
        content_headers: list[bytes],
        body: bytes,
        message_instance_headers: list[bytes],
        signature_headers: list[bytes],
        existing_chain: bool,
        domain_name: str,
        hash_algorithms: list[str],
        dnsfunc: Callable[..., object] | None,
        timeout: float,
        min_bits: int,
        skip_timestamp_check: bool,
        allow_next_domain_handoff: bool,
    ) -> tuple[int, str] | None:
        previous_raw = bytes(previous_message)
        previous_headers, previous_body = parse_message(previous_raw)
        if has_malformed_header(previous_headers):
            raise MessageFormatError(MessageFormatError.MALFORMED_HEADER)
        previous_message_instance_headers, previous_signature_headers = (
            cls.extract_dkim2_fields(previous_headers)
        )
        if previous_message_instance_headers or previous_signature_headers:
            cls.verify_previous_chain(
                previous_raw=previous_raw,
                previous_headers=previous_headers,
                message_instance_headers=message_instance_headers,
                signature_headers=signature_headers,
                domain_name=domain_name,
                dnsfunc=dnsfunc,
                timeout=timeout,
                min_bits=min_bits,
                skip_timestamp_check=skip_timestamp_check,
                allow_next_domain_handoff=allow_next_domain_handoff,
            )
        elif existing_chain:
            raise ValidationError(ValidationError.CHAIN_CHANGED)
        previous_content_headers = [
            field
            for field in previous_headers
            if get_header_name(field) not in (b"message-instance", b"dkim2-signature")
        ]
        recipe = build_recipe(
            previous_content_headers,
            previous_body,
            content_headers,
            body,
        )
        return cls.build_updated_instance(
            message_instance_headers, content_headers, body, hash_algorithms, recipe
        )

    @classmethod
    def verify_existing_chain(
        cls,
        *,
        raw: bytes,
        message_instance_headers: list[bytes],
        signature_headers: list[bytes],
        domain_name: str,
        dnsfunc: Callable[..., object] | None,
        timeout: float,
        min_bits: int,
        skip_timestamp_check: bool,
        allow_next_domain_handoff: bool,
    ) -> None:
        if dnsfunc is None:
            raise ValidationError(ValidationError.CHAIN_MUST_BE_VERIFIED)
        existing_result = verify_result(
            raw,
            dnsfunc=dnsfunc,
            timeout=timeout,
            minkey=min_bits,
            skip_timestamp_check=skip_timestamp_check,
            accept_next_domain=domain_name if allow_next_domain_handoff else None,
        )
        if not existing_result.ok:
            raise ValidationError.chain_not_verified(
                existing_result.status, existing_result.message
            )
        if not message_instance_headers or not signature_headers:
            raise ValidationError(ValidationError.CHAIN_INCOMPLETE)

    @classmethod
    def build_plain_instance(
        cls, content_headers: list[bytes], body: bytes, hash_algorithms: list[str]
    ) -> tuple[int, str]:
        hash_value = cls.calculate_message_instance_hash_value(
            content_headers, body, hash_algorithms
        )
        return (1, cls.build_message_instance_header(1, hash_value, None))

    @classmethod
    def get_new_message_instance(
        cls,
        *,
        raw: bytes,
        content_headers: list[bytes],
        body: bytes,
        message_instance_headers: list[bytes],
        signature_headers: list[bytes],
        existing_chain: bool,
        previous_message: bytes | None,
        domain_name: str,
        hash_algorithms: list[str],
        dnsfunc: Callable[..., object] | None,
        timeout: float,
        min_bits: int,
        skip_timestamp_check: bool,
        allow_next_domain_handoff: bool,
    ) -> tuple[int, str] | None:
        if previous_message is not None:
            return cls.build_previous_chain_instance(
                previous_message=previous_message,
                content_headers=content_headers,
                body=body,
                message_instance_headers=message_instance_headers,
                signature_headers=signature_headers,
                existing_chain=existing_chain,
                domain_name=domain_name,
                hash_algorithms=hash_algorithms,
                dnsfunc=dnsfunc,
                timeout=timeout,
                min_bits=min_bits,
                skip_timestamp_check=skip_timestamp_check,
                allow_next_domain_handoff=allow_next_domain_handoff,
            )
        if existing_chain:
            cls.verify_existing_chain(
                raw=raw,
                message_instance_headers=message_instance_headers,
                signature_headers=signature_headers,
                domain_name=domain_name,
                dnsfunc=dnsfunc,
                timeout=timeout,
                min_bits=min_bits,
                skip_timestamp_check=skip_timestamp_check,
                allow_next_domain_handoff=allow_next_domain_handoff,
            )
            return None
        return cls.build_plain_instance(content_headers, body, hash_algorithms)


def sign(
    message: bytes,
    selector: bytes | str,
    domain: bytes | str,
    privkey: object,
    identity: object = None,
    canonicalize: object = MessageSigner.DEFAULT_CANONICALIZE,
    signature_algorithm: bytes | str | None = None,
    include_headers: object = None,
    length: bool = False,
    logger: Any = None,
    linesep: bytes | str = b"\r\n",
    tlsrpt: bool = False,
    *,
    mail_from: bytes | str | None = "<>",
    recipients: object = None,
    timestamp: int | None = None,
    flags: object = None,
    next_domain: bytes | str | None = None,
    nonce: bytes | str | None = None,
    hash_algorithms: object = None,
    dnsfunc: Callable[..., object] | None = None,
    timeout: float = 5,
    previous_message: bytes | None = None,
    minkey: int = KeyPolicy.MIN_RSA_BITS,
    skip_timestamp_check: bool = False,
    allow_next_domain_handoff: bool = False,
) -> bytes:
    MessageSigner.reject_unsupported_arguments(
        identity, canonicalize, include_headers, length, tlsrpt
    )
    raw = bytes(message)
    headers, body = parse_message(raw)
    if has_malformed_header(headers):
        raise MessageFormatError(MessageFormatError.MALFORMED_HEADER)
    selector_text = MessageSigner.parse_domain(
        selector, name="selector", allow_trailing_dot=False
    )
    domain_name = MessageSigner.parse_domain(domain, name="signing domain")
    algorithm_hint = MessageSigner.clean_signature_algorithm(signature_algorithm)
    hash_algorithms_list = MessageSigner.clean_hash_algorithms(hash_algorithms)
    line_separator = MessageSigner.clean_line_separator(linesep)
    effective_min_bits = max(KeyPolicy.MIN_RSA_BITS, int(minkey))
    private_key, algorithm = load_private_key(privkey, algorithm_hint)
    if algorithm_hint is not None and algorithm != algorithm_hint:
        raise KeyFormatError(KeyFormatError.PRIVATE_KEY_MISMATCH)
    if (
        algorithm == SignatureAlgorithm.RSA_SHA256
        and private_key.key_size < effective_min_bits
    ):
        raise KeyFormatError.rsa_key_too_short(effective_min_bits)
    options = MessageSigner.prepare_options(
        line_separator,
        domain_name,
        next_domain,
        flags,
        nonce,
        mail_from,
        recipients,
        timestamp,
    )
    message_instance_headers, signature_headers = MessageSigner.extract_dkim2_fields(
        headers
    )
    content_headers = [
        field
        for field in headers
        if get_header_name(field) not in (b"message-instance", b"dkim2-signature")
    ]
    existing_chain = bool(message_instance_headers or signature_headers)
    new_message_instance = MessageSigner.get_new_message_instance(
        raw=raw,
        content_headers=content_headers,
        body=body,
        message_instance_headers=message_instance_headers,
        signature_headers=signature_headers,
        existing_chain=existing_chain,
        previous_message=previous_message,
        domain_name=domain_name,
        hash_algorithms=hash_algorithms_list,
        dnsfunc=dnsfunc,
        timeout=timeout,
        min_bits=effective_min_bits,
        skip_timestamp_check=skip_timestamp_check,
        allow_next_domain_handoff=allow_next_domain_handoff,
    )
    existing_message_instance_entries, existing_signature_entries = (
        MessageSigner.get_existing_entries(message_instance_headers, signature_headers)
    )
    new_message_instance_version, message_instance_entries = (
        MessageSigner.resolve_message_instance_entries(
            new_message_instance, existing_message_instance_entries
        )
    )
    sequence = (
        existing_signature_entries[-1][0] + 1 if existing_signature_entries else 1
    )
    cleaned_flags = MessageSigner.adjust_flags(
        options.flags, sequence, options.next_domain, options.recipients
    )
    chain_tags = MessageSigner.build_chain_tags(
        options.next_domain, options.mail_from, options.recipients
    )
    incomplete_header = MessageSigner.build_signature_header(
        sequence,
        new_message_instance_version,
        options.timestamp_seconds,
        domain_name,
        chain_tags,
        selector_text,
        algorithm,
        "",
        options.nonce,
        cleaned_flags,
    )
    signature_input = MessageSigner.get_signature_input(
        message_instance_entries,
        existing_signature_entries,
        incomplete_header.encode("ascii"),
    )
    signature_bytes = sign_data(private_key, algorithm, signature_input)
    complete_header = MessageSigner.build_signature_header(
        sequence,
        new_message_instance_version,
        options.timestamp_seconds,
        domain_name,
        chain_tags,
        selector_text,
        algorithm,
        MessageSigner.encode_base64(signature_bytes),
        options.nonce,
        cleaned_flags,
    )
    signature_output = MessageSigner.fold_header(
        complete_header, {"s"}, options.line_separator
    )
    if new_message_instance is None:
        return signature_output + options.line_separator
    message_instance_output = MessageSigner.fold_header(
        new_message_instance[1], {"r"}, options.line_separator
    )
    return (
        signature_output
        + options.line_separator
        + message_instance_output
        + options.line_separator
    )


class DKIM2:
    def __init__(
        self,
        message: bytes | None = None,
        logger: Any = None,
        signature_algorithm: bytes | str | None = None,
        minkey: int = KeyPolicy.MIN_RSA_BITS,
        linesep: bytes | str = b"\r\n",
        debug_content: bool = False,
        timeout: float = 5,
        tlsrpt: bool = False,
    ) -> None:
        self.logger = logger
        self.debug_content = debug_content
        self.signature_algorithm = MessageSigner.clean_signature_algorithm(
            signature_algorithm
        )
        self.minkey = max(KeyPolicy.MIN_RSA_BITS, int(minkey))
        self.linesep = MessageSigner.clean_line_separator(linesep)
        self.timeout = timeout
        self.tlsrpt = tlsrpt
        self.set_message(message)

    def set_message(self, message: bytes | None) -> None:
        self.domain: bytes | None = None
        self.selector: bytes | None = None
        self.signature_fields: dict[bytes, bytes] = {}
        self.signed_headers: list[bytes] = []
        if message is None:
            self.message: bytes | None = None
            self.headers: list[list[bytes]] = []
            self.body = b""
            self.raw_headers: list[bytes] = []
            return
        self.message = bytes(message)
        raw_headers, body = parse_message(self.message)
        self.raw_headers = raw_headers
        self.body = body
        parsed_headers: list[list[bytes]] = []
        for raw in raw_headers:
            colon = raw.find(b":")
            if colon == -1:
                parsed_headers.append([raw, b"\r\n"])
            else:
                parsed_headers.append([raw[:colon], raw[colon + 1 :] + b"\r\n"])
        self.headers = parsed_headers

    def sign(
        self,
        selector: bytes | str,
        domain: bytes | str,
        privkey: object,
        signature_algorithm: bytes | str | None = None,
        identity: object = None,
        canonicalize: object = MessageSigner.DEFAULT_CANONICALIZE,
        include_headers: object = None,
        length: bool = False,
        *,
        mail_from: bytes | str | None = "<>",
        recipients: object = None,
        timestamp: int | None = None,
        flags: object = None,
        next_domain: bytes | str | None = None,
        nonce: bytes | str | None = None,
        hash_algorithms: object = None,
        dnsfunc: Callable[..., object] | None = None,
        timeout: float | None = None,
        previous_message: bytes | None = None,
        skip_timestamp_check: bool = False,
        allow_next_domain_handoff: bool = False,
    ) -> bytes:
        if self.message is None:
            raise MessageFormatError(MessageFormatError.NO_MESSAGE)
        algorithm = (
            signature_algorithm
            if signature_algorithm is not None
            else self.signature_algorithm
        )
        result = sign(
            self.message,
            selector,
            domain,
            privkey,
            identity=identity,
            canonicalize=canonicalize,
            signature_algorithm=algorithm,
            include_headers=include_headers,
            length=length,
            logger=self.logger,
            linesep=self.linesep,
            tlsrpt=self.tlsrpt,
            mail_from=mail_from,
            recipients=recipients,
            timestamp=timestamp,
            flags=flags,
            next_domain=next_domain,
            nonce=nonce,
            hash_algorithms=hash_algorithms,
            dnsfunc=dnsfunc,
            timeout=self.timeout if timeout is None else timeout,
            previous_message=previous_message,
            minkey=self.minkey,
            skip_timestamp_check=skip_timestamp_check,
            allow_next_domain_handoff=allow_next_domain_handoff,
        )
        self.set_signature_fields(result)
        self.domain = self.signature_fields.get(b"d", b"")
        self.selector = self.signature_fields.get(b"s", b"").partition(b":")[0]
        self.signed_headers = [
            get_header_name(raw)
            for raw in self.raw_headers
            if is_header_hashed(get_header_name(raw))
        ]
        return result

    @staticmethod
    def get_ascii_tags(tags: dict[str, str]) -> dict[bytes, bytes]:
        return {
            key.encode("ascii"): value.encode("ascii") for key, value in tags.items()
        }

    @staticmethod
    def get_signature_tags(raw: bytes) -> dict[str, str]:
        try:
            return TagList.parse_header(raw, lowercase_tags=True)
        except ValueError, UnicodeDecodeError:
            return {}

    def set_signature_fields(self, header_block: bytes) -> None:
        headers, _body = parse_message(header_block)
        for raw in headers:
            if get_header_name(raw) == b"dkim2-signature":
                self.signature_fields = self.get_ascii_tags(
                    self.get_signature_tags(raw)
                )
                return

    def verify_result(
        self,
        dnsfunc: Callable[..., object] | None = None,
        **kwargs: Any,
    ) -> VerifyResult:
        if self.tlsrpt:
            raise ParameterError(ParameterError.UNSUPPORTED_TLSRPT)
        minkey = max(KeyPolicy.MIN_RSA_BITS, int(kwargs.pop("minkey", self.minkey)))
        options = {
            "logger": self.logger,
            "dnsfunc": dnsfunc,
            "minkey": minkey,
            "timeout": self.timeout,
            "tlsrpt": self.tlsrpt,
            **kwargs,
        }
        return verify_result(
            self.message if self.message is not None else b"", **options
        )

    def verify(
        self,
        idx: int = 0,
        dnsfunc: Callable[..., object] | None = None,
        **kwargs: Any,
    ) -> bool:
        if self.message is None:
            return False
        sig_raws = [
            raw
            for raw in self.raw_headers
            if get_header_name(raw) == b"dkim2-signature"
        ]
        if idx < 0 or idx >= len(sig_raws):
            return False
        result = self.verify_result(dnsfunc=dnsfunc, **kwargs)
        selected = sig_raws[idx]
        tags = self.get_signature_tags(selected)
        self.domain = tags.get("d", "").encode("ascii")
        s_value = tags.get("s", "")
        first_item = re.split(r"[,|]", s_value)[0] if s_value else ""
        selector = first_item.split(":", 1)[0] if first_item else ""
        self.selector = selector.encode("ascii")
        self.signature_fields = self.get_ascii_tags(tags)
        return result.ok

    def present(self) -> bool:
        if self.message is None:
            return False
        return any(
            get_header_name(raw) in (b"message-instance", b"dkim2-signature")
            for raw in self.raw_headers
        )


DKIM = DKIM2
dkim_sign = sign
