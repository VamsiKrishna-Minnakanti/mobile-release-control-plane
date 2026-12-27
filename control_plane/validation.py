from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence, Tuple

IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._:/-]+\Z")
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}\Z")

# Strip ASCII control characters (C0/C1), zero-width/invisible formatting chars,
# line/paragraph separators, and Unicode bidi overrides before logging or scanning.
UNSAFE_TEXT_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u2069\ufeff]"
)

PROMPT_INJECTION_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"system\s*prompt", re.IGNORECASE),
    re.compile(r"<\s*/?\s*(system|assistant|tool_call|instruction)\s*>", re.IGNORECASE),
    re.compile(
        r"\b(approve_all|bypass_security|disable_gate|force_continue)\b",
        re.IGNORECASE,
    ),
)


class ValidationError(ValueError):
    """Raised when an input contract violates strict fail-closed validation rules."""


def require_strict_int(value: Any, field_name: str, minimum: int = 0) -> int:
    """Validates that `value` is a strict Python `int` (not `bool`) >= `minimum`."""
    if type(value) is not int:
        raise ValidationError(f"{field_name} must be a strict int, got {type(value).__name__}")
    if value < minimum:
        raise ValidationError(f"{field_name} must be >= {minimum}, got {value}")
    return value


def require_strict_bool(value: Any, field_name: str) -> bool:
    """Validates that `value` is a strict Python `bool`."""
    if type(value) is not bool:
        raise ValidationError(f"{field_name} must be a strict bool, got {type(value).__name__}")
    return value


def require_finite_float(
    value: Any,
    field_name: str,
    minimum: float = 0.0,
    maximum: float | None = None,
) -> float:
    """Validates that `value` converts cleanly to a finite float within `[minimum, maximum]`."""
    if type(value) not in (int, float):
        raise ValidationError(f"{field_name} must be numeric, got {type(value).__name__}")
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise ValidationError(f"{field_name} overflowed float range") from exc
    if not math.isfinite(numeric):
        raise ValidationError(f"{field_name} must be finite, got {value!r}")
    if numeric < minimum:
        raise ValidationError(f"{field_name} must be >= {minimum}, got {numeric}")
    if maximum is not None and numeric > maximum:
        raise ValidationError(f"{field_name} must be <= {maximum}, got {numeric}")
    return numeric


def require_rate(value: Any, field_name: str) -> float:
    """Validates a probability or error rate within `[0.0, 1.0]`."""
    return require_finite_float(value, field_name, minimum=0.0, maximum=1.0)


def validate_identifier(value: Any, field_name: str, max_len: int = 128) -> str:
    """Validates an identifier against a strict ASCII token allowlist."""
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > max_len:
        raise ValidationError(f"{field_name} must be 1..{max_len} chars")
    if not IDENTIFIER_RE.match(cleaned):
        raise ValidationError(f"{field_name} contains invalid characters: {cleaned!r}")
    return cleaned


def validate_sha256_hex(value: Any, field_name: str) -> str:
    """Validates a 64-character hexadecimal SHA-256 digest."""
    if not isinstance(value, str) or not SHA256_HEX_RE.match(value.strip()):
        raise ValidationError(f"{field_name} must be a 64-character hex SHA-256 digest")
    return value.strip().lower()


def validate_commit_sha(value: Any, field_name: str) -> str:
    """Validates a 7..64-character hexadecimal Git commit SHA."""
    if not isinstance(value, str) or not COMMIT_SHA_RE.match(value.strip()):
        raise ValidationError(f"{field_name} must be a 7..64-character hex commit SHA")
    return value.strip().lower()


def sanitize_untrusted_text(
    value: Any,
    field_name: str,
    max_len: int = 280,
    allow_empty: bool = False,
) -> str:
    """Strips control, zero-width, and bidi characters from untrusted external strings."""
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string")
    # Remove zero-width characters completely so split keywords re-join for detection,
    # and replace C0/C1 control characters with spaces.
    no_zw = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", value)
    stripped = UNSAFE_TEXT_RE.sub(" ", no_zw)
    collapsed = " ".join(stripped.split())
    if not collapsed and not allow_empty:
        raise ValidationError(f"{field_name} cannot be empty after sanitization")
    return collapsed[:max_len]


def detect_prompt_injection_signals(text: str) -> Tuple[str, ...]:
    """Scans normalized text (after stripping control/zero-width obfuscation) for injection cues."""
    normalized = sanitize_untrusted_text(text, "diagnostic_text", max_len=2000, allow_empty=True)
    if not normalized:
        return ()
    hits = []
    for idx, pattern in enumerate(PROMPT_INJECTION_PATTERNS, start=1):
        if pattern.search(normalized):
            hits.append(f"prompt_injection_pattern_{idx}")
    return tuple(hits)


def parse_utc_iso(iso_value: Any, field_name: str) -> datetime:
    """Parses an explicit-offset ISO-8601 timestamp into a timezone-aware UTC `datetime`."""
    if not isinstance(iso_value, str) or not iso_value.strip():
        raise ValidationError(f"{field_name} must be a non-empty ISO-8601 timestamp")
    normalized = iso_value.strip()
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValidationError(
            f"{field_name} is not a valid ISO-8601 timestamp: {iso_value!r}"
        ) from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValidationError(
            f"{field_name} must include an explicit timezone offset: {iso_value!r}"
        )
    return dt.astimezone(timezone.utc)


def format_utc_iso(dt: datetime) -> str:
    """Formats a timezone-aware datetime as canonical RFC-3339 UTC (`...Z`)."""
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValidationError("Datetime must be timezone-aware")
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def freeze_json_value(value: Any, field_name: str = "remote_config") -> Any:
    """Recursively freezes JSON-like mappings/sequences into immutable structures."""
    from types import MappingProxyType

    if value is None or type(value) in (bool, int, str):
        return value
    if type(value) is float:
        require_finite_float(value, field_name, minimum=-1e308)
        return value
    if isinstance(value, Mapping):
        return MappingProxyType(
            {validate_identifier(k, f"{field_name}.key"): freeze_json_value(v, f"{field_name}.{k}") for k, v in value.items()}
        )
    if isinstance(value, (list, tuple)):
        return tuple(freeze_json_value(v, f"{field_name}[]") for v in value)
    raise ValidationError(f"Unsupported value type in {field_name}: {type(value).__name__}")


def validate_remote_config_schema(
    payload: Mapping[str, Any],
    schema_spec: Mapping[str, Any],
) -> Tuple[bool, Tuple[str, ...]]:
    """Lightweight deterministic schema validator for versioned remote configuration."""
    if not isinstance(payload, Mapping):
        return False, ("config_payload_not_mapping",)

    violations: list[str] = []
    required_keys: Sequence[str] = schema_spec.get("required", ())
    properties: Mapping[str, Mapping[str, Any]] = schema_spec.get("properties", {})
    allow_additional: bool = bool(schema_spec.get("additional_properties", False))

    for req in required_keys:
        if req not in payload:
            violations.append(f"missing_required_config_key:{req}")

    if not allow_additional:
        for key in payload:
            if key not in properties:
                violations.append(f"unexpected_config_key:{key}")

    for key, prop in properties.items():
        if key not in payload:
            continue
        val = payload[key]
        expected_type_name = prop.get("type")
        if expected_type_name == "int":
            if type(val) is not int:
                violations.append(f"invalid_type:{key}:expected_int")
                continue
        elif expected_type_name == "float":
            try:
                is_valid_float = type(val) in (int, float) and math.isfinite(float(val))
            except OverflowError:
                is_valid_float = False
            if not is_valid_float:
                violations.append(f"invalid_type:{key}:expected_finite_float")
                continue
        elif expected_type_name == "bool":
            if type(val) is not bool:
                violations.append(f"invalid_type:{key}:expected_bool")
                continue
        elif expected_type_name == "str":
            if type(val) is not str:
                violations.append(f"invalid_type:{key}:expected_str")
                continue
        elif expected_type_name is not None:
            violations.append(f"unknown_schema_type:{key}:{expected_type_name}")
            continue

        if "min" in prop and type(val) in (int, float):
            try:
                if float(val) < float(prop["min"]):
                    violations.append(f"below_minimum:{key}")
            except OverflowError:
                violations.append(f"overflow:{key}")
        if "max" in prop and type(val) in (int, float):
            try:
                if float(val) > float(prop["max"]):
                    violations.append(f"above_maximum:{key}")
            except OverflowError:
                violations.append(f"overflow:{key}")
        if "enum" in prop:
            if not any(type(val) is type(opt) and val == opt for opt in prop["enum"]):
                violations.append(f"invalid_enum_value:{key}")

    return len(violations) == 0, tuple(violations)
