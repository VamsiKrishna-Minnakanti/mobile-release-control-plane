from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
from collections import OrderedDict
from datetime import datetime, timedelta
from typing import Any, Mapping, MutableMapping, Optional, Protocol, Sequence, Tuple

from .models import (
    ApprovalToken,
    DecisionAction,
    GovernanceRole,
    Platform,
    RecoveryTier,
    RolloutStage,
    SignedClientDirective,
)
from .validation import (
    ValidationError,
    format_utc_iso,
    parse_utc_iso,
    require_finite_float,
    require_rate,
    require_strict_int,
    sanitize_untrusted_text,
)

AUDIT_DOMAIN = b"mrcp.audit.v2"
APPROVAL_DOMAIN = b"mrcp.approval.v2"
DIRECTIVE_DOMAIN = b"mrcp.directive.v2"


def normalize_keyring(
    keys: Optional[Mapping[str, bytes]],
    active_key_id: str,
) -> dict[str, bytes]:
    """Validates key lengths (`>= 16` bytes), rejects empty `{}` keyrings, or generates an ephemeral CSPRNG key."""
    if keys is None:
        return {active_key_id: secrets.token_bytes(32)}
    if not isinstance(keys, Mapping) or len(keys) == 0:
        raise ValueError("keyring cannot be empty when explicitly supplied")
    cleaned: dict[str, bytes] = {}
    for kid, raw_secret in keys.items():
        if not isinstance(kid, str) or not kid.strip():
            raise ValueError("key_id in keyring must be a non-empty string")
        if not isinstance(raw_secret, (bytes, bytearray)) or len(raw_secret) < 16:
            raise ValueError(f"Secret for key_id {kid!r} must be >= 16 bytes")
        cleaned[kid] = bytes(raw_secret)
    if active_key_id not in cleaned:
        raise ValueError(f"active_key_id {active_key_id!r} missing from keyring")
    return cleaned


def safe_ascii_digest_equals(expected_hex: str, candidate_hex: Any) -> bool:
    """Constant-time ASCII digest comparison that never raises TypeError on non-ASCII inputs."""
    if not isinstance(candidate_hex, str) or not candidate_hex.isascii():
        return False
    return hmac.compare_digest(expected_hex, candidate_hex)


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Deterministic RFC-8785-inspired canonical JSON serialization (no NaN/Inf, sorted keys)."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def compute_domain_hmac(key: bytes, domain: bytes, payload: Mapping[str, Any]) -> str:
    """Computes domain-separated HMAC-SHA256 over canonical JSON bytes."""
    if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
        raise ValueError("HMAC key must be at least 16 bytes")
    msg = domain + b"\x00" + canonical_json_bytes(payload)
    return hmac.new(bytes(key), msg, hashlib.sha256).hexdigest()


class DirectiveSigner(Protocol):
    """Adapter seam for asymmetric (Ed25519/ECDSA KMS) or symmetric edge bridge signing.

    Mobile clients in the wild verify `SignedClientDirective.to_signable_wire_dict()`
    against a pinned public key (Ed25519 / ECDSA P-256) so extracted binaries never
    contain a shared signing secret.
    """

    @property
    def key_id(self) -> str: ...

    def sign(self, canonical_payload: Mapping[str, Any]) -> str: ...

    def verify(
        self,
        canonical_payload: Mapping[str, Any],
        signature_hex: str,
        key_id: Optional[str] = None,
    ) -> bool: ...


class HmacKeyringSigner:
    """Zero-dependency stdlib HMAC-SHA256 signer with ephemeral CSPRNG default & key rotation."""

    def __init__(
        self,
        keys: Optional[Mapping[str, bytes]] = None,
        active_key_id: str = "plane-key-v1",
    ) -> None:
        self._keys = normalize_keyring(keys, active_key_id)
        self._active_key_id = active_key_id

    @property
    def key_id(self) -> str:
        return self._active_key_id

    def get_key(self, key_id: str) -> Optional[bytes]:
        return self._keys.get(key_id)

    def sign(self, canonical_payload: Mapping[str, Any]) -> str:
        return compute_domain_hmac(
            self._keys[self._active_key_id], DIRECTIVE_DOMAIN, canonical_payload
        )

    def verify(
        self,
        canonical_payload: Mapping[str, Any],
        signature_hex: str,
        key_id: Optional[str] = None,
    ) -> bool:
        kid = (
            str(canonical_payload.get("keyId", self._active_key_id))
            if key_id is None
            else key_id
        )
        secret = self._keys.get(kid)
        if secret is None:
            return False
        expected = compute_domain_hmac(secret, DIRECTIVE_DOMAIN, canonical_payload)
        return safe_ascii_digest_equals(expected, signature_hex)


class AntiReplayLedger:
    """Thread-safe monotonic (epoch, seq) and fail-closed nonce tracker preventing replay."""

    def __init__(self, max_entries: int = 4096) -> None:
        require_strict_int(max_entries, "max_entries", minimum=1)
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._seen_nonces: OrderedDict[str, datetime] = OrderedDict()
        self._stream_cursors: MutableMapping[Tuple[str, str], Tuple[int, int]] = {}

    def is_nonce_unused(self, nonce: str, now_utc: datetime) -> bool:
        with self._lock:
            self._evict_expired(now_utc)
            return nonce not in self._seen_nonces

    def consume_nonces_atomic(
        self,
        nonce_expiries: Sequence[Tuple[str, datetime]],
        now_utc: datetime,
    ) -> bool:
        """Atomically commits a batch of nonces only if all are unused and capacity permits."""
        with self._lock:
            self._evict_expired(now_utc)
            batch_nonces = [n for n, _ in nonce_expiries]
            if len(set(batch_nonces)) != len(batch_nonces):
                return False
            if any(n in self._seen_nonces for n in batch_nonces):
                return False
            if len(self._seen_nonces) + len(batch_nonces) > self._max_entries:
                # Fail closed rather than evicting unexpired nonces
                return False
            for n, exp in nonce_expiries:
                self._seen_nonces[n] = exp
            return True

    def consume_nonce(self, nonce: str, expires_at: datetime, now_utc: datetime) -> bool:
        return self.consume_nonces_atomic(((nonce, expires_at),), now_utc)

    def verify_and_advance_cursor(
        self, release_id: str, platform: Platform, epoch: int, seq: int
    ) -> bool:
        key = (release_id, platform.value)
        with self._lock:
            prev = self._stream_cursors.get(key)
            if prev is not None and (epoch, seq) <= prev:
                return False
            self._stream_cursors[key] = (epoch, seq)
            return True

    def _evict_expired(self, now_utc: datetime) -> None:
        expired_keys = [k for k, exp in self._seen_nonces.items() if exp <= now_utc]
        for k in expired_keys:
            self._seen_nonces.pop(k, None)


class ApprovalAuthenticator:
    """Issues and verifies cryptographic multi-role approvals with Separation of Duties (SoD)."""

    def __init__(
        self,
        keys: Optional[Mapping[str, bytes]] = None,
        active_key_id: str = "cab-v1",
        replay_ledger: Optional[AntiReplayLedger] = None,
    ) -> None:
        self._keys = normalize_keyring(keys, active_key_id)
        self._active_key_id = active_key_id
        self._replay_ledger = replay_ledger or AntiReplayLedger()

    def issue_token(
        self,
        *,
        role: GovernanceRole,
        signer_id: str,
        release_id: str,
        target_action: DecisionAction,
        issued_at_iso: str,
        ttl_minutes: int = 60,
        principal_type: str = "human",
        nonce: Optional[str] = None,
        token_id: Optional[str] = None,
    ) -> ApprovalToken:
        require_strict_int(ttl_minutes, "ttl_minutes", minimum=1)
        issued_dt = parse_utc_iso(issued_at_iso, "issued_at_iso")
        expires_iso = format_utc_iso(issued_dt + timedelta(minutes=ttl_minutes))
        tok_nonce = nonce or secrets.token_hex(16)
        tok_id = token_id or f"appr-{secrets.token_hex(8)}"
        payload = self._token_payload(
            token_id=tok_id,
            role=role,
            signer_id=signer_id,
            release_id=release_id,
            target_action=target_action,
            issued_at_iso=format_utc_iso(issued_dt),
            expires_at_iso=expires_iso,
            nonce=tok_nonce,
            principal_type=principal_type,
            key_id=self._active_key_id,
        )
        mac = compute_domain_hmac(self._keys[self._active_key_id], APPROVAL_DOMAIN, payload)
        return ApprovalToken(
            token_id=tok_id,
            role=role,
            signer_id=signer_id,
            release_id=release_id,
            target_action=target_action,
            issued_at_iso=format_utc_iso(issued_dt),
            expires_at_iso=expires_iso,
            nonce=tok_nonce,
            principal_type=principal_type,
            key_id=self._active_key_id,
            mac_hex=mac,
        )

    def verify_tokens(
        self,
        tokens: Sequence[ApprovalToken],
        *,
        release_id: str,
        target_action: DecisionAction,
        now_iso: str,
        require_human: bool = True,
        consume_nonces: bool = True,
        required_quorum_roles: Optional[frozenset[str]] = None,
    ) -> Tuple[frozenset[str], Tuple[str, ...], Tuple[str, ...]]:
        """Verifies MACs, bounds, and SoD; only commits nonces when quorum is satisfied."""
        now_dt = parse_utc_iso(now_iso, "now_iso")
        verified_roles: set[str] = set()
        signer_to_role: dict[str, str] = {}
        verified_signers: list[str] = []
        pending_nonces: list[Tuple[str, datetime]] = []
        seen_batch_nonces: set[str] = set()
        rejections: list[str] = []

        for tok in tokens:
            if not isinstance(tok, ApprovalToken):
                rejections.append("invalid_token_object")
                continue
            secret = self._keys.get(tok.key_id)
            if secret is None:
                rejections.append(f"unknown_key_id:{tok.token_id}")
                continue

            # Verify MAC first before trusting semantic fields
            payload = self._token_payload(
                token_id=tok.token_id,
                role=tok.role,
                signer_id=tok.signer_id,
                release_id=tok.release_id,
                target_action=tok.target_action,
                issued_at_iso=tok.issued_at_iso,
                expires_at_iso=tok.expires_at_iso,
                nonce=tok.nonce,
                principal_type=tok.principal_type,
                key_id=tok.key_id,
            )
            expected_mac = compute_domain_hmac(secret, APPROVAL_DOMAIN, payload)
            if not safe_ascii_digest_equals(expected_mac, tok.mac_hex):
                rejections.append(f"invalid_signature:{tok.token_id}")
                continue

            if tok.release_id != release_id:
                rejections.append(f"release_mismatch:{tok.token_id}")
                continue
            if tok.target_action != target_action:
                rejections.append(f"action_mismatch:{tok.token_id}")
                continue
            if require_human and tok.principal_type != "human":
                rejections.append(f"non_human_principal_rejected:{tok.token_id}")
                continue

            issued_dt = parse_utc_iso(tok.issued_at_iso, "issued_at_iso")
            expires_dt = parse_utc_iso(tok.expires_at_iso, "expires_at_iso")
            if expires_dt <= issued_dt:
                rejections.append(f"inverted_token_ttl:{tok.token_id}")
                continue
            if issued_dt > now_dt + timedelta(seconds=30):
                rejections.append(f"future_issued_token:{tok.token_id}")
                continue
            if expires_dt <= now_dt:
                rejections.append(f"expired_token:{tok.token_id}")
                continue

            if tok.nonce in seen_batch_nonces or not self._replay_ledger.is_nonce_unused(
                tok.nonce, now_dt
            ):
                rejections.append(f"replayed_nonce:{tok.token_id}")
                continue

            norm_signer = tok.signer_id.lower()
            if norm_signer in signer_to_role and signer_to_role[norm_signer] != tok.role.value:
                rejections.append(f"separation_of_duties_violation:{tok.signer_id}")
                continue

            seen_batch_nonces.add(tok.nonce)
            pending_nonces.append((tok.nonce, expires_dt))
            signer_to_role[norm_signer] = tok.role.value
            verified_roles.add(tok.role.value)
            verified_signers.append(f"{tok.role.value}:{tok.signer_id}")

        quorum_satisfied = (
            True
            if required_quorum_roles is None
            else len(required_quorum_roles - verified_roles) == 0
        )
        if consume_nonces and quorum_satisfied and pending_nonces:
            if not self._replay_ledger.consume_nonces_atomic(pending_nonces, now_dt):
                return frozenset(), (), tuple(rejections + ["replayed_or_saturated_nonce_ledger"])

        return (
            frozenset(verified_roles),
            tuple(sorted(set(verified_signers))),
            tuple(rejections),
        )

    @staticmethod
    def _token_payload(
        *,
        token_id: str,
        role: GovernanceRole,
        signer_id: str,
        release_id: str,
        target_action: DecisionAction,
        issued_at_iso: str,
        expires_at_iso: str,
        nonce: str,
        principal_type: str,
        key_id: str,
    ) -> dict[str, Any]:
        return {
            "expires_at_iso": expires_at_iso,
            "issued_at_iso": issued_at_iso,
            "key_id": key_id,
            "nonce": nonce,
            "principal_type": principal_type,
            "release_id": release_id,
            "role": role.value,
            "signer_id": signer_id,
            "target_action": target_action.value,
            "token_id": token_id,
        }


class DirectiveIssuer:
    """Signs and verifies monotonic, TTL-bounded client enforcement directives.

    Signatures are computed over `SignedClientDirective.to_signable_wire_dict()`
    (the exact camelCase JSON wire keys minus `signatureHex`) prefixed with
    `mrcp.directive.v2\\x00` so mobile SDKs verify the exact wire representation.
    """

    def __init__(
        self,
        signer: Optional[DirectiveSigner] = None,
        replay_ledger: Optional[AntiReplayLedger] = None,
    ) -> None:
        self._signer: DirectiveSigner = signer or HmacKeyringSigner()
        self._replay_ledger = replay_ledger or AntiReplayLedger()

    def issue(
        self,
        *,
        epoch: int,
        seq: int,
        issued_at_iso: str,
        ttl_seconds: int = 900,
        release_id: str,
        platform: Platform,
        cohort: str,
        action: DecisionAction,
        next_stage: RolloutStage,
        effective_exposure_pct: float,
        risk_score: float,
        tier: RecoveryTier,
        disabled_flags: Sequence[str],
        safe_mode_required: bool,
        reason: str,
        schema_version: str = "2.0",
    ) -> SignedClientDirective:
        require_strict_int(epoch, "epoch", minimum=0)
        require_strict_int(seq, "seq", minimum=0)
        require_strict_int(ttl_seconds, "ttl_seconds", minimum=1)
        require_finite_float(
            effective_exposure_pct, "effective_exposure_pct", minimum=0.0, maximum=100.0
        )
        require_rate(risk_score, "risk_score")

        issued_dt = parse_utc_iso(issued_at_iso, "issued_at_iso")
        expires_iso = format_utc_iso(issued_dt + timedelta(seconds=ttl_seconds))
        directive_id = f"dir-{release_id}-{platform.value}-{epoch}-{seq}"
        clean_reason = sanitize_untrusted_text(reason, "reason")
        sorted_flags = tuple(sorted(set(disabled_flags)))

        unsigned = SignedClientDirective(
            directive_id=directive_id,
            schema_version=schema_version,
            epoch=epoch,
            seq=seq,
            issued_at_iso=format_utc_iso(issued_dt),
            expires_at_iso=expires_iso,
            release_id=release_id,
            platform=platform,
            cohort=cohort,
            action=action,
            next_stage=next_stage,
            effective_exposure_pct=round(effective_exposure_pct, 4),
            risk_score=round(risk_score, 4),
            tier=tier,
            disabled_flags=sorted_flags,
            safe_mode_required=safe_mode_required,
            reason=clean_reason,
            key_id=self._signer.key_id,
            signature_hex="0" * 64,
        )
        sig = self._signer.sign(unsigned.to_signable_wire_dict())
        return SignedClientDirective(
            directive_id=unsigned.directive_id,
            schema_version=unsigned.schema_version,
            epoch=unsigned.epoch,
            seq=unsigned.seq,
            issued_at_iso=unsigned.issued_at_iso,
            expires_at_iso=unsigned.expires_at_iso,
            release_id=unsigned.release_id,
            platform=unsigned.platform,
            cohort=unsigned.cohort,
            action=unsigned.action,
            next_stage=unsigned.next_stage,
            effective_exposure_pct=unsigned.effective_exposure_pct,
            risk_score=unsigned.risk_score,
            tier=unsigned.tier,
            disabled_flags=unsigned.disabled_flags,
            safe_mode_required=unsigned.safe_mode_required,
            reason=unsigned.reason,
            key_id=unsigned.key_id,
            signature_hex=sig,
        )

    def verify_client_directive(
        self,
        directive: SignedClientDirective,
        *,
        now_iso: str,
        enforce_monotonic: bool = True,
    ) -> Tuple[bool, str]:
        if not isinstance(directive, SignedClientDirective):
            return False, "invalid_directive_type"

        payload = directive.to_signable_wire_dict()
        if not self._signer.verify(payload, directive.signature_hex, key_id=directive.key_id):
            return False, "invalid_directive_signature"

        try:
            now_dt = parse_utc_iso(now_iso, "now_iso")
            issued_dt = parse_utc_iso(directive.issued_at_iso, "issued_at_iso")
            expires_dt = parse_utc_iso(directive.expires_at_iso, "expires_at_iso")
        except ValidationError as exc:
            return False, f"invalid_timestamp:{exc}"

        if expires_dt <= issued_dt:
            return False, "inverted_directive_ttl"
        if issued_dt > now_dt + timedelta(seconds=60):
            return False, "directive_from_future"
        if expires_dt <= now_dt:
            return False, "directive_expired_fail_closed"

        if enforce_monotonic and not self._replay_ledger.verify_and_advance_cursor(
            directive.release_id, directive.platform, directive.epoch, directive.seq
        ):
            return False, "stale_or_replayed_directive_sequence"

        return True, "verified"
