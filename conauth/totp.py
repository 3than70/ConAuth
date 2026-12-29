"""Optional TOTP two-factor authentication for the admin login."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

import segno
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import delete, select

from conauth.crypto import hash_token
from conauth.db import AdminTotp, AdminTotpRecovery, session_scope, utcnow

TOTP_DIGITS = 6
TOTP_PERIOD = 30
TOTP_WINDOW = 1
TOTP_SECRET_BYTES = 20
RECOVERY_CODE_COUNT = 8
RECOVERY_CODE_BYTES = 5
ADMIN_TOTP_ROW_ID = 1
ISSUER = "ConAuth"
ACCOUNT = "admin"


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(TOTP_SECRET_BYTES)).decode("ascii").rstrip("=")


def format_totp_secret(secret: str) -> str:
    compact = secret.replace(" ", "").upper()
    return " ".join(compact[index : index + 4] for index in range(0, len(compact), 4))


def otpauth_uri(secret: str, issuer: str = ISSUER, account: str = ACCOUNT) -> str:
    label = quote(f"{issuer}:{account}")
    query = (
        f"secret={quote(secret)}&issuer={quote(issuer)}"
        f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}"
    )
    return f"otpauth://totp/{label}?{query}"


def otpauth_qr_data_uri(uri: str) -> str:
    return segno.make(uri, error="m").svg_data_uri(scale=4, border=2, dark="#081018", light="#ffffff")


def _decode_secret(secret: str) -> bytes:
    padded = secret.strip().replace(" ", "").upper()
    padded += "=" * ((8 - len(padded) % 8) % 8)
    return base64.b32decode(padded, casefold=True)


def totp_code(secret: str, for_time: int | None = None, digits: int = TOTP_DIGITS) -> str:
    timestamp = int(time.time()) if for_time is None else int(for_time)
    counter = timestamp // TOTP_PERIOD
    digest = hmac.new(_decode_secret(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    truncated = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(truncated % (10**digits)).zfill(digits)


def matching_totp_step(secret: str, code: str, last_step: int | None = None, now: int | None = None) -> int | None:
    submitted = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(submitted) != TOTP_DIGITS:
        return None
    timestamp = int(time.time()) if now is None else int(now)
    current = timestamp // TOTP_PERIOD
    for delta in range(-TOTP_WINDOW, TOTP_WINDOW + 1):
        step = current + delta
        if last_step is not None and step <= last_step:
            continue
        expected = totp_code(secret, for_time=step * TOTP_PERIOD)
        if hmac.compare_digest(expected, submitted):
            return step
    return None


def _fernet(secret_key: str) -> Fernet:
    digest = hashlib.sha256(secret_key.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_totp_secret(secret_key: str, secret: str) -> str:
    return _fernet(secret_key).encrypt(secret.encode("utf-8")).decode("ascii")


def decrypt_totp_secret(secret_key: str, token: str) -> str | None:
    try:
        return _fernet(secret_key).decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    codes: list[str] = []
    for _ in range(count):
        raw = secrets.token_hex(RECOVERY_CODE_BYTES).upper()
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def normalize_recovery_code(code: str) -> str:
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def hash_recovery_code(code: str) -> str:
    return hash_token(normalize_recovery_code(code))


def totp_is_enabled() -> bool:
    with session_scope() as session:
        row = session.get(AdminTotp, ADMIN_TOTP_ROW_ID)
        return bool(row is not None and row.enabled and row.secret_encrypted)


def totp_status() -> dict[str, bool]:
    with session_scope() as session:
        row = session.get(AdminTotp, ADMIN_TOTP_ROW_ID)
        enabled = bool(row is not None and row.enabled and row.secret_encrypted)
        pending = bool(row is not None and row.pending_secret_encrypted)
        unused = 0
        if enabled:
            unused = len(
                session.scalars(
                    select(AdminTotpRecovery).where(AdminTotpRecovery.used_at.is_(None))
                ).all()
            )
        return {"enabled": enabled, "pending": pending, "unused_recovery_codes": unused}


def start_totp_enrollment(secret_key: str) -> tuple[str, str] | None:
    if totp_is_enabled():
        return None
    secret = generate_totp_secret()
    encrypted = encrypt_totp_secret(secret_key, secret)
    now = utcnow()
    with session_scope() as session:
        row = session.get(AdminTotp, ADMIN_TOTP_ROW_ID)
        if row is None:
            session.add(
                AdminTotp(
                    id=ADMIN_TOTP_ROW_ID,
                    pending_secret_encrypted=encrypted,
                    enabled=False,
                    updated_at=now,
                )
            )
        else:
            row.pending_secret_encrypted = encrypted
            row.updated_at = now
    return secret, otpauth_uri(secret)


def pending_enrollment_secret(secret_key: str) -> str | None:
    with session_scope() as session:
        row = session.get(AdminTotp, ADMIN_TOTP_ROW_ID)
        if row is None or not row.pending_secret_encrypted or row.enabled:
            return None
        return decrypt_totp_secret(secret_key, row.pending_secret_encrypted)


def confirm_totp_enrollment(secret_key: str, code: str) -> list[str] | None:
    secret = pending_enrollment_secret(secret_key)
    if secret is None:
        return None
    step = matching_totp_step(secret, code)
    if step is None:
        return None
    recovery_codes = generate_recovery_codes()
    now = utcnow()
    with session_scope() as session:
        row = session.get(AdminTotp, ADMIN_TOTP_ROW_ID)
        if row is None or not row.pending_secret_encrypted:
            return None
        row.secret_encrypted = row.pending_secret_encrypted
        row.pending_secret_encrypted = None
        row.enabled = True
        row.last_step = step
        row.updated_at = now
        session.execute(delete(AdminTotpRecovery))
        for item in recovery_codes:
            session.add(AdminTotpRecovery(code_hash=hash_recovery_code(item), created_at=now))
    return recovery_codes


def cancel_totp_enrollment() -> None:
    with session_scope() as session:
        row = session.get(AdminTotp, ADMIN_TOTP_ROW_ID)
        if row is None or row.enabled:
            return
        row.pending_secret_encrypted = None
        row.updated_at = utcnow()


def _consume_recovery_code(session, code: str) -> bool:
    normalized = normalize_recovery_code(code)
    if len(normalized) < 8:
        return False
    row = session.get(AdminTotpRecovery, hash_recovery_code(normalized))
    if row is None or row.used_at is not None:
        return False
    row.used_at = utcnow()
    return True


def verify_totp_or_recovery(secret_key: str, code: str) -> bool:
    submitted = (code or "").strip()
    if not submitted:
        return False
    with session_scope() as session:
        row = session.get(AdminTotp, ADMIN_TOTP_ROW_ID)
        if row is None or not row.enabled or not row.secret_encrypted:
            return False
        secret = decrypt_totp_secret(secret_key, row.secret_encrypted)
        if secret is None:
            return False
        compact = submitted.replace(" ", "")
        if compact.isdigit() and len(compact) == TOTP_DIGITS:
            step = matching_totp_step(secret, compact, last_step=row.last_step)
            if step is None:
                return False
            row.last_step = step
            row.updated_at = utcnow()
            return True
        return _consume_recovery_code(session, submitted)


def disable_totp(secret_key: str, code: str) -> bool:
    if not verify_totp_or_recovery(secret_key, code):
        return False
    now = utcnow()
    with session_scope() as session:
        row = session.get(AdminTotp, ADMIN_TOTP_ROW_ID)
        if row is None:
            return False
        row.secret_encrypted = None
        row.pending_secret_encrypted = None
        row.enabled = False
        row.last_step = None
        row.updated_at = now
        session.execute(delete(AdminTotpRecovery))
    return True
