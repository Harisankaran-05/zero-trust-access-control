"""
Module: Session Manager
Responsibility: Create encrypted sessions, manage adaptive rekeying schedule,
                generate AES session tokens, handle session lifecycle.
Steps Covered: Step 8 (Adaptive Rekeying), Step 9 (Encryption & Token Generation)
"""

import os
import time
import hashlib
import hmac
from dataclasses import dataclass, field
from datetime import datetime

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from utils.quantum_keygen import generate_quantum_key


# ─────────────────────────────────────────────
# Rekeying Intervals (seconds)
# ─────────────────────────────────────────────

REKEY_INTERVALS = {
    "LOW":    1800,   # 30 minutes
    "MEDIUM": 300,    # 5 minutes
    "HIGH":   30,     # 30 seconds
}


# ─────────────────────────────────────────────
# Session Data Model
# ─────────────────────────────────────────────

@dataclass
class Session:
    session_id:     str
    role:           str
    risk_level:     str
    resource:       str
    key_hex:        str
    key_bytes:      bytes
    token:          str
    created_at:     float = field(default_factory=time.time)
    last_rekey_at:  float = field(default_factory=time.time)
    rekey_count:    int   = 0
    is_active:      bool  = True

    @property
    def rekey_interval(self) -> int:
        return REKEY_INTERVALS[self.risk_level]

    @property
    def seconds_until_rekey(self) -> float:
        elapsed = time.time() - self.last_rekey_at
        return max(0.0, self.rekey_interval - elapsed)

    @property
    def rekey_progress_pct(self) -> float:
        elapsed = time.time() - self.last_rekey_at
        return min(elapsed / self.rekey_interval * 100, 100.0)

    @property
    def age_seconds(self) -> float:
        return time.time() - self.created_at


# ─────────────────────────────────────────────
# Session Factory
# ─────────────────────────────────────────────

def _generate_session_id() -> str:
    return "ZT-" + os.urandom(4).hex().upper() + "-" + os.urandom(2).hex().upper()


def _aes_encrypt_token(key_bytes: bytes, plaintext: str) -> str:
    """Encrypt a string with AES-256-CBC and return hex ciphertext."""
    iv     = os.urandom(16)
    cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
    ct     = cipher.encrypt(pad(plaintext.encode(), AES.block_size))
    return (iv + ct).hex()


def _build_token_payload(session_id: str, role: str, resource: str) -> str:
    ts = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    return f"{session_id}|{role.upper()}|{resource.upper()}|{ts}"


def create_session(role: str, risk_level: str, resource: str) -> Session:
    """
    Create a new secure session:
      1. Generate quantum key via BB84
      2. Build session token
      3. Encrypt token with AES-256
    """
    qk         = generate_quantum_key()
    session_id = _generate_session_id()
    payload    = _build_token_payload(session_id, role, resource)
    token      = _aes_encrypt_token(qk["key_bytes"], payload)

    return Session(
        session_id  = session_id,
        role        = role,
        risk_level  = risk_level,
        resource    = resource,
        key_hex     = qk["key_hex"],
        key_bytes   = qk["key_bytes"],
        token       = token,
        rekey_count = 1,
    )


# ─────────────────────────────────────────────
# Rekeying
# ─────────────────────────────────────────────

def rekey_session(session: Session) -> Session:
    """
    Perform a rekey: generate a new quantum key, re-encrypt the token.
    Returns an updated Session object (immutable-style replacement).
    """
    qk         = generate_quantum_key()
    payload    = _build_token_payload(session.session_id, session.role, session.resource)
    new_token  = _aes_encrypt_token(qk["key_bytes"], payload)

    session.key_hex      = qk["key_hex"]
    session.key_bytes    = qk["key_bytes"]
    session.token        = new_token
    session.last_rekey_at = time.time()
    session.rekey_count  += 1
    return session


# ─────────────────────────────────────────────
# Session Destruction
# ─────────────────────────────────────────────

def destroy_session(session: Session) -> Session:
    """Invalidate a session: zero out key material."""
    session.is_active  = False
    session.key_hex    = "0" * 64      # zeroed
    session.key_bytes  = b"\x00" * 32 # zeroed
    session.token      = "REVOKED"
    return session
