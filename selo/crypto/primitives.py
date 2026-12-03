"""Primitivas compartilhadas: X25519, HKDF (extract/expand separados), HMAC, AEAD, hash, b64u."""

from __future__ import annotations

import base64
import hashlib
import hmac as _hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from ..errors import SeloError

RAW = serialization.Encoding.Raw
RAW_PUB = serialization.PublicFormat.Raw
RAW_PRIV = serialization.PrivateFormat.Raw
NOENC = serialization.NoEncryption()


class _FixedBytes(bytes):
    """Subclasse validada de `bytes` com comprimento fixo para conceitos de dominio."""

    _expected_len: int = 0
    _error_code: str = "bad_value"
    _label: str = "valor"

    def __new__(cls, data: bytes | bytearray | memoryview) -> _FixedBytes:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise SeloError(
                cls._error_code,
                f"{cls._label} deve ser bytes",
            )
        raw = bytes(data)
        if len(raw) != cls._expected_len:
            raise SeloError(
                cls._error_code,
                f"{cls._label} deve ter {cls._expected_len} bytes",
            )
        return super().__new__(cls, raw)

    @classmethod
    def from_b64u(cls, text: str) -> _FixedBytes:
        return cls(unb64u(text))

    def to_b64u(self) -> str:
        return b64u(self)


class Ed25519PublicKey(_FixedBytes):
    """Chave publica Ed25519 de 32 bytes."""

    _expected_len = 32
    _error_code = "bad_key"
    _label = "chave Ed25519"


class X25519PublicKey(_FixedBytes):
    """Chave publica X25519 de 32 bytes."""

    _expected_len = 32
    _error_code = "bad_key"
    _label = "chave X25519"


class SymmetricKey(_FixedBytes):
    """Chave simetrica de 32 bytes (ChaCha20-Poly1305 / HKDF)."""

    _expected_len = 32
    _error_code = "bad_key"
    _label = "chave simetrica"


class Signature(_FixedBytes):
    """Assinatura Ed25519 de 64 bytes."""

    _expected_len = 64
    _error_code = "bad_signature"
    _label = "assinatura Ed25519"


class Nonce(_FixedBytes):
    """Nonce AEAD ChaCha20-Poly1305 de 12 bytes."""

    _expected_len = 12
    _error_code = "bad_nonce"
    _label = "nonce AEAD"


class AgentId(str):
    """Identificador estavel de agente no formato `selo:<b64u>`."""

    def __new__(cls, value: str) -> AgentId:
        if not isinstance(value, str) or not value.startswith("selo:") or len(value) <= 5:
            raise SeloError("bad_agent_id", f"agent_id invalido: {value!r}")
        return super().__new__(cls, value)


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(text: str) -> bytes:
    if not isinstance(text, str):
        raise SeloError("bad_encoding", "esperado texto base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError):
        raise SeloError("bad_encoding", "base64url invalido") from None


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return _hmac.new(key, data, hashlib.sha256).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac_sha256(salt or b"\x00" * 32, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    return HKDFExpand(hashes.SHA256(), length, info).derive(prk)


def hkdf(ikm: bytes, *, salt: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


# -- X25519 -------------------------------------------------------------------------------
def x25519_generate() -> x25519.X25519PrivateKey:
    return x25519.X25519PrivateKey.generate()


def x25519_from_bytes(sk: bytes) -> x25519.X25519PrivateKey:
    return x25519.X25519PrivateKey.from_private_bytes(sk)


def x25519_pub(sk: x25519.X25519PrivateKey) -> X25519PublicKey:
    return X25519PublicKey(sk.public_key().public_bytes(RAW, RAW_PUB))


def x25519_priv(sk: x25519.X25519PrivateKey) -> bytes:
    return sk.private_bytes(RAW, RAW_PRIV, NOENC)


def x25519_dh(sk: x25519.X25519PrivateKey, pk: bytes) -> bytes:
    pub = X25519PublicKey(pk)
    try:
        out = sk.exchange(x25519.X25519PublicKey.from_public_bytes(pub))
    except ValueError:
        raise SeloError("bad_key", "ponto de baixa ordem") from None
    if out == b"\x00" * 32:
        raise SeloError("bad_key", "segredo DH nulo")
    return out


# -- Ed25519 ------------------------------------------------------------------------------
def ed25519_generate() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def ed25519_from_bytes(sk: bytes) -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(sk)


def ed25519_pub(sk: ed25519.Ed25519PrivateKey) -> Ed25519PublicKey:
    return Ed25519PublicKey(sk.public_key().public_bytes(RAW, RAW_PUB))


def ed25519_priv(sk: ed25519.Ed25519PrivateKey) -> bytes:
    return sk.private_bytes(RAW, RAW_PRIV, NOENC)


def ed25519_verify(pub: bytes, sig: bytes, data: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature

    try:
        key = Ed25519PublicKey(pub)
        signature = Signature(sig)
        ed25519.Ed25519PublicKey.from_public_bytes(key).verify(signature, data)
        return True
    except (InvalidSignature, ValueError, SeloError):
        return False


# -- AEAD ---------------------------------------------------------------------------------
def aead_seal(key: bytes, nonce: bytes, aad: bytes, pt: bytes) -> bytes:
    return ChaCha20Poly1305(SymmetricKey(key)).encrypt(Nonce(nonce), pt, aad)


def aead_open(key: bytes, nonce: bytes, aad: bytes, ct: bytes) -> bytes:
    try:
        return ChaCha20Poly1305(SymmetricKey(key)).decrypt(Nonce(nonce), ct, aad)
    except InvalidTag:
        raise SeloError("bad_ciphertext") from None


def ct_eq(a: bytes, b: bytes) -> bool:
    return _hmac.compare_digest(a, b)
