"""Double Ratchet (Signal, rev. 4) com X25519, HKDF-SHA256, HMAC-SHA256 e ChaCha20-Poly1305.

Parametros (especificacao, secao 9.3):

* KDF_RK(rk, dh) = HKDF-SHA256(salt=rk, ikm=dh, info="selo/1/rk", L=64) -> (rk, ck)
* KDF_CK(ck)     = (HMAC(ck, 0x02), HMAC(ck, 0x01))                      -> (ck, mk)
* chave/nonce da mensagem = HKDF-SHA256(salt=0^32, ikm=mk, info="selo/1/mk", L=44)
* MAX_SKIP = 256 por cadeia; no maximo MAX_STORED chaves puladas guardadas.

O envio e dividido em `next_send()` (avanca a cadeia e devolve cabecalho e chave) e
`seal_with()`, porque o dado associado (AD) inclui o cabecalho e a capsula de escrow, que
depende da chave da mensagem. A decifragem e transacional: se falhar, o estado nao muda.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric import x25519

from ..errors import SeloError
from .primitives import (
    X25519PublicKey,
    aead_open,
    aead_seal,
    b64u,
    hkdf,
    hmac_sha256,
    unb64u,
    x25519_dh,
    x25519_from_bytes,
    x25519_generate,
    x25519_priv,
    x25519_pub,
)

MAX_SKIP = 256
MAX_STORED = 1024
ROOT_INFO = b"selo/1/ratchet-root"


def root_from_handshake(ck: bytes, h: bytes) -> bytes:
    """SK inicial do ratchet a partir do estado final do Noise (especificacao, 9.2)."""
    return hkdf(ck, salt=h, info=ROOT_INFO, length=32)


def kdf_rk(rk: bytes, dh: bytes) -> tuple[bytes, bytes]:
    out = hkdf(dh, salt=rk, info=b"selo/1/rk", length=64)
    return out[:32], out[32:]


def kdf_ck(ck: bytes) -> tuple[bytes, bytes]:
    return hmac_sha256(ck, b"\x02"), hmac_sha256(ck, b"\x01")


def message_key_material(mk: bytes) -> tuple[bytes, bytes]:
    out = hkdf(mk, salt=b"\x00" * 32, info=b"selo/1/mk", length=44)
    return out[:32], out[32:]


def seal_with(mk: bytes, ad: bytes, pt: bytes) -> bytes:
    key, nonce = message_key_material(mk)
    return aead_seal(key, nonce, ad, pt)


def open_with(mk: bytes, ad: bytes, ct: bytes) -> bytes:
    key, nonce = message_key_material(mk)
    return aead_open(key, nonce, ad, ct)


@dataclass(frozen=True)
class RatchetHeader:
    """Cabecalho autenticado de uma mensagem do Double Ratchet."""

    dh: X25519PublicKey
    pn: int
    n: int

    def to_dict(self) -> dict[str, Any]:
        return {"dh": b64u(self.dh), "pn": self.pn, "n": self.n}

    @classmethod
    def from_dict(cls, raw: Any) -> RatchetHeader:
        if isinstance(raw, cls):
            return raw
        if not isinstance(raw, dict) or set(raw) != {"dh", "pn", "n"}:
            raise SeloError("bad_header")
        pn, n = raw["pn"], raw["n"]
        if not all(type(x) is int and 0 <= x < 2**32 for x in (pn, n)):
            raise SeloError("bad_header")
        try:
            dh = X25519PublicKey.from_b64u(raw["dh"])
        except SeloError:
            raise SeloError("bad_header") from None
        return cls(dh=dh, pn=pn, n=n)


@dataclass
class RatchetState:
    """Estado serializavel e transacional do Double Ratchet."""

    dhs: x25519.X25519PrivateKey | None = None
    dhr: bytes | None = None
    rk: bytes = b""
    cks: bytes | None = None
    ckr: bytes | None = None
    ns: int = 0
    nr: int = 0
    pn: int = 0
    skipped: dict[tuple[bytes, int], bytes] = field(default_factory=dict)
    max_stored: int = MAX_STORED

    def snapshot(self) -> RatchetState:
        return RatchetState(
            dhs=self.dhs,
            dhr=self.dhr,
            rk=self.rk,
            cks=self.cks,
            ckr=self.ckr,
            ns=self.ns,
            nr=self.nr,
            pn=self.pn,
            skipped=copy.copy(self.skipped),
            max_stored=self.max_stored,
        )

    def to_dict(self) -> dict[str, Any]:
        def opt(b: bytes | None) -> str | None:
            return None if b is None else b64u(b)

        return {
            "dhs": b64u(x25519_priv(self.dhs)),
            "dhr": opt(self.dhr),
            "rk": b64u(self.rk),
            "cks": opt(self.cks),
            "ckr": opt(self.ckr),
            "ns": self.ns,
            "nr": self.nr,
            "pn": self.pn,
            "max_stored": self.max_stored,
            "skipped": [[b64u(d), n, b64u(mk)] for (d, n), mk in self.skipped.items()],
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> RatchetState:
        def opt(s: str | None) -> bytes | None:
            return None if s is None else unb64u(s)

        return cls(
            dhs=x25519_from_bytes(unb64u(d["dhs"])),
            dhr=opt(d["dhr"]),
            rk=unb64u(d["rk"]),
            cks=opt(d["cks"]),
            ckr=opt(d["ckr"]),
            ns=d["ns"],
            nr=d["nr"],
            pn=d["pn"],
            skipped={(unb64u(a), n): unb64u(c) for a, n, c in d["skipped"]},
            max_stored=d.get("max_stored", MAX_STORED),
        )


class Ratchet:
    def __init__(
        self, max_stored: int = MAX_STORED, state: RatchetState | None = None
    ) -> None:
        self._state = state if state is not None else RatchetState(max_stored=max_stored)

    @property
    def state(self) -> RatchetState:
        return self._state

    @property
    def dhs(self) -> x25519.X25519PrivateKey | None:
        return self._state.dhs

    @dhs.setter
    def dhs(self, value: x25519.X25519PrivateKey | None) -> None:
        self._state.dhs = value

    @property
    def dhr(self) -> bytes | None:
        return self._state.dhr

    @dhr.setter
    def dhr(self, value: bytes | None) -> None:
        self._state.dhr = value

    @property
    def rk(self) -> bytes:
        return self._state.rk

    @rk.setter
    def rk(self, value: bytes) -> None:
        self._state.rk = value

    @property
    def cks(self) -> bytes | None:
        return self._state.cks

    @cks.setter
    def cks(self, value: bytes | None) -> None:
        self._state.cks = value

    @property
    def ckr(self) -> bytes | None:
        return self._state.ckr

    @ckr.setter
    def ckr(self, value: bytes | None) -> None:
        self._state.ckr = value

    @property
    def ns(self) -> int:
        return self._state.ns

    @ns.setter
    def ns(self, value: int) -> None:
        self._state.ns = value

    @property
    def nr(self) -> int:
        return self._state.nr

    @nr.setter
    def nr(self, value: int) -> None:
        self._state.nr = value

    @property
    def pn(self) -> int:
        return self._state.pn

    @pn.setter
    def pn(self, value: int) -> None:
        self._state.pn = value

    @property
    def skipped(self) -> dict[tuple[bytes, int], bytes]:
        return self._state.skipped

    @skipped.setter
    def skipped(self, value: dict[tuple[bytes, int], bytes]) -> None:
        self._state.skipped = value

    @property
    def max_stored(self) -> int:
        return self._state.max_stored

    @max_stored.setter
    def max_stored(self, value: int) -> None:
        self._state.max_stored = value

    # -- inicializacao --------------------------------------------------------------------
    @classmethod
    def init_alice(
        cls,
        sk: bytes,
        bob_pub: bytes,
        dhs: x25519.X25519PrivateKey | None = None,
        max_stored: int = MAX_STORED,
    ) -> Ratchet:
        r = cls(max_stored=max_stored)
        r.dhs = dhs or x25519_generate()
        r.dhr = bob_pub
        r.rk, r.cks = kdf_rk(sk, x25519_dh(r.dhs, bob_pub))
        return r

    @classmethod
    def init_bob(
        cls,
        sk: bytes,
        bob_keypair: x25519.X25519PrivateKey,
        max_stored: int = MAX_STORED,
    ) -> Ratchet:
        r = cls(max_stored=max_stored)
        r.dhs = bob_keypair
        r.rk = sk
        return r

    # -- envio ----------------------------------------------------------------------------
    def can_send(self) -> bool:
        return self._state.cks is not None

    def next_send_header(self) -> tuple[RatchetHeader, bytes]:
        if self._state.cks is None:
            raise SeloError(
                "ratchet_not_ready", "o respondedor so envia depois de receber"
            )
        self._state.cks, mk = kdf_ck(self._state.cks)
        header = RatchetHeader(
            dh=x25519_pub(self._state.dhs), pn=self._state.pn, n=self._state.ns
        )
        self._state.ns += 1
        return header, mk

    def next_send(self) -> tuple[dict[str, Any], bytes]:
        header, mk = self.next_send_header()
        return header.to_dict(), mk

    # -- recebimento ----------------------------------------------------------------------
    def receive_key(self, hdr: RatchetHeader | dict[str, Any]) -> bytes:
        """Avanca o estado e devolve a chave da mensagem com cabecalho `hdr`.

        Use `decrypt` (transacional) em vez deste metodo quando houver texto cifrado."""
        header = RatchetHeader.from_dict(hdr)
        key = (header.dh, header.n)
        if key in self._state.skipped:
            return self._state.skipped.pop(key)
        if header.dh != self._state.dhr:
            self._skip(header.pn)
            self._dh_ratchet(header.dh)
        self._skip(header.n)
        self._state.ckr, mk = kdf_ck(self._state.ckr)
        self._state.nr += 1
        return mk

    def decrypt(
        self, hdr: RatchetHeader | dict[str, Any], ad: bytes, ct: bytes
    ) -> tuple[bytes, bytes]:
        """Decifra; devolve (texto claro, chave da mensagem). Nada muda se falhar."""
        snapshot = self._snapshot()
        try:
            mk = self.receive_key(hdr)
            return open_with(mk, ad, ct), mk
        except SeloError:
            self._restore(snapshot)
            raise
        except Exception:  # noqa: BLE001
            self._restore(snapshot)
            raise SeloError("bad_ciphertext") from None

    def _skip(self, until: int) -> None:
        if self._state.ckr is None:
            return
        if until - self._state.nr > MAX_SKIP:
            raise SeloError("ratchet_skip", "mensagens puladas demais")
        while self._state.nr < until:
            self._state.ckr, mk = kdf_ck(self._state.ckr)
            self._state.skipped[(self._state.dhr, self._state.nr)] = mk
            self._state.nr += 1
        while len(self._state.skipped) > self._state.max_stored:
            self._state.skipped.pop(next(iter(self._state.skipped)))

    def _dh_ratchet(self, dh: bytes) -> None:
        st = self._state
        st.pn, st.ns, st.nr = st.ns, 0, 0
        st.dhr = dh
        st.rk, st.ckr = kdf_rk(st.rk, x25519_dh(st.dhs, st.dhr))
        st.dhs = x25519_generate()
        st.rk, st.cks = kdf_rk(st.rk, x25519_dh(st.dhs, st.dhr))

    # -- persistencia ---------------------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return self._state.to_dict()

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Ratchet:
        return cls(state=RatchetState.from_dict(d))

    def _snapshot(self) -> RatchetState:
        return self._state.snapshot()

    def _restore(self, snapshot: RatchetState) -> None:
        self._state = snapshot


def _parse_hdr(hdr: Any) -> tuple[bytes, int, int]:
    header = RatchetHeader.from_dict(hdr)
    return header.dh, header.pn, header.n
