"""Envelope de um tiro (especificacao, secao 8): HPKE para o destinatario + assinatura Ed25519.

(enc, ctx) = HPKE.SetupBaseS(agree_pub do destinatario, info="selo/1/envelope")
ct         = ctx.Seal(aad=JCS(h), pt=JCS(corpo))
sig        = Ed25519(remetente, "selo/1/envelope" 0x00 || SHA256(JCS(h)) || enc || SHA256(ct)
                                || SHA256(JCS(escrow) ou ""))
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from . import PROTOCOL, jcs
from .card import CLOCK_SKEW, CardInfo
from .crypto import hpke
from .crypto.primitives import b64u, ed25519_verify, sha256, unb64u
from .errors import SeloError
from .escrow import EscrowTarget, capsule_digest, check_capsule_shape, make_capsule
from .identity import Identity

INFO = b"selo/1/envelope"
SIG_DOMAIN = b"selo/1/envelope\x00"
MAX_BODY = 256 * 1024
DEFAULT_TTL = 60
MAX_TTL = 300
TYPES = ("req", "resp", "push")
BASE_FIELDS = {
    "v",
    "t",
    "sender",
    "sender_card",
    "sender_seq",
    "recipient",
    "recipient_seq",
    "msg",
    "iat",
    "exp",
}


@dataclass(frozen=True)
class EnvelopeContext:
    """Agrupa os componentes criptograficos de um envelope para assinatura e decifragem."""

    header: dict[str, Any]
    aad: bytes
    enc: bytes
    ciphertext: bytes
    capsule: dict[str, Any] | None = None
    signature: bytes = b""

    def signing_input(self) -> bytes:
        return (
            SIG_DOMAIN
            + sha256(self.aad)
            + self.enc
            + sha256(self.ciphertext)
            + capsule_digest(self.capsule)
        )

    def verify_signature(self, sig_pub: bytes) -> None:
        if not ed25519_verify(sig_pub, self.signature, self.signing_input()):
            raise SeloError("bad_signature")

    @classmethod
    def from_wire(cls, env: dict[str, Any], header: dict[str, Any]) -> EnvelopeContext:
        aad = jcs.canonicalize(header)
        enc = unb64u(env["enc"])
        ciphertext = unb64u(env["ct"])
        if len(ciphertext) > MAX_BODY:
            raise SeloError("body_too_large")
        return cls(
            header=header,
            aad=aad,
            enc=enc,
            ciphertext=ciphertext,
            capsule=env.get("escrow"),
            signature=unb64u(env["sig"]),
        )


@dataclass
class Opened:
    header: dict[str, Any]
    body: dict[str, Any]
    sender: CardInfo
    digest: str


def seal(
    *,
    sender: Identity,
    sender_card_url: str,
    recipient: CardInfo,
    body: dict[str, Any],
    t: str,
    now: float,
    ttl: int = DEFAULT_TTL,
    re: str | None = None,
    escrow: EscrowTarget | None = None,
    _fixed: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Sela um envelope. `_fixed` ({"msg": bytes, "eph": X25519PrivateKey}) existe so para
    gerar vetores de teste deterministicos; nunca use em producao."""
    if t not in TYPES or (t == "resp") != (re is not None):
        raise SeloError("bad_envelope", "tipo/re")
    if not 0 < ttl <= MAX_TTL:
        raise SeloError("bad_ttl")
    plaintext = jcs.canonicalize(body)
    if len(plaintext) > MAX_BODY - 4096:
        raise SeloError("body_too_large")
    iat = int(now)
    h: dict[str, Any] = {
        "v": PROTOCOL,
        "t": t,
        "sender": sender.agent_id,
        "sender_card": sender_card_url,
        "sender_seq": sender.seq,
        "recipient": recipient.agent_id,
        "recipient_seq": recipient.kel.seq,
        "msg": b64u(_fixed["msg"] if _fixed else os.urandom(16)),
        "iat": iat,
        "exp": iat + ttl,
    }
    if re is not None:
        h["re"] = re
    aad = jcs.canonicalize(h)
    enc, ctx = hpke.setup_base_s(
        recipient.agree_pub, INFO, _fixed["eph"] if _fixed else None
    )
    capsule = make_capsule(escrow, aad, ctx.key + ctx.base_nonce) if escrow else None
    ct = ctx.seal(aad, plaintext)
    envelope_ctx = EnvelopeContext(
        header=h, aad=aad, enc=enc, ciphertext=ct, capsule=capsule
    )
    sig = sender.sig_key.sign(envelope_ctx.signing_input())
    env: dict[str, Any] = {"h": h, "enc": b64u(enc), "ct": b64u(ct), "sig": b64u(sig)}
    if capsule is not None:
        env["escrow"] = capsule
    return env


def peek(env: Any) -> dict[str, Any]:
    """Valida a forma e devolve o cabecalho, ainda NAO autenticado."""
    if not isinstance(env, dict) or not (
        {"h", "enc", "ct", "sig"} <= set(env) <= {"h", "enc", "ct", "sig", "escrow"}
    ):
        raise SeloError("bad_envelope", "forma")
    h = env["h"]
    if not isinstance(h, dict):
        raise SeloError("bad_envelope", "cabecalho")
    t = h.get("t")
    expected = BASE_FIELDS | ({"re"} if t == "resp" else set())
    if set(h) != expected or t not in TYPES or h["v"] != PROTOCOL:
        raise SeloError("bad_envelope", "campos do cabecalho")
    for k in ("sender_seq", "recipient_seq", "iat", "exp"):
        if type(h[k]) is not int:
            raise SeloError("bad_envelope", k)
    for k in ("sender", "sender_card", "recipient", "msg") + (
        ("re",) if t == "resp" else ()
    ):
        if not isinstance(h[k], str) or not h[k]:
            raise SeloError("bad_envelope", k)
    for k in ("enc", "ct", "sig"):
        if not isinstance(env[k], str):
            raise SeloError("bad_envelope", k)
    return h


def check_lifetime(h: dict[str, Any], now: float) -> None:
    if not (
        abs(now - h["iat"]) <= CLOCK_SKEW
        and now < h["exp"]
        and 0 < h["exp"] - h["iat"] <= MAX_TTL
    ):
        raise SeloError(
            "invalid_lifetime", f"iat={h['iat']} exp={h['exp']} now={int(now)}"
        )


def open_envelope(
    env: Any,
    *,
    me: Identity,
    now: float,
    resolve_sender: Callable[[dict[str, Any]], CardInfo],
    replay: Callable[[str, str, int], None],
    escrow_org: Callable[[CardInfo], str | None] = lambda _c: None,
    expect_type: str | None = None,
    get_cached_sender_key: Callable[[dict[str, Any]], bytes | None] | None = None,
) -> Opened:
    """Verifica e decifra na ordem da especificacao (8.3). Qualquer falha levanta SeloError.

    `resolve_sender(h)` busca, verifica e aplica a politica de confianca ao Card do remetente.
    `replay(sender, msg, exp)` levanta `replay` se o par ja foi visto (e o registra).
    `get_cached_sender_key(h)` opcional: retorna a chave de assinatura do remetente a partir
    do cache local (sem busca de rede) para verificar a assinatura ANTES de buscar o Card.
    Se retorna None (ex.: TOFU), o comportamento atual e mantido: busca o Card primeiro.
    """
    h = peek(env)
    if expect_type is not None and h["t"] != expect_type:
        raise SeloError("bad_envelope", "tipo inesperado")
    if h["recipient"] != me.agent_id:
        raise SeloError("wrong_recipient")
    agree_sk = me.agree_key_for(h["recipient_seq"], now)
    check_lifetime(h, now)

    ctx: EnvelopeContext | None = None
    # Tenta verificar a assinatura com chave em cache ANTES de buscar o Card (secao 8.3, ordem 5 antes de 4 para agentes conhecidos)
    cached_sig_pub = (
        get_cached_sender_key(h) if get_cached_sender_key is not None else None
    )
    if cached_sig_pub is not None:
        ctx = EnvelopeContext.from_wire(env, h)
        ctx.verify_signature(cached_sig_pub)

    sender = resolve_sender(h)
    if sender.agent_id != h["sender"]:
        raise SeloError("identity_mismatch")
    if not sender.kel.key_usable(h["sender_seq"], now, h["iat"]):
        raise SeloError("bad_signature", "chave do remetente fora da janela")

    # Se nao verificamos com chave em cache, verifica agora com a chave do Card resolvido
    if ctx is None:
        ctx = EnvelopeContext.from_wire(env, h)
        ctx.verify_signature(sender.kel.entry(h["sender_seq"]).sig_pub)

    replay(h["sender"], h["msg"], h["exp"])
    org = escrow_org(sender)
    if org is not None:
        check_capsule_shape(ctx.capsule, org)
    elif ctx.capsule is not None:
        raise SeloError("bad_envelope", "capsula de escrow inesperada")
    pt = hpke.setup_base_r(ctx.enc, agree_sk, INFO).open(ctx.aad, ctx.ciphertext)
    try:
        body = json.loads(pt)
    except ValueError:
        raise SeloError("bad_payload") from None
    if not isinstance(body, dict):
        raise SeloError("bad_payload")
    return Opened(h, body, sender, b64u(sha256(jcs.canonicalize(env))))
