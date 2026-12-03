"""Noise Protocol Framework (rev. 34), DH 25519, cifra ChaChaPoly, hash SHA256.

Implementa CipherState, SymmetricState e HandshakeState (secao 5) e os padroes N, NN, XX e IK
(secao 7). O SELO usa `Noise_IK_25519_ChaChaPoly_SHA256`; os outros padroes existem para
validar a maquina de estados contra mais vetores (tests/vectors/noise_cacophony_...json).
Sem PSK e sem rekey.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric import x25519

from ..errors import SeloError
from .primitives import (
    aead_open,
    aead_seal,
    hmac_sha256,
    sha256,
    x25519_dh,
    x25519_generate,
    x25519_pub,
)

HASHLEN = 32
DHLEN = 32
MAX_MESSAGE = 65535

# Noise handshake tokens (padrao Noise Protocol Framework)
# e = ephemeral key, s = static key
TOKEN_EE = "ee"  # ephemeral-ephemeral DH
TOKEN_SS = "ss"  # static-static DH
TOKEN_ES = "es"  # ephemeral-static DH
TOKEN_SE = "se"  # static-ephemeral DH

PATTERNS = {
    # nome: (pre-mensagens do iniciador, pre-mensagens do respondedor, mensagens)
    "N": ([], ["s"], [["e", TOKEN_ES]]),
    "NN": ([], [], [["e"], ["e", TOKEN_EE]]),
    "XX": ([], [], [["e"], ["e", TOKEN_EE, "s", TOKEN_ES], ["s", TOKEN_SE]]),
    "IK": ([], ["s"], [["e", TOKEN_ES, "s", TOKEN_SS], ["e", TOKEN_EE, TOKEN_SE]]),
}
ONE_WAY = {"N"}


def noise_hkdf(
    chaining_key: bytes, input_key_material: bytes, num_outputs: int
) -> tuple[bytes, ...]:
    """HKDF especificada pelo Noise (secao 4.3): retorna 2 ou 3 chaves de 32 bytes."""
    temp_key = hmac_sha256(chaining_key, input_key_material)
    output1 = hmac_sha256(temp_key, b"\x01")
    output2 = hmac_sha256(temp_key, output1 + b"\x02")
    if num_outputs == 2:
        return output1, output2
    output3 = hmac_sha256(temp_key, output2 + b"\x03")
    return output1, output2, output3


class CipherState:
    """Estado de cifra Noise: chave simetrica (`k`) e contador de nonce (`n`)."""

    def __init__(self, key: bytes | None = None) -> None:
        self.k: bytes | None = key
        self.n: int = 0

    def has_key(self) -> bool:
        return self.k is not None

    def _nonce(self) -> bytes:
        if self.n >= 2**64 - 1:
            raise SeloError("noise_nonce_exhausted")
        return b"\x00" * 4 + self.n.to_bytes(8, "little")

    def encrypt_with_ad(self, associated_data: bytes, plaintext: bytes) -> bytes:
        if self.k is None:
            return plaintext
        ciphertext = aead_seal(self.k, self._nonce(), associated_data, plaintext)
        self.n += 1
        return ciphertext

    def decrypt_with_ad(self, associated_data: bytes, ciphertext: bytes) -> bytes:
        if self.k is None:
            return ciphertext
        plaintext = aead_open(self.k, self._nonce(), associated_data, ciphertext)
        self.n += 1
        return plaintext


class SymmetricState:
    """Estado simetrico Noise: hash de transcricao (`h`), chave de cadeia (`ck`) e cifra (`cs`)."""

    def __init__(self, protocol_name: bytes) -> None:
        self.h = (
            protocol_name.ljust(HASHLEN, b"\x00")
            if len(protocol_name) <= HASHLEN
            else sha256(protocol_name)
        )
        self.ck = self.h
        self.cs = CipherState()

    def mix_key(self, input_key_material: bytes) -> None:
        self.ck, temp_key = noise_hkdf(self.ck, input_key_material, 2)
        self.cs = CipherState(temp_key[:32])

    def mix_hash(self, data: bytes) -> None:
        self.h = sha256(self.h, data)

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        ciphertext = self.cs.encrypt_with_ad(self.h, plaintext)
        self.mix_hash(ciphertext)
        return ciphertext

    def decrypt_and_hash(self, ciphertext: bytes) -> bytes:
        plaintext = self.cs.decrypt_with_ad(self.h, ciphertext)
        self.mix_hash(ciphertext)
        return plaintext

    def split(self) -> tuple[CipherState, CipherState]:
        key1, key2 = noise_hkdf(self.ck, b"", 2)
        return CipherState(key1[:32]), CipherState(key2[:32])


class HandshakeState:
    """Maquina de estados do handshake Noise (`s`/`e` locais, `rs`/`re` remotos).

    `e` pode ser fixado apenas para vetores de teste deterministicos.
    """

    def __init__(
        self,
        pattern: str,
        initiator: bool,
        prologue: bytes = b"",
        s: x25519.X25519PrivateKey | None = None,
        e: x25519.X25519PrivateKey | None = None,
        rs: bytes | None = None,
        re: bytes | None = None,
    ) -> None:
        if pattern not in PATTERNS:
            raise SeloError("noise_pattern", pattern)
        self.pattern = pattern
        self.initiator = initiator
        self.name = f"Noise_{pattern}_25519_ChaChaPoly_SHA256".encode()
        self.symmetric_state = SymmetricState(self.name)
        self.ss = self.symmetric_state  # compatibilidade com nomenclatura Noise
        self.s, self.e, self.rs, self.re = s, e, rs, re
        self._preset_ephemeral = e
        self.symmetric_state.mix_hash(prologue)
        pre_initiator, pre_responder, self.messages = PATTERNS[pattern]
        self._mix_pre_messages(pre_initiator, pre_responder)
        self.message_index = 0
        self.result: tuple[CipherState, CipherState] | None = None

    def _mix_pre_messages(
        self, pre_initiator: list[str], pre_responder: list[str]
    ) -> None:
        for owner_is_initiator, tokens in (
            (True, pre_initiator),
            (False, pre_responder),
        ):
            for token in tokens:
                is_local = owner_is_initiator == self.initiator
                if token == "s":
                    key = x25519_pub(self.s) if is_local else self.rs
                elif token == "e":
                    key = x25519_pub(self.e) if is_local else self.re
                else:
                    raise SeloError("noise_pattern", token)
                if key is None:
                    raise SeloError("noise_missing_key", f"pre-mensagem {token}")
                self.symmetric_state.mix_hash(key)

    @property
    def h(self) -> bytes:
        return self.symmetric_state.h

    @property
    def ck(self) -> bytes:
        return self.symmetric_state.ck

    @property
    def idx(self) -> int:
        return self.message_index

    def my_turn(self) -> bool:
        return (self.message_index % 2 == 0) == self.initiator

    def finished(self) -> bool:
        return self.message_index >= len(self.messages)

    def _dh_operands(
        self, token: str
    ) -> tuple[x25519.X25519PrivateKey | None, bytes | None]:
        pairs: dict[str, tuple[x25519.X25519PrivateKey | None, bytes | None]] = {
            TOKEN_EE: (self.e, self.re),
            TOKEN_SS: (self.s, self.rs),
            TOKEN_ES: (self.e, self.rs) if self.initiator else (self.s, self.re),
            TOKEN_SE: (self.s, self.re) if self.initiator else (self.e, self.rs),
        }
        if token not in pairs:
            raise SeloError("noise_pattern", token)
        return pairs[token]

    def _dh(self, token: str) -> bytes:
        local_key, remote_key = self._dh_operands(token)
        return x25519_dh(local_key, remote_key)

    def _maybe_split(self) -> None:
        self.message_index += 1
        if self.finished():
            self.result = self.symmetric_state.split()

    def write_message(self, payload: bytes = b"") -> bytes:
        if self.finished() or not self.my_turn():
            raise SeloError("noise_state", "nao e a vez de escrever")
        output = bytearray()
        for token in self.messages[self.message_index]:
            if token == "e":
                if self.e is None or self._preset_ephemeral is None:
                    self.e = x25519_generate()
                self._preset_ephemeral = None
                ephemeral_pub = x25519_pub(self.e)
                output += ephemeral_pub
                self.symmetric_state.mix_hash(ephemeral_pub)
            elif token == "s":
                output += self.symmetric_state.encrypt_and_hash(x25519_pub(self.s))
            else:
                self.symmetric_state.mix_key(self._dh(token))
        output += self.symmetric_state.encrypt_and_hash(payload)
        if len(output) > MAX_MESSAGE:
            raise SeloError("noise_too_large")
        self._maybe_split()
        return bytes(output)

    def read_message(self, message: bytes) -> bytes:
        if self.finished() or self.my_turn():
            raise SeloError("noise_state", "nao e a vez de ler")
        if len(message) > MAX_MESSAGE:
            raise SeloError("noise_too_large")
        offset = 0
        for token in self.messages[self.message_index]:
            if token == "e":
                if len(message) < offset + DHLEN:
                    raise SeloError("noise_short")
                self.re = message[offset : offset + DHLEN]
                offset += DHLEN
                self.symmetric_state.mix_hash(self.re)
            elif token == "s":
                chunk_len = DHLEN + (16 if self.symmetric_state.cs.has_key() else 0)
                if len(message) < offset + chunk_len:
                    raise SeloError("noise_short")
                self.rs = self.symmetric_state.decrypt_and_hash(
                    message[offset : offset + chunk_len]
                )
                offset += chunk_len
            else:
                self.symmetric_state.mix_key(self._dh(token))
        payload = self.symmetric_state.decrypt_and_hash(message[offset:])
        self._maybe_split()
        return payload

    def transport(self) -> tuple[CipherState, CipherState]:
        """(envio, recebimento) deste lado, apos o fim do handshake."""
        if self.result is None:
            raise SeloError("noise_state", "handshake incompleto")
        send_cipher, recv_cipher = self.result
        return (send_cipher, recv_cipher) if self.initiator else (recv_cipher, send_cipher)


def one_way(pattern: str) -> bool:
    return pattern in ONE_WAY


__all__: list[str] = [
    "CipherState",
    "HandshakeState",
    "SymmetricState",
    "noise_hkdf",
    "one_way",
]
