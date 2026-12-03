"""Conversa da demo: a chave mostrada e mesmo a que cifra a mensagem, e muda a cada uma."""

import json
import unittest

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from demo.chat import Chat
from selo.crypto.primitives import unb64u
from selo.crypto.ratchet import message_key_material
from selo.escrow import capsule_digest
from selo.sessions import _ad_base


class ChatTest(unittest.TestCase):
    def setUp(self):
        self.chat = Chat()
        self.addCleanup(self.chat.stop)

    def test_shown_key_opens_the_message_and_is_never_reused(self):
        keys = set()
        turns = ["alice", "bob", "bob", "alice", "alice", "bob"]
        for i, sender in enumerate(turns):
            text = f"olá, mensagem {i}"
            out = self.chat.send(sender, text)
            self.assertEqual(out["received"], text)
            self.assertEqual(out["sender_key"], out["receiver_key"])
            keys.add(out["sender_key"])

            msg, mk = self.chat.agents[sender].sessions.used[0]
            ad = _ad_base(msg["sid"], "i2r", msg["hdr"]) + capsule_digest(None)
            nonce = message_key_material(mk)[1]
            shown = ChaCha20Poly1305(bytes.fromhex(out["sender_key"]))
            plain = json.loads(shown.decrypt(nonce, unb64u(out["wire"]), ad))
            parts = plain["rpc"]["params"]["message"]["parts"]
            self.assertEqual(parts, [{"text": text}])
        self.assertEqual(len(keys), len(turns))


if __name__ == "__main__":
    unittest.main()
