"""Unit tests for the #34-#38 standards refactoring.

Covers domain value types (#34), data clump abstractions (#35), orchestration
tell-don't-ask helpers (#36), speculative-generality / middle-man cleanups
(#37), and net/noise/policy/card/CLI/JCS fixes (#38).
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest import mock

from selo import __main__ as cli
from selo import card, envelope, jcs, net, policy
from selo.crypto.primitives import (
    AgentId,
    Ed25519PublicKey,
    Nonce,
    Signature,
    SymmetricKey,
    X25519PublicKey,
    b64u,
    ed25519_generate,
    ed25519_pub,
    x25519_generate,
    x25519_pub,
)
from selo.crypto.ratchet import Ratchet, RatchetHeader, RatchetState
from selo.errors import SeloError
from selo.identity import Identity, derive_agent_id
from selo.keystore import KeyStore, MemoryKeyStore, open_keystore
from selo.org import AuditLog, Organization
from selo.push import PushConfig, PushEndpoint, PushNotification
from selo.store import InboundPushRegistration, OutboundPushTarget, Store


class PrimitiveValueTypesTest(unittest.TestCase):
    def test_key_signature_nonce_and_agent_id_validation(self) -> None:
        ed_pub = ed25519_pub(ed25519_generate())
        x_pub = x25519_pub(x25519_generate())
        self.assertIsInstance(ed_pub, Ed25519PublicKey)
        self.assertIsInstance(x_pub, X25519PublicKey)
        self.assertEqual(Ed25519PublicKey.from_b64u(ed_pub.to_b64u()), ed_pub)
        self.assertEqual(X25519PublicKey.from_b64u(x_pub.to_b64u()), x_pub)

        self.assertEqual(len(SymmetricKey(b"k" * 32)), 32)
        self.assertEqual(len(Signature(b"s" * 64)), 64)
        self.assertEqual(len(Nonce(b"n" * 12)), 12)
        agent_id = derive_agent_id(ed_pub)
        self.assertIsInstance(agent_id, AgentId)

        with self.assertRaises(SeloError) as cm:
            Ed25519PublicKey(b"short")
        self.assertEqual(cm.exception.code, "bad_key")

        # Reject non-bytes inputs such as int (bytes(32) would silently yield 32 zero bytes)
        with self.assertRaises(SeloError) as cm:
            SymmetricKey(32)  # type: ignore[arg-type]
        self.assertEqual(cm.exception.code, "bad_key")
        with self.assertRaises(SeloError) as cm:
            Nonce(12)  # type: ignore[arg-type]
        self.assertEqual(cm.exception.code, "bad_nonce")

        with self.assertRaises(SeloError) as cm:
            Signature(b"short")
        self.assertEqual(cm.exception.code, "bad_signature")

        with self.assertRaises(SeloError) as cm:
            Nonce(b"short")
        self.assertEqual(cm.exception.code, "bad_nonce")

        with self.assertRaises(SeloError) as cm:
            AgentId("not-a-selo-id")
        self.assertEqual(cm.exception.code, "bad_agent_id")

    def test_push_domain_types_and_store_roundtrip(self) -> None:
        ep = PushEndpoint.parse("https://agent.example/selo/v1/push/abcdefghijklmnop")
        self.assertEqual(ep.base_url, "https://agent.example")
        self.assertEqual(ep.ref, "abcdefghijklmnop")
        self.assertEqual(
            ep.url, "https://agent.example/selo/v1/push/abcdefghijklmnop"
        )

        cfg = PushConfig.from_raw({"url": "http://127.0.0.1:9000/hook", "token": "t1"})
        self.assertFalse(cfg.is_selo_endpoint)
        cfg.validate_local_webhook()

        remote_cfg = PushConfig(url="https://remote.example/hook")
        with self.assertRaises(SeloError) as cm:
            remote_cfg.validate_local_webhook()
        self.assertEqual(cm.exception.code, "push_destination_denied")

        notif = PushNotification(ref="ref12345678901234", token="tok", payload={"k": 1})
        parsed = PushNotification.from_wire(notif.to_wire(), expected_ref=notif.ref)
        self.assertEqual(parsed, notif)

        store = Store(":memory:")
        try:
            store.add_push_out("ref1", "http://127.0.0.1:1/w", "selo:srv", 100)
            out_target = store.get_push_out("ref1")
            self.assertEqual(
                out_target, OutboundPushTarget("http://127.0.0.1:1/w", "selo:srv")
            )
            store.add_push_in(
                "pid1",
                "https://dest.example",
                "selo:dest",
                "ref1",
                "tok",
                "selo:peer",
                100,
            )
            in_reg = store.get_push_in("pid1")
            self.assertEqual(
                in_reg,
                InboundPushRegistration(
                    "https://dest.example", "selo:dest", "ref1", "tok", "selo:peer"
                ),
            )
        finally:
            store.close()


class DataClumpsTest(unittest.TestCase):
    def test_ratchet_header_and_state_roundtrip(self) -> None:
        sk = b"\x11" * 32
        bob_kp = x25519_generate()
        alice = Ratchet.init_alice(sk, x25519_pub(bob_kp))
        hdr, _mk = alice.next_send_header()
        self.assertIsInstance(hdr, RatchetHeader)
        self.assertEqual(RatchetHeader.from_dict(hdr.to_dict()), hdr)

        state = RatchetState.from_dict(alice.to_dict())
        self.assertEqual(state.ns, 1)
        self.assertEqual(state.to_dict(), alice.to_dict())

    def test_envelope_context_signing_and_verification(self) -> None:
        now = 1_700_000_000
        alice = Identity.generate(now)
        bob = Identity.generate(now)
        bob_info = card.verify_card(
            card.build_card(bob, "https://bob.example", name="bob", iat=now), now=now
        )
        alice_info = card.verify_card(
            card.build_card(alice, "https://alice.example", name="alice", iat=now),
            now=now,
        )
        wire = envelope.seal(
            sender=alice,
            sender_card_url="https://alice.example",
            recipient=bob_info,
            body={"rpc": {"jsonrpc": "2.0", "id": 1, "method": "Ping"}},
            t="req",
            now=now,
        )
        ctx = envelope.EnvelopeContext.from_wire(wire, wire["h"])
        ctx.verify_signature(alice_info.sig_pub)
        with self.assertRaises(SeloError) as cm:
            ctx.verify_signature(bob_info.sig_pub)
        self.assertEqual(cm.exception.code, "bad_signature")


class OrchestrationAndCleanupTest(unittest.TestCase):
    def test_card_refresh_helper_and_card_info_queries(self) -> None:
        now = 1_700_000_000
        ident = Identity.generate(now)
        raw_card = card.build_card(
            ident, "https://a.example", name="a", iat=now, validity=1000
        )
        self.assertFalse(card.card_needs_refresh(raw_card, now + 499))
        self.assertTrue(card.card_needs_refresh(raw_card, now + 500))
        info = card.verify_card(raw_card, now=now)
        self.assertEqual(info.seq, 0)
        self.assertTrue(info.is_key_usable(0, now))
        self.assertTrue(ident.is_key_usable(0, now))
        self.assertEqual(info.sig_pub_for(0), info.sig_pub)
        self.assertEqual(info.agree_pub_for(0), info.agree_pub)

    def test_org_load_enforces_audit_log_integrity(self) -> None:
        tmp = tempfile.mkdtemp(prefix="selo-audit-tamper-")
        ks = MemoryKeyStore()
        org = Organization.create("acme", "https://acme.example/revocations", True)
        ks.store("org_master", org.master)
        org.audit.append({"auditor": "alice", "reason": "check", "digest": "d1", "t": 1})
        org.save_state(tmp)

        loaded = Organization.load(tmp, ks)
        self.assertTrue(loaded.audit.verify())

        audit_path = os.path.join(tmp, "audit.jsonl")
        with open(audit_path, encoding="utf-8") as fh:
            rec = json.loads(fh.readline())
        rec["reason"] = "tampered"
        with open(audit_path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")

        self.assertFalse(AuditLog.load(audit_path).verify())
        # Default load stays available for revocation serving; verify_audit=True fails closed
        reloaded = Organization.load(tmp, ks)
        self.assertFalse(reloaded.audit.verify())
        with self.assertRaises(SeloError) as cm:
            Organization.load(tmp, ks, verify_audit=True)
        self.assertEqual(cm.exception.code, "audit_tampered")

    def test_keystore_abc_and_factory(self) -> None:
        with self.assertRaises(TypeError):
            KeyStore()  # type: ignore[abstract]
        ks = open_keystore("memory", tempfile.mkdtemp(), "acc")
        self.assertIsInstance(ks, MemoryKeyStore)

    def test_standards_38_policy_cli_net_timeout_and_jcs(self) -> None:
        # PolicyHook / NullPolicyHook names & backwards-compatible aliases
        self.assertIs(policy.Hook, policy.PolicyHook)
        self.assertIs(policy.NullHook, policy.NullPolicyHook)
        seen = []
        hook = policy.PolicyHook(lambda ev: seen.append(ev), "test:cb")
        hook.check("inbound", "request", "selo:peer", None, {"method": "GetTask"})
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].method, "GetTask")

        # Single-source CLI registry
        self.assertEqual(
            {spec.name for spec in cli.COMMAND_SPECS},
            set(cli.COMMANDS),
        )
        parsed = cli._build_parser().parse_args(["whoami", "--config", "cfg.json"])
        self.assertEqual(parsed.cmd, "whoami")

        # HttpClient forwards caller timeout to _conn
        client = net.HttpClient(timeout=30.0)
        captured_timeouts: list[float | None] = []
        fake_resp = mock.MagicMock()
        fake_resp.status = 200
        fake_resp.read.return_value = b"{}"
        fake_resp.getheaders.return_value = []
        fake_conn = mock.MagicMock()
        fake_conn.getresponse.return_value = fake_resp

        def fake_builder(_u: object, t: float) -> object:
            captured_timeouts.append(t)
            return fake_conn

        client._conn_builders["http"] = fake_builder
        status, _hdrs, _raw = client.request("GET", "http://127.0.0.1:8080/x", timeout=2.5)
        self.assertEqual(status, 200)
        self.assertEqual(captured_timeouts, [2.5])

        # JCS canonicalizes numbers with leading zeros identically and preserves deep nesting
        self.assertEqual(jcs.number(0.000125), "0.000125")
        self.assertEqual(jcs.canonicalize({"b": [1, 2], "a": True}), b'{"a":true,"b":[1,2]}')
        deep_obj: dict[str, object] = {}
        cur_obj = deep_obj
        for _ in range(400):
            nxt: dict[str, object] = {}
            cur_obj["a"] = nxt
            cur_obj = nxt
        self.assertTrue(jcs.canonicalize(deep_obj).startswith(b'{"a":{"a":'))

        deep_list: list[object] = []
        cur_list = deep_list
        for _ in range(400):
            nxt_l: list[object] = []
            cur_list.append(nxt_l)
            cur_list = nxt_l
        self.assertTrue(jcs.canonicalize(deep_list).startswith(b"[[[["))

        # HttpClient closes connection even on non-HTTP exceptions
        err_conn = mock.MagicMock()
        err_conn.request.side_effect = RuntimeError("boom")
        client._conn_builders["http"] = lambda _u, _t: err_conn
        with self.assertRaises(RuntimeError):
            client.request("GET", "http://127.0.0.1:8080/x")
        err_conn.close.assert_called_once()

        # RefAgent handles unhashable/non-string method cleanly as -32601
        from selo.refagent import RefAgent

        agent = RefAgent("test")
        for bad_method in (["x"], {"a": 1}, 123, None):
            req = net.Request(
                "POST",
                "/",
                {},
                {},
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": bad_method}).encode(),
                "127.0.0.1",
            )
            resp = agent.handle(req)
            self.assertEqual(resp.status, 200)
            payload = json.loads(resp.body)
            self.assertEqual(payload["error"]["code"], -32601)

    def test_noise_keyword_argument_compatibility(self) -> None:
        from selo.crypto.noise import CipherState, SymmetricState, noise_hkdf

        k1, k2 = noise_hkdf(ck=b"\x01" * 32, ikm=b"\x02" * 32, n=2)
        self.assertEqual(len(k1), 32)
        self.assertEqual(len(k2), 32)
        k1_3, k2_3, k3_3 = noise_hkdf(ck=b"\x01" * 32, ikm=b"\x02" * 32, n=3)
        self.assertEqual((k1_3, k2_3), (k1, k2))
        self.assertEqual(len(k3_3), 32)

        empty_cs = CipherState(k=None)
        self.assertFalse(empty_cs.has_key())
        self.assertEqual(empty_cs.encrypt_with_ad(ad=b"ad", pt=b"plain"), b"plain")
        self.assertEqual(empty_cs.decrypt_with_ad(ad=b"ad", ct=b"plain"), b"plain")

        enc = CipherState(k=k1)
        dec = CipherState(k=k1)
        ct = enc.encrypt_with_ad(ad=b"hdr", pt=b"hello")
        self.assertEqual(dec.decrypt_with_ad(ad=b"hdr", ct=ct), b"hello")

        ss_send = SymmetricState(protocol_name=b"Noise_XX_25519_ChaChaPoly_SHA256")
        ss_recv = SymmetricState(protocol_name=b"Noise_XX_25519_ChaChaPoly_SHA256")
        ss_send.mix_key(ikm=b"\x03" * 32)
        ss_recv.mix_key(ikm=b"\x03" * 32)
        wire = ss_send.encrypt_and_hash(pt=b"secret")
        self.assertEqual(ss_recv.decrypt_and_hash(ct=wire), b"secret")
        self.assertEqual(ss_send.h, ss_recv.h)


    def test_hook_and_handshake_keep_their_public_surface(self) -> None:
        from selo.crypto.noise import HandshakeState
        from selo.policy import Hook

        def allow(event):
            return None

        def deny(event):
            raise RuntimeError("x")

        hook = Hook(fn=allow, name="audit")
        self.assertIs(hook.fn, allow)
        self.assertEqual(hook.name, "audit")
        self.assertEqual(Hook(allow).name, "")
        hook.fn, hook.name = deny, "other"  # both were plain attributes
        self.assertEqual(hook.name, "other")
        with self.assertRaises(SeloError):  # the assigned callable is the one used
            hook.check("inbound", "request", "peer", None, {"method": "m"})

        self.assertIsInstance(HandshakeState.idx, property)
        self.assertIsNotNone(HandshakeState.idx.fset)

if __name__ == "__main__":
    unittest.main()
