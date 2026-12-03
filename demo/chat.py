"""Conversa entre Alice e Bob com a chave de cada mensagem a mostra (python -m demo.chat).

Os dois sidecars sao reais e conversam por HTTP, mas rodam neste processo: so assim a demo
alcanca as chaves. O SELO nao tem nenhuma opcao para mostra-las.
"""

from __future__ import annotations

import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

from demo.__main__ import completed, error_code, parse_args, serve
from selo.crypto.ratchet import Ratchet, kdf_ck, message_key_material
from selo.keystore import MemoryKeyStore
from selo.net import HttpServer, Request, Response
from selo.peers import PeerTrust
from selo.sessions import Session, SessionManager
from selo.sidecar import Sidecar
from tests.inproc import send_message

PAGE = Path(__file__).with_name("chat.html")


class OpenSessions(SessionManager):
    """Sessoes normais, que tambem anotam a chave usada em cada mensagem."""

    def __init__(self, sidecar: Sidecar) -> None:
        super().__init__(sidecar)
        self.used: list[tuple[dict[str, Any], bytes]] = []

    def seal(self, s: Session, payload: dict[str, Any], trust: PeerTrust) -> dict[str, Any]:
        with s.lock:
            chain = s.ratchet.cks
            msg = super().seal(s, payload, trust)
        self.used.append((msg, kdf_ck(chain)[1]))
        return msg

    def open(self, s: Session, msg: Any, trust: PeerTrust) -> dict[str, Any]:
        with s.lock:
            before = Ratchet.from_dict(s.ratchet.to_dict())
            payload = super().open(s, msg, trust)
        self.used.append((msg, before.receive_key(msg["hdr"])))
        return payload


class Agent(Sidecar):
    """Um agente simulado e o seu sidecar."""

    sessions: OpenSessions

    def __init__(self, name: str, tmp: str) -> None:
        self.inbox: list[str] = []
        self.app = HttpServer("127.0.0.1", 0, self.receive).start()
        cfg = {
            "name": name,
            "state_dir": f"{tmp}/{name}",
            "agent": {"url": f"http://127.0.0.1:{self.app.port}/"},
            "local": {"mode": "http"},
        }
        super().__init__(cfg, keystore=MemoryKeyStore())
        self.start()

    def _extensions_init(self) -> None:
        self.sessions = OpenSessions(self)

    def receive(self, req: Request) -> Response:
        self.inbox.append(req.json()["params"]["message"]["parts"][0]["text"])
        return Response(200, completed())

    def say(self, peer: Agent, text: str) -> dict[str, Any]:
        info, _trust = self.peers.get(peer.base_url)
        self.sessions._ensure_session(info)
        return self.call(peer.base_url, send_message(text))

    def stop(self) -> None:
        super().stop()
        self.app.stop()


class Chat:
    def __init__(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="selo-chat-", ignore_cleanup_errors=True)
        self.agents = {name: Agent(name, self.tmp.name) for name in ("alice", "bob")}
        self.lock = threading.Lock()

    def send(self, sender: str, text: str) -> dict[str, Any]:
        src = self.agents[sender]
        dst = self.agents["bob" if sender == "alice" else "alice"]
        with self.lock:
            src.sessions.used.clear()
            dst.sessions.used.clear()
            err = error_code(src.say(dst, text))
            if err:
                return {"error": err}
            # A primeira anotacao de cada lado e o pedido; a segunda, a confirmacao.
            (wire, sent_mk), (_wire, got_mk) = src.sessions.used[0], dst.sessions.used[0]
            return {
                "from": sender,
                "sent": text,
                "received": dst.inbox[-1],
                "wire": wire["ct"],
                "sender_key": message_key_material(sent_mk)[0].hex(),
                "receiver_key": message_key_material(got_mk)[0].hex(),
            }

    def handle(self, req: Request) -> Response:
        if req.method == "GET" and req.path == "/":
            return Response(200, PAGE.read_bytes(), "text/html; charset=utf-8")
        if req.method == "POST" and req.path == "/send":
            body = req.json()
            out = self.send(body["from"], body["text"])
            return Response(502 if "error" in out else 200, out)
        return Response(404, {"error": "not_found"})

    def stop(self) -> None:
        for agent in self.agents.values():
            agent.stop()
        self.tmp.cleanup()


def main() -> None:
    args = parse_args("python -m demo.chat", "Conversa entre Alice e Bob com as chaves a mostra")
    chat = Chat()
    try:
        serve(chat.handle, args)
    finally:
        chat.stop()


if __name__ == "__main__":
    sys.exit(main())
