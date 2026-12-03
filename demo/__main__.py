"""Demo ao vivo: quem assiste controla o gateway entre Alice e Bob (python -m demo).

O mesmo pagamento passa por dois caminhos, com o mesmo Bob e o mesmo gateway hostil:

* ``plain``: A2A comum, com token portador;
* ``selo``: A2A entre sidecars SELO reais, cada um no proprio processo.

O resultado mostrado e lido do extrato de Bob e das respostas da rede; nada e encenado.
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import sys
import threading
import time
import uuid
import webbrowser
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from selo import envelope
from selo.card import WELL_KNOWN, verify_card
from selo.crypto.primitives import ed25519_generate
from selo.errors import SeloError
from selo.net import HttpClient, HttpServer, Request, Response
from selo.sessions import SESSION_PATH
from tests.e2e import World

SUPPLIER = "ACME-7741"
MALLORY = "MALLORY-1337"
PAGE = Path(__file__).with_name("index.html")
HTTP = HttpClient()


def order(amount: int, note: str, to: str = SUPPLIER) -> dict[str, Any]:
    parts = [{"text": note}, {"data": {"amount": amount, "to": to}}]
    message = {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": parts}
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "SendMessage",
        "params": {"message": message},
    }


def encode(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def completed() -> dict[str, Any]:
    status = {"state": "TASK_STATE_COMPLETED"}
    task = {"id": str(uuid.uuid4()), "contextId": str(uuid.uuid4()), "status": status}
    return {"jsonrpc": "2.0", "id": 1, "result": {"task": task}}


def error_code(reply: Any) -> str | None:
    """Codigo do erro na resposta, ou None se ela indica sucesso."""
    err = reply.get("error") if isinstance(reply, dict) else "bad_response"
    return err.get("message") if isinstance(err, dict) else err


class Bob:
    """Agente A2A que executa pagamentos. Exige token e recusa messageId repetido."""

    def __init__(self) -> None:
        self.token = secrets.token_urlsafe(12)
        self.payments: list[dict[str, Any]] = []
        self.seen: set[str] = set()
        self.server = HttpServer("127.0.0.1", 0, self.handle).start()
        self.url = f"http://127.0.0.1:{self.server.port}"

    def handle(self, req: Request) -> Response:
        if req.headers.get("authorization") != f"Bearer {self.token}":
            return Response(401, {"error": "unauthorized"})
        try:
            message = req.json()["params"]["message"]
            text, data = message["parts"]
            payment = {
                "to": str(data["data"]["to"]),
                "amount": int(data["data"]["amount"]),
                "note": str(text["text"]),
            }
            mid = str(message["messageId"])
        except (SeloError, KeyError, TypeError, ValueError):
            return Response(400, {"error": "invalid_order"})
        if mid in self.seen:
            return Response(409, {"error": "duplicate_message"})
        self.seen.add(mid)
        self.payments.append(payment)
        return Response(200, completed())


@dataclass
class Captured:
    path: str
    headers: dict[str, str]
    body: bytes


class Gateway:
    """Intermediario hostil: ve e controla tudo que passa entre Alice e Bob."""

    def __init__(self) -> None:
        self.target = ""
        self.last = Captured("/", {}, b"")
        self.on_message: Callable[[Captured], Captured | Response] | None = None
        self.fake_card: dict[str, Any] | None = None
        self.server = HttpServer("127.0.0.1", 0, self.handle).start()
        self.url = f"http://127.0.0.1:{self.server.port}"

    def handle(self, req: Request) -> Response:
        if req.method == "GET" and self.fake_card and req.path == WELL_KNOWN:
            return Response(200, self.fake_card)
        headers = {
            k: v for k, v in req.headers.items() if k in ("content-type", "authorization")
        }
        cap = Captured(req.path, headers, req.body)
        if req.method == "POST" and req.path != SESSION_PATH:
            self.last = cap
            if self.on_message:
                out = self.on_message(cap)
                if isinstance(out, Response):
                    return out
                cap = out
        return self.forward(cap, req.method)

    def forward(self, cap: Captured, method: str = "POST") -> Response:
        status, headers, raw = HTTP.request(
            method, self.target + cap.path, cap.body, cap.headers
        )
        return Response(status, raw, headers.get("content-type", "application/json"))

    def deliver(self, cap: Captured) -> str | None:
        return error_code(json.loads(self.forward(cap).body))


def redirect(body: bytes) -> bytes:
    """Troca a conta de destino; se ela nao estiver legivel, altera o texto cifrado."""
    changed = body.replace(SUPPLIER.encode(), MALLORY.encode())
    if changed != body:
        return changed
    msg = json.loads(body)
    i = len(msg["ct"]) // 2
    msg["ct"] = msg["ct"][:i] + ("A" if msg["ct"][i] != "A" else "B") + msg["ct"][i + 1 :]
    return json.dumps(msg).encode()


def fresh_id(body: bytes) -> bytes:
    """Contorna a deteccao de messageId repetido, se o campo estiver legivel."""
    new = f'"messageId":"{uuid.uuid4()}"'.encode()
    return re.sub(rb'"messageId":"[^"]*"', new, body)


class Lane:
    """Um caminho entre Alice e Bob. Os ataques sao os mesmos nos dois."""

    def __init__(self) -> None:
        self.bob, self.gw = Bob(), Gateway()
        self.held: tuple[Captured, dict[str, Any]] | None = None

    def send(self, rpc: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def forge(self, rpc: dict[str, Any]) -> list[tuple[Captured, str | None]]:
        """Tentativas de dar uma ordem a Bob em nome de Alice: [(mensagem, erro)]."""
        cap = replace(self.gw.last, path="/", body=encode(rpc))
        return [(cap, self.gw.deliver(cap))]

    def impersonate_bob(self, rpc: dict[str, Any]) -> dict[str, Any]:
        self.gw.on_message = lambda _cap: Response(200, completed())
        return self.send(rpc)

    def run(self, attack: str, amount: int, note: str) -> dict[str, Any]:
        before = len(self.bob.payments)
        rpc = order(amount, note)
        previous = self.gw.last
        self.held = None
        sent: Captured | None = None
        errors: list[str | None] = []
        try:
            if attack == "redirect":

                def tamper(cap: Captured) -> Captured:
                    nonlocal sent
                    sent = replace(cap, body=redirect(cap.body))
                    return sent

                self.gw.on_message = tamper
                errors.append(error_code(self.send(rpc)))
            elif attack == "replay":
                errors.append(error_code(self.send(rpc)))
                copy = self.gw.last
                for _ in range(2):
                    errors.append(
                        self.gw.deliver(replace(copy, body=fresh_id(copy.body)))
                    )
            elif attack == "forge":
                tries = self.forge(order(amount, note, MALLORY))
                sent = tries[-1][0]
                errors += [err for _cap, err in tries]
            elif attack == "impostor":
                errors.append(error_code(self.impersonate_bob(rpc)))
            elif attack == "hold":
                self.gw.on_message = lambda _cap: Response(504, {"error": "timeout"})
                self.send(rpc)
                self.held = (self.gw.last, rpc)
            else:
                errors.append(error_code(self.send(rpc)))
        finally:
            self.gw.on_message = None
        paid = self.bob.payments[before:]
        seen = self.gw.last if attack != "forge" else sent
        if seen is previous:  # Alice nao enviou nada
            seen = Captured("", {}, b"")
        return self.report(self.outcome(attack, note, paid, errors), paid, errors, seen, sent)

    def outcome(
        self, attack: str, note: str, paid: list[dict[str, Any]], errors: list[str | None]
    ) -> str:
        if any(p["to"] != SUPPLIER for p in paid):
            return "stolen"
        if attack == "hold":
            return "held"
        if attack == "listen":
            readable = encode({"text": note})[1:-1] in self.gw.last.body
            return "read" if readable else "blind"
        if len(paid) > 1:
            return "duplicated"
        if attack == "impostor" and errors == [None]:
            return "fooled"
        return "refused" if any(errors) else "intact"

    def deliver_edited(self, text: str) -> dict[str, Any]:
        if self.held is None:
            raise SeloError("nothing_held")
        cap, rpc = self.held
        before = len(self.bob.payments)
        edited = replace(cap, body=text.encode())
        err = self.gw.deliver(edited)
        paid = self.bob.payments[before:]
        if not paid:
            outcome = "refused"
        else:
            self.held = None
            parts = rpc["params"]["message"]["parts"]
            original = {**parts[1]["data"], "note": parts[0]["text"]}
            if paid[0] == original:
                outcome = "intact"
            else:
                outcome = "stolen" if paid[0]["to"] != SUPPLIER else "altered"
        return self.report(outcome, paid, [err], cap, edited)

    def report(
        self,
        outcome: str,
        paid: list[dict[str, Any]],
        errors: list[str | None],
        seen: Captured | None,
        sent: Captured | None,
    ) -> dict[str, Any]:
        assert seen is not None
        return {
            "outcome": outcome,
            "paid": paid,
            "errors": [e for e in errors if e],
            "path": seen.path,
            "auth": seen.headers.get("authorization"),
            "wire": seen.body.decode(),
            "sent": sent.body.decode() if sent else None,
            "payments": self.bob.payments,
        }


class PlainLane(Lane):
    def __init__(self) -> None:
        super().__init__()
        self.gw.target = self.bob.url

    def send(self, rpc: dict[str, Any]) -> dict[str, Any]:
        auth = {"Authorization": f"Bearer {self.bob.token}"}
        return HTTP.json("POST", self.gw.url + "/", encode(rpc), auth)[1]


class SeloLane(Lane):
    def __init__(self, world: World) -> None:
        super().__init__()
        self.mallory_bob = Bob()
        self.alice = world.node("alice", start_agent=False)
        self.bob_node = world.node(
            "bob", start_agent=False, cfg=self._agent(self.bob, [self.alice.agent_id])
        )
        self.gw.target = f"http://127.0.0.1:{self.bob_node.port}"
        self.alice.restart(trust={"peers": [self.bob_node.agent_id]})
        # Mallory tem uma identidade SELO valida e um sidecar de verdade.
        self.mallory = world.node(
            "mallory", start_agent=False, cfg=self._agent(self.mallory_bob, [], public=False)
        )

    def _agent(self, bob: Bob, peers: list[str], public: bool = True) -> dict[str, Any]:
        cfg: dict[str, Any] = {
            "agent": {"url": bob.url + "/", "inbound_token": bob.token},
            "trust": {"peers": peers},
        }
        if public:
            cfg["public"] = {"url": self.gw.url}
        return cfg

    def send(self, rpc: dict[str, Any]) -> dict[str, Any]:
        return self.alice.client.call(self.gw.url, rpc)

    def forge(self, rpc: dict[str, Any]) -> list[tuple[Captured, str | None]]:
        tries = super().forge(rpc)  # A2A em texto claro
        as_self = error_code(self.mallory.client.call(self.gw.url, rpc))
        tries.append((self.gw.last, as_self))  # identidade propria, valida
        alice = SimpleNamespace(  # nome de Alice, chave de Mallory
            agent_id=self.alice.agent_id, seq=0, sig_key=ed25519_generate()
        )
        card = HTTP.json("GET", self.gw.target + WELL_KNOWN)[1]
        env = envelope.seal(
            sender=alice,
            sender_card_url=self.alice.url,
            recipient=verify_card(card, now=time.time()),
            body={"rpc": rpc},
            t="req",
            now=time.time(),
        )
        cap = Captured("/selo/v1/envelope", {}, json.dumps(env).encode())
        tries.append((cap, self.gw.deliver(cap)))
        return tries

    def impersonate_bob(self, rpc: dict[str, Any]) -> dict[str, Any]:
        # Reinicia Alice para que ela busque de novo o Card de Bob, agora trocado.
        self.gw.fake_card = HTTP.json("GET", self.mallory.url + WELL_KNOWN)[1]
        self.alice.restart()
        try:
            return self.send(rpc)
        finally:
            self.gw.fake_card = None
            self.alice.restart()


class Demo:
    def __init__(self, world: World) -> None:
        self.lanes: dict[str, Lane] = {"plain": PlainLane(), "selo": SeloLane(world)}
        self.lock = threading.Lock()
        for lane in self.lanes.values():  # abre a sessao SELO e da ao gateway o que capturar
            reply = lane.send(order(1, "warm-up"))
            if error_code(reply):
                raise RuntimeError(f"a primeira mensagem falhou: {reply}")
        self.reset()

    def reset(self) -> None:
        for lane in self.lanes.values():
            lane.bob.payments.clear()
            lane.held = None

    def run(self, attack: str, amount: int, note: str) -> dict[str, Any]:
        return {k: lane.run(attack, amount, note) for k, lane in self.lanes.items()}

    def handle(self, req: Request) -> Response:
        if req.method == "GET" and req.path == "/":
            return Response(200, PAGE.read_bytes(), "text/html; charset=utf-8")
        if req.method != "POST":
            return Response(404, {"error": "not_found"})
        body = req.json()
        with self.lock:
            if req.path == "/run":
                return Response(
                    200, self.run(body["attack"], int(body["amount"]), body["note"])
                )
            if req.path == "/deliver":
                lane = self.lanes[body["lane"]]
                return Response(200, lane.deliver_edited(body["text"]))
            if req.path == "/reset":
                self.reset()
                return Response(200, {})
        return Response(404, {"error": "not_found"})


def parse_args(prog: str, description: str) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog=prog, description=description)
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--no-browser", action="store_true")
    return ap.parse_args()


def serve(handle: Callable[[Request], Response], args: argparse.Namespace) -> None:
    server = HttpServer("127.0.0.1", args.port, handle).start()
    url = f"http://127.0.0.1:{server.port}/"
    print(f"Demo em {url}  (Ctrl+C encerra)", flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        server.stop()


def main() -> None:
    args = parse_args("python -m demo", "Demo ao vivo do SELO")
    print("Iniciando os sidecars...", flush=True)
    with World() as world:
        serve(Demo(world).handle, args)


if __name__ == "__main__":
    sys.exit(main())
