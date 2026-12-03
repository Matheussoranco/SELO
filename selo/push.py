"""Notificacoes push (especificacao, secao 10).

Cliente (quem cria a configuracao push): troca a URL do webhook local do agente por
`<base publica>/selo/v1/push/<ref>` e guarda `ref -> (webhook, agent_id do servidor)`.

Servidor (quem recebe a configuracao): valida o destino ANTES de qualquer conexao
(forma `<base>/selo/v1/push/<ref>`; `<base>` e a do proprio requisitante ou consta de
`push.allowed_destinations`), depois verifica que ali ha um Card SELO, e troca a URL por
uma entrada local `http://127.0.0.1:<porta>/push-intake/<id>`. Quando o agente faz o POST
nessa entrada, o sidecar envia a notificacao como envelope `push` ao destino, que confere o
remetente e entrega ao webhook local com o token original.
"""

from __future__ import annotations

import copy
import os
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any

from . import envelope
from .card import CardInfo, normalize_base
from .crypto.primitives import b64u
from .errors import SeloError
from .net import Request, Response, is_loopback_host
from .store import InboundPushRegistration, OutboundPushTarget

PUSH_PATH = "/selo/v1/push/"
_REF = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


@dataclass(frozen=True)
class PushEndpoint:
    """Endpoint push SELO validado (`<base_url>/selo/v1/push/<ref>`)."""

    base_url: str
    ref: str

    @property
    def url(self) -> str:
        return f"{self.base_url}{PUSH_PATH}{self.ref}"

    @classmethod
    def parse(cls, url: str) -> PushEndpoint:
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname or u.query or u.fragment:
            raise SeloError("push_destination_denied", "URL de push invalida")
        if not u.path.startswith(PUSH_PATH) or not _REF.match(u.path[len(PUSH_PATH) :]):
            raise SeloError("push_destination_denied", "URL nao e um endpoint push SELO")
        return cls(normalize_base(f"{u.scheme}://{u.netloc}"), u.path[len(PUSH_PATH) :])


@dataclass(frozen=True)
class PushConfig:
    """Visao tipada de uma configuracao de notificacao push A2A."""

    url: str
    token: str = ""

    @property
    def is_selo_endpoint(self) -> bool:
        return urllib.parse.urlsplit(self.url).path.startswith(PUSH_PATH)

    def validate_local_webhook(self) -> None:
        hook = urllib.parse.urlsplit(self.url)
        if hook.scheme not in ("http", "https") or not hook.hostname:
            raise SeloError("push_destination_denied", "webhook local invalido")
        if not is_loopback_host(hook.hostname):
            raise SeloError(
                "push_destination_denied",
                "o webhook do agente deve ser local (loopback)",
            )

    @classmethod
    def from_raw(cls, raw: dict[str, Any]) -> PushConfig:
        return cls(url=raw["url"], token=str(raw.get("token") or ""))


@dataclass(frozen=True)
class PushNotification:
    """Corpo tipado de uma notificacao push transportada em envelope SELO."""

    ref: str
    token: str
    payload: Any

    def to_wire(self) -> dict[str, Any]:
        return {"push": {"ref": self.ref, "token": self.token, "payload": self.payload}}

    @classmethod
    def from_wire(cls, body: dict[str, Any], expected_ref: str) -> PushNotification:
        raw = body.get("push")
        if not isinstance(raw, dict) or raw.get("ref") != expected_ref:
            raise SeloError("unknown_push")
        return cls(
            ref=expected_ref,
            token=str(raw.get("token") or ""),
            payload=raw.get("payload"),
        )


def _configs(rpc: dict[str, Any]) -> list[dict[str, Any]]:
    """Referencias (dict mutavel) as configuracoes push dentro de uma requisicao."""
    method = rpc.get("method")
    params = rpc.get("params")
    if not isinstance(params, dict):
        return []
    if method == "CreateTaskPushNotificationConfig" and isinstance(
        params.get("url"), str
    ):
        return [params]
    if method in ("SendMessage", "SendStreamingMessage"):
        cfg = (params.get("configuration") or {}).get("taskPushNotificationConfig")
        if isinstance(cfg, dict) and isinstance(cfg.get("url"), str):
            return [cfg]
    return []


def _split_push_url(url: str) -> tuple[str, str]:
    endpoint = PushEndpoint.parse(url)
    return endpoint.base_url, endpoint.ref


# -- cliente --------------------------------------------------------------------------------
def rewrite_outbound(sc: Any, rpc: dict[str, Any], info: CardInfo) -> dict[str, Any]:
    if not _configs(rpc):
        return rpc
    rpc = copy.deepcopy(rpc)
    for raw_cfg in _configs(rpc):
        cfg = PushConfig.from_raw(raw_cfg)
        if cfg.is_selo_endpoint:
            continue  # ja e um endpoint push SELO: o servidor decide pela lista de permitidos
        cfg.validate_local_webhook()
        ref = b64u(os.urandom(16))
        sc.store.add_push_out(ref, cfg.url, info.agent_id, sc.clock())
        raw_cfg["url"] = PushEndpoint(sc.base_url, ref).url
    return rpc


def handle_delivery(sc: Any, req: Request, ref: str) -> Response:
    env = req.json()
    sc.capture("in", "envelope", env)
    opened, trust = sc.open_incoming(env, "push")
    target: OutboundPushTarget | None = sc.store.get_push_out(ref)
    if target is None:
        raise SeloError("unknown_push")
    notification = PushNotification.from_wire(opened.body, expected_ref=ref)
    if opened.sender.agent_id != target.server_id:
        raise SeloError(
            "push_sender_mismatch", "notificacao de agente diferente do servidor"
        )
    status, _h, _b = sc.http.request(
        "POST",
        target.webhook,
        notification.payload,
        {"X-A2A-Notification-Token": notification.token},
    )
    resp = envelope.seal(
        sender=sc.identity,
        sender_card_url=sc.base_url,
        recipient=opened.sender,
        body={"ack": status},
        t="resp",
        now=sc.clock(),
        re=opened.header["msg"],
        escrow=sc.escrow_target(trust),
    )
    sc.capture("out", "envelope", resp)
    return Response(200, resp)


# -- servidor -------------------------------------------------------------------------------
def _allowed(sc: Any, base: str, sender: CardInfo) -> bool:
    allowed = {
        normalize_base(u) for u in sc.cfg["push"].get("allowed_destinations") or []
    }
    return base == normalize_base(sender.base_url) or base in allowed


def rewrite_inbound(sc: Any, rpc: dict[str, Any], sender: CardInfo) -> dict[str, Any]:
    if not _configs(rpc):
        return rpc
    rpc = copy.deepcopy(rpc)
    for raw_cfg in _configs(rpc):
        cfg = PushConfig.from_raw(raw_cfg)
        endpoint = PushEndpoint.parse(cfg.url)
        if not _allowed(sc, endpoint.base_url, sender):  # antes de qualquer conexao
            raise SeloError(
                "push_destination_denied",
                f"{endpoint.base_url} fora de push.allowed_destinations",
            )
        try:
            dest, _trust = sc.peers.get(endpoint.base_url)
        except SeloError as e:
            raise SeloError(
                "push_destination_denied",
                f"{endpoint.base_url} nao e um endpoint SELO ({e.code})",
            ) from None
        pid = b64u(os.urandom(16))
        sc.store.add_push_in(
            pid,
            endpoint.base_url,
            dest.agent_id,
            endpoint.ref,
            cfg.token,
            sender.agent_id,
            sc.clock(),
        )
        raw_cfg["url"] = f"http://127.0.0.1:{sc.intake.port}/push-intake/{pid}"
    return rpc


def handle_intake(sc: Any, req: Request) -> Response:
    if req.method != "POST" or not req.path.startswith("/push-intake/"):
        return Response(404, {"error": "not_found"})
    entry: InboundPushRegistration | None = sc.store.get_push_in(
        req.path[len("/push-intake/") :]
    )
    if entry is None:
        return Response(404, {"error": "not_found"})
    notification = PushNotification(
        ref=entry.ref, token=entry.token, payload=req.json()
    )
    try:
        info, trust = sc.peers.get(entry.dest_url, expected_id=entry.dest_id)
        sc.send_envelope(
            info,
            trust,
            notification.to_wire(),
            t="push",
            path=PUSH_PATH + entry.ref,
        )
    except SeloError as e:
        return Response(502, {"error": e.code})
    return Response(200, {})
