"""Linha de comando do SELO.

selo init     --config C --name N --agent-url U [--host H] [--port P] [--local-mode M] [--keystore B]
selo sidecar  --config C                     sobe o sidecar (anuncia READY {json})
selo rotate   --config C                     gira as chaves (sidecar parado)
selo revoke   --config C                     revoga a identidade (terminal; sidecar parado)
selo send     --config C --peer R --text T   envia SendMessage pelo canal local
selo whoami   --config C
selo org ...                                 organizacao: ver `selo org --help`
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .errors import SeloError


def _add_config_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", required=True)


def _add_init_args(parser: argparse.ArgumentParser) -> None:
    _add_config_arg(parser)
    parser.add_argument("--name", required=True)
    parser.add_argument("--agent-url", required=True)
    parser.add_argument("--state-dir")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--url", help="URL publica anunciada no Card")
    parser.add_argument("--tls-cert")
    parser.add_argument("--tls-key")
    parser.add_argument(
        "--local-mode", default="auto", choices=["auto", "pipe", "unix", "http"]
    )
    parser.add_argument(
        "--keystore",
        default="auto",
        choices=["auto", "dpapi", "keychain", "secret-service", "file"],
    )
    parser.add_argument("--force", action="store_true")


def _add_send_args(parser: argparse.ArgumentParser) -> None:
    _add_config_arg(parser)
    parser.add_argument("--peer", required=True)
    parser.add_argument("--text", required=True)


def _local_client(config_path: str) -> Any:
    from .config import load
    from .local import LocalClient

    return LocalClient(load(config_path)["state_dir"])


def _run_identity_mutation(config_path: str, action: Callable[[Any], None]) -> int:
    sc = _sidecar_offline(config_path)
    try:
        action(sc)
        print(
            json.dumps(
                {
                    "agent_id": sc.identity.agent_id,
                    "kel_len": len(sc.identity.kel),
                }
            )
        )
    finally:
        sc.store.close()
    return 0


def _cmd_init(a: argparse.Namespace) -> int:
    if os.path.exists(a.config) and not a.force:
        print(f"{a.config} ja existe (use --force)", file=sys.stderr)
        return 1
    cfg = {
        "name": a.name,
        "state_dir": a.state_dir or f"{a.name}-state",
        "public": {"host": a.host, "port": a.port},
        "local": {"mode": a.local_mode},
        "agent": {"url": a.agent_url},
        "keystore": {"backend": a.keystore},
    }
    if a.url:
        cfg["public"]["url"] = a.url
    if a.tls_cert:
        cfg["public"]["tls"] = {"cert": a.tls_cert, "key": a.tls_key}
    os.makedirs(os.path.dirname(os.path.abspath(a.config)), exist_ok=True)
    with open(a.config, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
    print(f"configuracao escrita em {a.config}")
    return 0


def _cmd_sidecar(a: argparse.Namespace) -> int:
    from .config import load
    from .sidecar import run_forever

    run_forever(load(a.config))
    return 0


def _cmd_rotate(a: argparse.Namespace) -> int:
    return _run_identity_mutation(a.config, lambda sc: sc.rotate_keys())


def _cmd_revoke(a: argparse.Namespace) -> int:
    return _run_identity_mutation(a.config, lambda sc: sc.revoke_identity())


def _cmd_send(a: argparse.Namespace) -> int:
    client = _local_client(a.config)
    rpc = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": str(uuid.uuid4()),
                "role": "ROLE_USER",
                "parts": [{"text": a.text}],
            }
        },
    }
    print(json.dumps(client.call(a.peer, rpc), indent=2, ensure_ascii=False))
    return 0


def _cmd_whoami(a: argparse.Namespace) -> int:
    client = _local_client(a.config)
    print(json.dumps(client.whoami(), indent=2))
    return 0


def _cmd_org(a: argparse.Namespace) -> int:
    from .org import run_cli

    return run_cli(a)


def _sidecar_offline(path: str) -> Any:
    from .config import load
    from .sidecar import Sidecar

    return Sidecar(load(path))


@dataclass(frozen=True)
class CommandSpec:
    """Definicao unica de um subcomando da CLI (parser + handler)."""

    name: str
    handler: Callable[[argparse.Namespace], int]
    configure_parser: Callable[[argparse.ArgumentParser], None] | None = None
    register_subparser: Callable[[Any], None] | None = None


def _register_org(subparsers: Any) -> None:
    from .org import add_cli as add_org_cli

    add_org_cli(subparsers)


COMMAND_SPECS: tuple[CommandSpec, ...] = (
    CommandSpec("init", _cmd_init, configure_parser=_add_init_args),
    CommandSpec("sidecar", _cmd_sidecar, configure_parser=_add_config_arg),
    CommandSpec("rotate", _cmd_rotate, configure_parser=_add_config_arg),
    CommandSpec("revoke", _cmd_revoke, configure_parser=_add_config_arg),
    CommandSpec("send", _cmd_send, configure_parser=_add_send_args),
    CommandSpec("whoami", _cmd_whoami, configure_parser=_add_config_arg),
    CommandSpec("org", _cmd_org, register_subparser=_register_org),
)

COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    spec.name: spec.handler for spec in COMMAND_SPECS
}


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="selo", description="SELO: A2A cifrado de ponta a ponta"
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    for spec in COMMAND_SPECS:
        if spec.register_subparser is not None:
            spec.register_subparser(sub)
        else:
            parser = sub.add_parser(spec.name)
            if spec.configure_parser is not None:
                spec.configure_parser(parser)
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = _build_parser()
    a = ap.parse_args(argv)

    handler = COMMANDS.get(a.cmd)
    if handler is None:
        ap.error(f"comando desconhecido: {a.cmd}")

    try:
        return handler(a)
    except SeloError as e:
        print(f"erro: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
