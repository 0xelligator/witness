"""MCP server: any MCP client (Cursor, VS Code, an agent framework) acts through a WITNESS boundary.

    runtime-witness-mcp init  --home ~/.witness     # key, policy, signed envelope, sandbox
    runtime-witness-mcp serve --home ~/.witness     # stdio server for the MCP client

The server adds no checks of its own. Every call goes to Witness.execute(), so the signed envelope decides:
which commands, which hosts, which payees, how much per action and in total. Allowed and denied calls both
leave a signed receipt. A restart does not reset anything: spending is replayed from the ledger.

What it does not do: hide the key from an agent that has other tools. If the MCP client also gives the agent
a filesystem or shell tool running as the same user, that agent can read the key and the ledger. Run the
server as another user or in a container (see docs/MCP.md).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .boundary import Witness, WitnessDeniedError
from .envelope import AuthorityEnvelope
from .verifier import key_fingerprint

MAX_OUTPUT_CHARS = 100_000

DEFAULT_POLICY: dict[str, Any] = {
    "agent_id": "mcp-agent",
    "purpose": "work inside the sandbox through MCP",
    "ttl_hours": 168,
    "currency": "EUR",
    "max_per_action": 0,
    "max_total": 0,
    "scopes": [
        {"tool": "bash", "constraints": {"allowed_commands": ["ls", "cat", "head", "tail", "wc", "grep"]}},
    ],
}


class Layout:
    """Where everything lives. The sandbox is the only directory the agent's commands can touch."""

    def __init__(self, home: str | Path) -> None:
        self.home = Path(home).expanduser().resolve()
        self.state = self.home / "state"
        self.sandbox = self.home / "sandbox"
        self.bundles = self.home / "bundles"
        self.key = self.state / "boundary_key.pem"
        self.envelope = self.state / "authority.json"
        self.ledger = self.state / "chain.jsonl"
        self.policy = self.home / "policy.json"
        self.x402_wallet = self.state / "x402_wallet.key"


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def _check_policy(policy: dict[str, Any]) -> None:
    if not isinstance(policy.get("scopes"), list) or not policy["scopes"]:
        raise ValueError("policy.scopes must be a non-empty list")
    for scope in policy["scopes"]:
        if not isinstance(scope, dict) or not isinstance(scope.get("tool"), str):
            raise ValueError("each scope needs a 'tool' name")
    _budget(policy)


def _budget(policy: dict[str, Any]) -> tuple[str, float, float]:
    """Currency and limits to sign. `max_*_eur` is the older spelling and always means EUR."""
    old = [k for k in ("max_per_action_eur", "max_total_eur") if k in policy]
    if old and any(k in policy for k in ("currency", "max_per_action", "max_total")):
        raise ValueError(f"policy mixes {old} with currency/max_per_action/max_total: keep only the latter")
    suffix = "_eur" if old else ""
    currency = "EUR" if old else policy.get("currency", "EUR")
    if not isinstance(currency, str) or not currency:
        raise ValueError("policy.currency must be a non-empty string")
    limits = []
    for key in (f"max_per_action{suffix}", f"max_total{suffix}"):
        value = policy.get(key, 0)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            raise ValueError(f"policy.{key} must be a number >= 0")
        limits.append(float(value))
    tools = {s["tool"] for s in policy["scopes"]}
    if "x402:pay" in tools and currency != "USDC":
        raise ValueError(f"x402:pay spends USDC but the policy budget is in {currency}: "
                         'set "currency": "USDC" with max_per_action and max_total')
    if "payment:transfer" in tools and currency != "EUR":
        raise ValueError(f"payment:transfer spends EUR but the policy budget is in {currency}: use a separate policy")
    return currency, limits[0], limits[1]


def _wallet(lay: Layout) -> Any:
    try:
        from .x402_rail import load_or_create_wallet
        return load_or_create_wallet(lay.x402_wallet)
    except ImportError as exc:
        raise SystemExit('x402 payments need: pip install "runtime-witness[mcp,x402] @ git+https://github.com/0xelligator/witness"') from exc


def init_home(home: str | Path, reissue: bool = False) -> dict[str, str]:
    """Create the key, a default policy (if none), the signed envelope and the sandbox. Idempotent."""
    lay = Layout(home)
    lay.state.mkdir(parents=True, exist_ok=True)
    lay.sandbox.mkdir(parents=True, exist_ok=True)
    lay.bundles.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(lay.state, 0o700)

    if lay.key.exists():
        key = serialization.load_pem_private_key(lay.key.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{lay.key} is not an Ed25519 key")
    else:
        key = Ed25519PrivateKey.generate()
        _write_private(lay.key, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))

    if not lay.policy.exists():
        lay.policy.write_text(json.dumps(DEFAULT_POLICY, indent=2) + "\n", encoding="utf-8")
    policy = json.loads(lay.policy.read_text(encoding="utf-8"))
    _check_policy(policy)

    if reissue or not lay.envelope.exists():
        currency, per_action, total = _budget(policy)
        env = AuthorityEnvelope.issue(
            private_key=key,
            agent_id=str(policy.get("agent_id", "mcp-agent")),
            created_by=key_fingerprint(key.public_key()),
            purpose=str(policy.get("purpose", "")),
            scopes=policy["scopes"],
            max_per_action=per_action,
            max_total=total,
            currency=currency,
            ttl_hours=int(policy.get("ttl_hours", 168)),
        )
        env.save(lay.envelope)
        if os.name == "posix":
            os.chmod(lay.envelope, 0o600)

    info = {"home": str(lay.home), "sandbox": str(lay.sandbox), "fingerprint": key_fingerprint(key.public_key())}
    if any(s.get("tool") == "x402:pay" for s in policy["scopes"]):
        info["x402_wallet"] = _wallet(lay).address
    return info


def simulated_payment(params: dict[str, Any]) -> dict[str, Any]:
    """Pays nothing. Says so in the output, which the receipt commits to."""
    return {"simulated": True, "settled": False, "to": params.get("to"), "amount": params.get("amount")}


def _clip(text: str) -> str:
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    return text[:MAX_OUTPUT_CHARS] + f"\n[clipped: {len(text) - MAX_OUTPUT_CHARS} more characters]"


def _render(output: Any) -> Any:
    if isinstance(output, dict) and isinstance(output.get("body"), bytes):
        body = output["body"]
        return {"status": output.get("status"), "bytes": len(body), "body": _clip(body.decode("utf-8", "replace"))}
    if isinstance(output, dict):
        return {k: _clip(v) if isinstance(v, str) else v for k, v in output.items()}
    return output


class WitnessTools:
    """The tool functions, kept free of MCP so they can be tested directly."""

    def __init__(self, home: str | Path, payment_handler: Callable[[dict[str, Any]], Any] | None = None,
                 x402_rail: Callable[[dict[str, Any]], Any] | None = None) -> None:
        self.layout = Layout(home)
        handlers: dict[str, Any] = {"payment:transfer": payment_handler} if payment_handler else {}
        validators: dict[str, Any] = {}
        if x402_rail is not None:
            from .x402_rail import TOOL, validate

            handlers[TOOL] = x402_rail
            validators[TOOL] = validate
        self.witness = Witness(
            envelope_path=self.layout.envelope,
            signing_key_path=self.layout.key,
            ledger_path=self.layout.ledger,
            sandbox_dir=self.layout.sandbox,
            tool_handlers=handlers,
            tool_validators=validators,
        )
        self.rail = x402_rail
        if hasattr(x402_rail, "mandate"):  # an X402Rail
            from .pay_once import Journal

            root = self.witness.envelope.root_authority_ref()
            if x402_rail.mandate not in (None, root):  # type: ignore[union-attr]
                raise ValueError("this rail is bound to another envelope; make a new one")
            x402_rail.mandate = root  # type: ignore[union-attr]
            x402_rail.journal = x402_rail.journal or Journal(self.layout.state / "payments")  # type: ignore[union-attr]
        self.fingerprint = key_fingerprint(self.witness._private_key.public_key())
        self.scoped = {s.get("tool") for s in self.witness.envelope.scopes}

    def _call(self, tool: str, params: dict[str, Any], amount_eur: float = 0.0, reason: str | None = None) -> str:
        try:
            receipt, output = self.witness.execute_with_output(tool, params, amount_eur=amount_eur, reason=reason)
            reply = {"decision": "allowed", "seq": receipt["seq"], "receipt_hash": receipt["receipt_hash"],
                     "result_hash": receipt["result_hash"], "output": _render(output)}
        except WitnessDeniedError as exc:
            reply = {"decision": "denied", "reason": str(exc), "seq": exc.receipt["seq"],
                     "receipt_hash": exc.receipt_hash}
        return json.dumps(reply, indent=2, default=str)

    def run_command(self, command: str, reason: str = "") -> str:
        return self._call("bash", {"command": command}, reason=reason or None)

    def fetch_url(self, url: str, reason: str = "") -> str:
        return self._call("http_request", {"method": "GET", "url": url}, reason=reason or None)

    def pay(self, to: str, amount_eur: float, reason: str = "") -> str:
        return self._call("payment:transfer", {"to": to, "amount": amount_eur}, amount_eur=amount_eur,
                          reason=reason or None)

    def pay_x402(self, url: str, to: str, amount: float, network: str, asset: str, reason: str = "",
                 purchase: str = "", copy: int = 1) -> str:
        params: dict[str, Any] = {"url": url, "to": to, "amount": amount, "network": network, "asset": asset}
        if purchase:
            params |= {"purchase": purchase, "copy": copy, "payer": getattr(self.rail, "address", None)}
        return self._call("x402:pay", params, amount_eur=amount, reason=reason or None)

    def budget(self) -> str:
        return json.dumps({**self.witness.budget_status(), "boundary_key": self.fingerprint}, indent=2)

    def export_bundle(self) -> str:
        from datetime import datetime, timezone

        name = datetime.now(timezone.utc).strftime("bundle-%Y%m%dT%H%M%S%fZ")
        out = self.witness.export_bundle(self.layout.bundles / name)
        return json.dumps({"bundle": str(out),
                           "verify": f"runtime-witness verify {out} --expect-key {self.fingerprint}"}, indent=2)


def build_server(tools: WitnessTools) -> Any:
    try:
        from mcp.server.mcpserver import MCPServer as Server  # mcp >= 2
    except ImportError:
        try:
            from mcp.server.fastmcp import FastMCP as Server  # mcp 1.x
        except ImportError as exc:
            raise SystemExit('the MCP server needs: pip install "runtime-witness[mcp] @ git+https://github.com/0xelligator/witness"') from exc

    server = Server("witness", instructions=(
        "Every call goes through a WITNESS boundary and leaves a signed receipt, allowed or denied. "
        "Commands run inside the sandbox directory only. A denial is final: do not retry it in another form."))

    if "bash" in tools.scoped:
        @server.tool()
        def run_command(command: str, reason: str = "") -> str:
            """Run one allowed command (no shell) inside the sandbox. Returns exit code, stdout, stderr."""
            return tools.run_command(command, reason)

    if "http_request" in tools.scoped:
        @server.tool()
        def fetch_url(url: str, reason: str = "") -> str:
            """GET an https URL on an allowed host. Redirects are not followed."""
            return tools.fetch_url(url, reason)

    if "payment:transfer" in tools.scoped and "payment:transfer" in tools.witness.tool_handlers:
        @server.tool()
        def pay(to: str, amount_eur: float, reason: str = "") -> str:
            """Pay an allowed payee, within the per-action and total budget."""
            return tools.pay(to, amount_eur, reason)

    if "x402:pay" in tools.scoped and "x402:pay" in tools.witness.tool_handlers:
        @server.tool()
        def pay_x402(url: str, to: str, amount: float, network: str, asset: str, reason: str = "",
                     purchase: str = "", copy: int = 1) -> str:
            """Buy an x402 resource. to, amount (token units), network and asset must match the seller's offer
            and the envelope; if the live offer differs, nothing is signed. When the envelope names purchases, give the
            name. If an answer is lost, call again with the same name and copy: it cannot be paid twice."""
            return tools.pay_x402(url, to, amount, network, asset, reason, purchase, copy)

    @server.tool()
    def budget() -> str:
        """Spent and remaining budget, receipt count, and the boundary key fingerprint."""
        return tools.budget()

    @server.tool()
    def export_bundle() -> str:
        """Export a signed bundle of all receipts so far, outside the sandbox, with the command to verify it."""
        return tools.export_bundle()

    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="runtime-witness-mcp")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init", help="create key, policy, signed envelope and sandbox")
    p_init.add_argument("--home", default="~/.witness")
    p_init.add_argument("--reissue", action="store_true", help="sign a new envelope from policy.json")
    p_serve = sub.add_parser("serve", help="run the stdio MCP server")
    p_serve.add_argument("--home", default="~/.witness")
    p_serve.add_argument("--rpc", help="a node of the payment chain, to say whether a payment settled when the answer was lost")
    p_serve.add_argument("--payments", choices=["off", "simulated", "x402"], default="off",
                         help="'simulated' moves no money and says so in every receipt; 'x402' pays x402 sellers")
    args = parser.parse_args(argv)

    if args.cmd == "init":
        info = init_home(args.home, reissue=args.reissue)
        print(f"home        {info['home']}")
        print(f"sandbox     {info['sandbox']}")
        print(f"policy      {Path(info['home']) / 'policy.json'}  (edit, then init --reissue)")
        print(f"boundary    {info['fingerprint']}")
        if "x402_wallet" in info:
            print(f"x402 wallet {info['x402_wallet']}  (fund it before paying)")
        return 0

    if not Layout(args.home).key.exists():
        raise SystemExit(f"nothing to serve in {args.home}, run this first: runtime-witness-mcp init --home {args.home}")

    handler = simulated_payment if args.payments == "simulated" else None
    rail = None
    if args.payments == "x402":
        from .pay_once import TokenReader
        from .x402_rail import X402Rail

        rail = X402Rail(_wallet(Layout(args.home)))
    tools = WitnessTools(args.home, payment_handler=handler, x402_rail=rail)
    if rail is not None and args.rpc:
        # Each scope has to fix both. One that leaves them open could pay elsewhere, and this node would not see it.
        limits = [s.get("constraints") or {} for s in tools.witness.envelope.scopes if s.get("tool") == "x402:pay"]
        pairs = {(" ".join(c.get("assets") or []).lower(), " ".join(c.get("networks") or [])) for c in limits}
        token, network = pairs.pop() if len(pairs) == 1 else ("", "")
        if not re.fullmatch(r"0x[0-9a-f]{40}", token) or not re.fullmatch(r"eip155:[1-9][0-9]*", network):
            raise SystemExit("--rpc needs an envelope that allows exactly one asset on one eip155 network")
        rail.chain = TokenReader(args.rpc, token, int(network.split(":")[1]))
    print(f"witness: boundary {tools.fingerprint}, ledger {tools.layout.ledger}", file=sys.stderr)
    build_server(tools).run("stdio")
    return 0


if __name__ == "__main__":
    sys.exit(main())
