"""The MCP server adds no checks of its own: every decision comes from the signed envelope."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from runtime_witness import verify_bundle
from runtime_witness.mcp_server import WitnessTools, build_server, init_home, simulated_payment

REPO_ROOT = Path(__file__).resolve().parents[1]
needs_posix_tools = pytest.mark.skipif(shutil.which("ls") is None or os.name != "posix", reason="needs ls/cat")


def _home(tmp_path: Path, policy: dict | None = None) -> Path:
    home = tmp_path / "witness"
    if policy is not None:
        home.mkdir()
        (home / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
    init_home(home)
    return home


PAY_POLICY = {
    "agent_id": "buyer",
    "purpose": "test",
    "max_per_action_eur": 2,
    "max_total_eur": 5,
    "scopes": [
        {"tool": "bash", "constraints": {"allowed_commands": ["ls", "cat"]}},
        {"tool": "payment:transfer", "constraints": {"allowed_destinations": ["shop"], "max_amount": 2}},
    ],
}


def test_init_is_idempotent_and_keeps_state_out_of_the_sandbox(tmp_path: Path) -> None:
    home = tmp_path / "w"
    first = init_home(home)
    second = init_home(home)
    assert first["fingerprint"] == second["fingerprint"]
    assert (home / "policy.json").exists() and (home / "state" / "authority.json").exists()
    assert not str((home / "state").resolve()).startswith(str((home / "sandbox").resolve()))
    if os.name == "posix":
        assert (home / "state" / "boundary_key.pem").stat().st_mode & 0o077 == 0


@needs_posix_tools
def test_allowed_command_returns_output_and_a_receipt(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "sandbox" / "note.txt").write_text("hello\n", encoding="utf-8")
    reply = json.loads(WitnessTools(home).run_command("cat note.txt"))
    assert reply["decision"] == "allowed"
    assert reply["output"]["stdout"] == "hello\n"
    assert reply["receipt_hash"].startswith("sha256:")


def test_denied_command_is_signed_too(tmp_path: Path) -> None:
    home = _home(tmp_path)
    tools = WitnessTools(home)
    for cmd in ("rm -rf /", "cat ../state/boundary_key.pem", "ls; id"):
        reply = json.loads(tools.run_command(cmd))
        assert reply["decision"] == "denied", cmd
        assert reply["receipt_hash"].startswith("sha256:")
    out = json.loads(tools.export_bundle())
    bundle = Path(out["bundle"])
    assert (home / "bundles").resolve() in bundle.resolve().parents  # outside the sandbox
    code, message = verify_bundle(bundle, expect_key=tools.fingerprint)
    assert code == 0, message
    assert len((bundle / "chain.jsonl").read_text(encoding="utf-8").splitlines()) == 3


def test_tools_outside_the_envelope_are_refused(tmp_path: Path) -> None:
    tools = WitnessTools(_home(tmp_path))
    reply = json.loads(tools.fetch_url("https://example.com/"))
    assert reply["decision"] == "denied" and "not in scope" in reply["reason"]


def test_payments_follow_the_envelope_not_the_server(tmp_path: Path) -> None:
    home = _home(tmp_path, PAY_POLICY)
    tools = WitnessTools(home, payment_handler=simulated_payment)
    ok = json.loads(tools.pay("shop", 2))
    assert ok["decision"] == "allowed" and ok["output"]["output"]["simulated"] is True
    assert json.loads(tools.pay("attacker", 1))["decision"] == "denied"      # payee not allowed
    assert json.loads(tools.pay("shop", 3))["decision"] == "denied"          # above max_per_action
    assert json.loads(tools.pay("shop", 2))["decision"] == "allowed"
    assert json.loads(tools.pay("shop", 2))["decision"] == "denied"          # 6 > max_total 5
    status = json.loads(tools.budget())
    assert status["spent"] == 4 and status["remaining"] == 1


def test_spending_survives_a_restart(tmp_path: Path) -> None:
    home = _home(tmp_path, PAY_POLICY)
    assert json.loads(WitnessTools(home, simulated_payment).pay("shop", 2))["decision"] == "allowed"
    assert json.loads(WitnessTools(home, simulated_payment).pay("shop", 2))["decision"] == "allowed"
    restarted = WitnessTools(home, simulated_payment)
    assert json.loads(restarted.budget())["spent"] == 4
    assert json.loads(restarted.pay("shop", 2))["decision"] == "denied"


def test_payment_tool_is_absent_without_a_handler(tmp_path: Path) -> None:
    pytest.importorskip("mcp")
    import asyncio

    home = _home(tmp_path, PAY_POLICY)
    names = {t.name for t in asyncio.run(build_server(WitnessTools(home)).list_tools())}
    assert "pay" not in names and {"run_command", "budget", "export_bundle"} <= names
    names = {t.name for t in asyncio.run(build_server(WitnessTools(home, simulated_payment)).list_tools())}
    assert "pay" in names


@needs_posix_tools
def test_end_to_end_over_stdio_with_a_real_mcp_client(tmp_path: Path) -> None:
    pytest.importorskip("mcp")
    import asyncio

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    home = _home(tmp_path)
    (home / "sandbox" / "a.txt").write_text("x", encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
    params = StdioServerParameters(command=sys.executable,
                                   args=["-m", "runtime_witness.mcp_server", "serve", "--home", str(home)], env=env)

    async def go() -> tuple[dict, dict]:
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                ok = await session.call_tool("run_command", {"command": "ls"})
                bad = await session.call_tool("run_command", {"command": "cat /etc/passwd"})
                return json.loads(ok.content[0].text), json.loads(bad.content[0].text)

    ok, bad = asyncio.run(go())
    assert ok["decision"] == "allowed" and "a.txt" in ok["output"]["stdout"]
    assert bad["decision"] == "denied"
    lines = (home / "state" / "chain.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2


def test_serve_before_init_says_what_to_run(tmp_path):
    from runtime_witness.mcp_server import main

    with pytest.raises(SystemExit, match="runtime-witness-mcp init"):
        main(["serve", "--home", str(tmp_path / "home"), "--payments", "x402"])
    assert not (tmp_path / "home").exists()


def test_x402_without_its_packages_says_what_to_install(tmp_path, monkeypatch):
    from runtime_witness.mcp_server import main

    init_home(tmp_path)
    monkeypatch.setitem(sys.modules, "eth_account", None)
    with pytest.raises(SystemExit, match="mcp,x402"):
        main(["serve", "--home", str(tmp_path), "--payments", "x402"])
