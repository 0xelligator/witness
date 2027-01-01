"""The execution boundary. It runs tools itself and signs what really came out."""

from __future__ import annotations

import errno
from decimal import Decimal
import json
import math
import os
import re
import secrets
import shlex
import stat
import subprocess
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import urlparse, urlunparse

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from .bundle import export_bundle
from .canonical import canonical_json, sha256_prefixed, sign_ed25519
from .envelope import AuthorityEnvelope
from .onchain import read_reply
from .verifier import GENESIS_HASH, _check_sig, _loads

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]
try:
    import msvcrt  # Windows: byte-range lock on the .lock file
except ImportError:
    msvcrt = None  # type: ignore[assignment]

# LK_LOCK retries about 10 s, then raises one of these when another process still holds the lock.
_CONTENTION_ERRNOS = {getattr(errno, "EDEADLOCK", 36), errno.EACCES}


def _msvcrt_lock(lock_file: Any) -> None:
    """Wait like flock does while the lock is held elsewhere; raise at once on any other error."""
    while True:
        lock_file.seek(0)
        try:
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
            return
        except OSError as exc:
            if exc.errno not in _CONTENTION_ERRNOS:
                raise


ToolHandler = Callable[[dict[str, Any]], Any]
ToolValidator = Callable[[dict[str, Any], dict[str, Any], float], None]
HttpHandler = Callable[[str, str], tuple[int, bytes]]

SHELL_METACHAR_RE = re.compile(r"[;&|`$<>\n\r]")
URL_FORBIDDEN_RE = re.compile(r"[@\\\s\x00-\x1f\x7f]")
BASH_TIMEOUT_S = 30
HTTP_TIMEOUT_S = 15
HTTP_MAX_BYTES = 1_000_000
HTTP_TOTAL_S = 60       # for a whole answer: the timeout above only limits the wait for the next bytes
MAX_TEXT = 2_000
MAX_DEPTH = 32          # receipts nest intents a few levels deeper; keep far from Python's recursion limit
MAX_INTENT_BYTES = 64_000


def _shape_problem(obj: Any) -> str | None:
    """Depth and size checked without recursion, so no input can exhaust the stack here."""
    stack, seen = [(obj, 1)], 0
    while stack:
        node, depth = stack.pop()
        seen += 1
        if depth > MAX_DEPTH:
            return f"nested deeper than {MAX_DEPTH} levels"
        if seen > 100_000:
            return "too many values"
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, (list, tuple)):
            stack.extend((v, depth + 1) for v in node)
    return None


class WitnessDeniedError(PermissionError):
    """Raised after a signed denial receipt has been written."""

    def __init__(self, reason: str, receipt_hash: str, receipt: dict[str, Any]) -> None:
        super().__init__(reason)
        self.reason = reason
        self.receipt_hash = receipt_hash
        self.receipt = receipt


def _dec(x: Any) -> Decimal:
    """Amounts are added as decimals of their shortest repr, so 0.01 + 0.01 + 0.01 is exactly 0.03."""
    return Decimal(str(x))


class ActionNotExecuted(Exception):
    """Raise from a tool handler to say the action did not happen (for example a payment rail that found the
    seller's live offer differs from what was authorized, before signing anything). The boundary then records a
    signed denial with this message, and nothing is counted against the budget."""


class _Denied(Exception):
    def __init__(self, reason: str, error_code: str) -> None:
        super().__init__(reason)
        self.reason = reason
        self.error_code = error_code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # a redirect could leave the allowed hosts


def _default_http(method: str, url: str) -> tuple[int, bytes]:
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(urllib.request.Request(url, method=method), timeout=HTTP_TIMEOUT_S) as resp:
            return resp.status, read_reply(lambda: resp.read1(65536), HTTP_MAX_BYTES, HTTP_TOTAL_S, cut=True)
    except urllib.error.HTTPError as err:
        return err.code, read_reply(lambda: err.read1(65536), HTTP_MAX_BYTES, HTTP_TOTAL_S, cut=True) if err.fp else b""


def _validate_payment(params: dict[str, Any], constraints: dict[str, Any], amount: float) -> None:
    moved = params.get("amount")
    if isinstance(moved, bool) or not isinstance(moved, (int, float)) or moved != amount:
        raise ValueError("params.amount must be present and equal amount_eur")
    unknown = set(constraints) - {"allowed_destinations", "max_amount"}
    if unknown:
        raise ValueError(f"no built-in check for constraints {sorted(unknown)}")
    if "allowed_destinations" in constraints and params.get("to") not in constraints["allowed_destinations"]:
        raise ValueError(f"destination {params.get('to')!r} not allowed")
    if "max_amount" in constraints and amount > constraints["max_amount"]:
        raise ValueError("amount above max_amount")


BUILTIN_VALIDATORS: dict[str, ToolValidator] = {"payment:transfer": _validate_payment}


def _clean(text: str) -> str:
    """Make any text signable: lone surrogates become visible escapes."""
    return text[:MAX_TEXT].encode("utf-8", "backslashreplace").decode("utf-8")


def _inside(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _arg_problem(arg: str, sandbox: Path) -> str | None:
    """
    An argument may be a plain word, an option, or a whole relative path inside
    the sandbox. Anything that hides a path inside a larger argument (-o/x,
    of=/x, --out=../x) is refused, because commands parse those in their own ways.
    """
    if arg.startswith("-"):
        return "path inside an option" if ("/" in arg or "\\" in arg or ".." in arg) else None
    if "=" in arg and ("/" in arg or ".." in arg):
        return "path inside a key=value argument"
    if "\\" in arg:
        return "backslash in argument"
    if arg.startswith("/") or arg.startswith("~"):
        return "absolute path"
    if not _inside((sandbox / arg).resolve(), sandbox):
        return "path outside the sandbox"
    return None


def _escaping_links(sandbox: Path) -> list[str]:
    """Symlinks in the sandbox that point outside it would defeat every path check."""
    bad = []
    def fail(exc: OSError) -> None:
        raise exc

    for dirpath, dirnames, filenames in os.walk(sandbox, onerror=fail):
        for name in dirnames + filenames:
            p = Path(dirpath) / name
            if p.is_symlink() and not _inside(p.resolve(), sandbox):
                bad.append(str(p.relative_to(sandbox)))
    return bad


class Witness:
    """
    One boundary per ledger. State (sequence, revocations, spend) is rebuilt
    from the signed ledger at start and before every action, so it survives
    restarts and is shared by every Witness writing to the same ledger.
    """

    def __init__(
        self,
        envelope: AuthorityEnvelope | None = None,
        envelope_path: str | Path | None = None,
        signing_key: Ed25519PrivateKey | None = None,
        signing_key_path: str | Path | None = None,
        ledger_path: str | Path | None = None,
        sandbox_dir: str | Path | None = None,
        issuer_key: Ed25519PublicKey | None = None,
        http_handler: HttpHandler | None = None,
        tool_handlers: dict[str, ToolHandler] | None = None,
        tool_validators: dict[str, ToolValidator] | None = None,
        ledger_id: str | None = None,
        two_phase: bool = False,
        pq_signing_key: Any = None,
    ) -> None:
        self.two_phase = bool(two_phase)
        # Optional ML-DSA-65 key (cryptography >= 46): every receipt and the manifest are then signed twice.
        self._pq_key = pq_signing_key
        self._pq_fingerprint = None
        if pq_signing_key is not None:
            from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
            from .verifier import _pq_fingerprint
            if not isinstance(pq_signing_key, MLDSA65PrivateKey):
                raise ValueError("pq_signing_key must be an ML-DSA-65 private key")
            self._pq_fingerprint = _pq_fingerprint(pq_signing_key.public_key())
        if sandbox_dir is None or ledger_path is None:
            raise ValueError("sandbox_dir and ledger_path are required and must not overlap")
        self.sandbox_dir = Path(sandbox_dir).resolve()
        self.ledger_path = Path(ledger_path).resolve()

        if signing_key is not None:
            self._private_key = signing_key
        elif signing_key_path is not None:
            self._private_key = self._load_key(Path(signing_key_path))
        else:
            raise ValueError("signing_key or signing_key_path is required")

        issuer = issuer_key or self._private_key.public_key()
        if envelope_path is not None:
            self.envelope = AuthorityEnvelope.load(envelope_path, issuer)
        elif envelope is not None:
            # Re-verify even an in-memory envelope: nothing reaches execute() unchecked.
            self.envelope = AuthorityEnvelope.from_chain([e.to_dict() for e in envelope.chain()], issuer)
        else:
            raise ValueError("envelope or envelope_path is required")

        protected = [self.ledger_path, self.ledger_path.with_name(self.ledger_path.name + ".lock")]
        protected += [Path(p).resolve() for p in (signing_key_path, envelope_path) if p is not None]
        for p in protected:
            if _inside(p, self.sandbox_dir):
                raise ValueError(f"{p} is inside the sandbox; the agent could alter it")

        self.http_handler: HttpHandler = http_handler or _default_http
        self.tool_handlers = dict(tool_handlers or {})
        self.tool_validators = {**BUILTIN_VALIDATORS, **(tool_validators or {})}
        self._requested_ledger_id = ledger_id
        self._thread_lock = threading.RLock()
        self._tls = threading.local()  # what the last action produced, for execute_with_output()
        self._reset_state()
        with self._locked():
            self._sync()
        if ledger_id is not None and self._ledger_id not in (None, ledger_id):
            raise ValueError(f"ledger at {self.ledger_path} has id {self._ledger_id}, not {ledger_id}")

    @staticmethod
    def _load_key(path: Path) -> Ed25519PrivateKey:
        if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise ValueError(f"{path} is readable by other users; chmod 600 it")
        key = load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("signing key must be Ed25519")
        return key

    # ----- ledger state

    def _reset_state(self) -> None:
        self._offset = 0
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self._ledger_id: str | None = None
        self._revoked: dict[str, str] = {}
        self._spent: dict[str, Decimal] = {}
        self._bought: dict[tuple[str, Any], Decimal] = {}  # (authority, purchase) -> what its attempts count for
        self._allowed_receipts: set[str] = set()
        self._pending: dict[str, dict[str, Any]] = {}  # prepare receipt hash -> the prepare receipt
        self._last_line = b""

    @contextmanager
    def _locked(self) -> Iterator[None]:
        with self._thread_lock:
            self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
            if fcntl is None and msvcrt is None:
                # Without a cross-process lock, two boundaries on one ledger corrupt the chain. Refuse.
                raise RuntimeError("no cross-process file lock on this platform; refusing to write the ledger")
            lock_path = self.ledger_path.with_name(self.ledger_path.name + ".lock")
            with lock_path.open("a+b") as lock_file:
                if fcntl is not None:
                    fcntl.flock(lock_file, fcntl.LOCK_EX)
                else:
                    _msvcrt_lock(lock_file)
                # Released only once acquired (an error above leaves nothing to release).
                try:
                    yield
                finally:
                    if fcntl is not None:
                        fcntl.flock(lock_file, fcntl.LOCK_UN)
                    else:
                        lock_file.seek(0)
                        msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)

    def _sync(self) -> None:
        """Replay receipts appended since the last read (by us or another process)."""
        if not self.ledger_path.exists():
            return
        with self.ledger_path.open("rb") as fh:
            if self._offset:
                fh.seek(self._offset - len(self._last_line))
                if fh.read(len(self._last_line)) != self._last_line:
                    raise RuntimeError("ledger was truncated or rewritten under the boundary; refusing to continue")
            data = fh.read()
        if data and not data.endswith(b"\n"):
            raise RuntimeError("ledger ends with a partial line; refusing to continue")
        for raw in data.split(b"\n")[:-1]:
            try:
                r = _loads(raw.decode("utf-8"))
                if not isinstance(r, dict) or not {"seq", "prev_hash", "ledger_id", "receipt_hash"} <= r.keys():
                    raise ValueError("missing fields")
            except ValueError as exc:
                raise RuntimeError(f"ledger has a malformed line after seq {self._seq}; refusing to continue") from exc
            if r["seq"] != self._seq + 1 or r["prev_hash"] != self._prev_hash:
                raise RuntimeError(f"ledger is not a valid chain at seq {r.get('seq')}")
            # Budgets and revocations are rebuilt from these lines, so each one has to be ours, unchanged.
            try:
                body = canonical_json({k: v for k, v in r.items() if k not in ("receipt_hash", "signature", "pq_signature")})
                ours = sha256_prefixed(body) == r["receipt_hash"] and _check_sig(self._private_key.public_key(), body, r.get("signature"))
            except (TypeError, ValueError):
                ours = False
            if not ours:
                raise RuntimeError(f"ledger line {r['seq']} was changed, or signed by another key; refusing to continue")
            if self._ledger_id is None:
                self._ledger_id = r["ledger_id"]
            elif r["ledger_id"] != self._ledger_id:
                raise RuntimeError("ledger mixes several ledger_id values")
            if r.get("prepares") is not None:
                self._pending.pop(r["prepares"], None)  # resolved by an execute-phase or recover-phase receipt
            if r.get("kind") == "revocation":
                ref = r["revoked_authority_ref"]
                self._revoked.setdefault(ref, r["ts"])
            elif r.get("decision") == "prepared":
                self._pending[r["receipt_hash"]] = r
            elif r.get("decision") == "recovered":
                if r.get("resolution") == "charged":
                    self._charge(r["authority_chain"], r["amount_eur"], self._purchase(r))
            elif r.get("decision") == "allowed":
                self._charge(r["authority_chain"], r["amount_eur"], self._purchase(r))
                self._allowed_receipts.add(r["receipt_hash"])
            self._seq = r["seq"]
            self._prev_hash = r["receipt_hash"]
            self._last_line = raw + b"\n"
        self._offset += len(data)

    def spent(self, authority_ref: str | None = None) -> float:
        with self._locked():
            self._sync()
            return float(self._spent.get(authority_ref or self.envelope.authority_ref, Decimal(0)))

    def _purchase(self, action: dict[str, Any]) -> tuple[str, int] | None:
        """The named purchase an x402:pay call is an attempt at. Its attempts share one payment number, so the token
        settles one of them at most, and they count once. Only when the root envelope names purchases, and execute() then
        runs only a rail bound to that envelope: another one would use other numbers. See pay_once.py."""
        intent = action.get("intent") or {}
        if intent.get("tool") != "x402:pay" or self.envelope.root_authority_ref() not in action.get("authority_chain", []) \
                or not any(s.get("tool") == "x402:pay" and "purchases" in (s.get("constraints") or {}) for s in self.envelope.chain()[0].scopes):
            return None
        params = intent.get("params") or {}
        name, copy = params.get("purchase"), params.get("copy", 1)
        return (name, copy) if isinstance(name, str) and type(copy) is int else None  # anything else is for validate() to refuse

    def _extra(self, authority_ref: str, amount: Any, purchase: tuple[str, int] | None) -> Decimal:
        """What this action adds to the total: for another attempt at one purchase, only what it asks above the others."""
        return _dec(amount) if purchase is None else max(Decimal(0), _dec(amount) - self._bought.get((authority_ref, purchase), Decimal(0)))

    def _charge(self, refs: list[str], amount: Any, purchase: tuple[str, int] | None) -> None:
        for ref in refs:
            extra = self._extra(ref, amount, purchase)
            self._spent[ref] = self._spent.get(ref, Decimal(0)) + extra
            if purchase is not None:
                self._bought[(ref, purchase)] = self._bought.get((ref, purchase), Decimal(0)) + extra

    def _reserved(self, authority_ref: str, purchase: tuple[str, int] | None = None, amount: Any = 0) -> Decimal:
        """Amount held by prepared operations that never got an execute-phase receipt (in flight or crashed), with this
        action added. Several attempts at one purchase hold what the dearest one asks above what is already counted."""
        held, attempts = Decimal(0) if purchase else _dec(amount), {purchase: _dec(amount)} if purchase else {}
        for r in self._pending.values():
            if authority_ref in r["authority_chain"]:
                named = self._purchase(r)
                if named is None:
                    held += _dec(r["amount_eur"])
                else:
                    attempts[named] = max(attempts.get(named, Decimal(0)), _dec(r["amount_eur"]))
        return held + sum((self._extra(authority_ref, most, named) for named, most in attempts.items()), Decimal(0))

    def _drop_partial_line(self, length: int) -> None:
        """A write that failed halfway, on a full disk for instance, leaves the start of a line. It is ours and it holds
        nothing: without it the ledger can go on. A whole line stays, and the next read counts it."""
        try:
            with self.ledger_path.open("r+b") as fh:
                if self._offset < fh.seek(0, os.SEEK_END) < self._offset + length:
                    fh.truncate(self._offset)
        except OSError:
            pass  # the next read refuses a partial line

    def _append(self, payload: dict[str, Any]) -> dict[str, Any]:
        ledger_id = self._ledger_id or self._requested_ledger_id or secrets.token_hex(16)
        payload = {
            "version": "rwr-1",
            "ledger_id": ledger_id,
            "seq": self._seq + 1,
            "ts": datetime.now(timezone.utc).isoformat(),
            **payload,
            "prev_hash": self._prev_hash,
        }
        if self._pq_fingerprint is not None:
            payload["pq_key"] = self._pq_fingerprint  # signed by both keys, so the PQ signature cannot be stripped
        canonical = canonical_json(payload)  # if this raises, no state has changed
        receipt = {**payload, "receipt_hash": sha256_prefixed(canonical), "signature": sign_ed25519(self._private_key, canonical)}
        if self._pq_key is not None:
            import base64 as _b64
            receipt["pq_signature"] = "ml-dsa-65:" + _b64.b64encode(self._pq_key.sign(canonical.encode("utf-8"))).decode("ascii")
        line = (json.dumps(receipt, ensure_ascii=False) + "\n").encode("utf-8")
        try:
            with self.ledger_path.open("ab") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
        except BaseException:
            self._drop_partial_line(len(line))
            raise
        self._ledger_id = ledger_id
        self._seq += 1
        self._offset += len(line)
        self._last_line = line
        self._prev_hash = receipt["receipt_hash"]
        if receipt.get("decision") == "allowed":
            self._allowed_receipts.add(receipt["receipt_hash"])
        if receipt.get("decision") == "prepared":
            self._pending[receipt["receipt_hash"]] = receipt
        elif receipt.get("prepares") is not None:
            self._pending.pop(receipt["prepares"], None)  # resolved by an execute-phase or recover-phase receipt
        return receipt

    # ----- confinement evidence

    def record_confinement(self, agent_pid: int, agent_path_in_cage: str | None = None) -> dict[str, Any]:
        """Measure the agent's cage from outside and sign the raw facts. The verdict is left to the verifier."""
        from .confinement import measure
        facts = measure(agent_pid, agent_path_in_cage)
        with self._locked():
            self._sync()
            return self._append({"kind": "confinement", "facts": facts})

    # ----- recovery of orphan preparations

    def orphans(self) -> list[dict[str, Any]]:
        """Prepared operations with no execute-phase and no recover-phase receipt (in flight or crashed)."""
        with self._locked():
            self._sync()
            return [dict(r) for r in self._pending.values()]

    def recover(self, op_id: str, resolution: str, note: str = "") -> dict[str, Any]:
        """Close an orphan preparation with a signed receipt. Operator-only: not reachable through execute().

        resolution "released": the operator states that nothing ran; the reservation is freed.
        resolution "charged": the operator states that the effect happened; the amount is spent.
        The receipt records that the operator made this claim. The boundary did not observe the outcome."""
        if resolution not in ("released", "charged"):
            raise ValueError("resolution must be 'released' or 'charged'")
        with self._locked():
            self._sync()
            prep = next((r for r in self._pending.values() if r.get("op_id") == op_id), None)
            if prep is None:
                raise ValueError(f"no orphan preparation with op_id {op_id!r}")
            receipt = self._append({
                "kind": "action", "authority_ref": prep["authority_ref"],
                "root_authority_ref": prep["root_authority_ref"], "authority_chain": prep["authority_chain"],
                "actor_ref": prep["actor_ref"], "hop_count": prep["hop_count"], "parent_receipt_hash": None,
                "intent": prep["intent"], "amount_eur": prep["amount_eur"], "execution_mode": "boundary_executes",
                "decision": "recovered", "phase": "recover", "op_id": op_id, "prepares": prep["receipt_hash"],
                "resolution": resolution, "asserted_by": "operator", "note": _clean(note),
                "execution_duration_ms": 0.0,
                "result_hash": sha256_prefixed(canonical_json({"recovered": op_id, "resolution": resolution})),
                "result_summary": _clean(f"recovered: {resolution}")})
            if resolution == "charged":
                self._charge(prep["authority_chain"], prep["amount_eur"], self._purchase(prep))
            return receipt

    # ----- revocation and export

    def revoke(self, target: AuthorityEnvelope | str | None = None) -> dict[str, Any]:
        """Revocation is itself a signed receipt in the ledger, so it survives restarts."""
        if isinstance(target, AuthorityEnvelope):
            ref, agent = target.authority_ref, target.agent_id
        else:
            ref = target or self.envelope.authority_ref
            agent = next((e.agent_id for e in self.envelope.chain() if e.authority_ref == ref), None)
        with self._locked():
            self._sync()
            receipt = self._append({"kind": "revocation", "revoked_authority_ref": ref, "revoked_agent_id": agent})
            self._revoked.setdefault(ref, receipt["ts"])
            return receipt

    def execute_with_output(self, tool: str, params: dict[str, Any], **kwargs: Any) -> tuple[dict[str, Any], Any]:
        """Like execute(), and also return what the action produced: stdout and stderr for bash, status and
        body for HTTP, the handler's result otherwise. The receipt commits to it through result_hash (for
        HTTP, through the SHA-256 of the body). Denials raise WitnessDeniedError exactly as execute() does."""
        self._tls.__dict__.pop("last_output", None)
        receipt = self.execute(tool, params, **kwargs)
        return receipt, self._tls.__dict__.pop("last_output", None)

    def budget_status(self) -> dict[str, Any]:
        """Spent, reserved and remaining budget of the envelope in use, replayed from the ledger."""
        with self._locked():
            self._sync()
            env = self.envelope
            spent = self._spent.get(env.authority_ref, Decimal(0))
            reserved = self._reserved(env.authority_ref)
            total = _dec(env.budget["max_total"])
            return {
                "currency": env.budget.get("currency", "EUR"),
                "max_per_action": env.budget["max_per_action"],
                "max_total": env.budget["max_total"],
                "spent": float(spent),
                "reserved": float(reserved),
                "remaining": float(max(Decimal(0), total - spent - reserved)),
                "receipts": self._seq,
                "valid_until": env.valid_until,
            }

    def export_bundle(self, output_dir: str | Path) -> Path:
        with self._locked():
            self._sync()
            return export_bundle(self.ledger_path, self._private_key, output_dir, pq_signing_key=self._pq_key)

    # ----- intent checks

    def _normalize(self, tool: Any, params: Any, amount: Any, reason: Any, delegation_reason: Any,
                   parent_receipt_hash: Any) -> tuple[dict[str, Any], float, str | None]:
        """Return a signable intent. If the input is not signable, describe it by hash instead."""
        intent = {"tool": tool, "params": params, "reason": reason, "delegation_reason": delegation_reason}
        try:
            problem = self._problem(tool, params, amount, reason, delegation_reason, parent_receipt_hash)
            if problem is None:
                problem = _shape_problem(params)
            if problem is None and len(canonical_json(intent).encode("utf-8")) > MAX_INTENT_BYTES:
                problem = f"intent larger than {MAX_INTENT_BYTES} bytes"
        except Exception as exc:  # lone surrogates, huge or deep values, anything odd
            problem = f"intent cannot be signed: {type(exc).__name__}"
        if problem is None:
            return intent, float(amount), None
        try:
            raw = repr((tool, params, amount, reason, delegation_reason, parent_receipt_hash))
        except Exception:
            raw = f"<unrepresentable {type(params).__name__}>"
        name = tool if isinstance(tool, str) else type(tool).__name__
        safe = {
            "tool": _clean(name[:200]),
            "unsignable_intent_sha256": sha256_prefixed(raw.encode("utf-8", "backslashreplace")),
        }
        return safe, 0.0, problem

    def _problem(self, tool: Any, params: Any, amount: Any, reason: Any, delegation_reason: Any,
                 parent_receipt_hash: Any) -> str | None:
        if not isinstance(tool, str) or not tool or len(tool) > 200:
            return "tool must be a non-empty string"
        if not isinstance(params, dict):
            return "params must be an object"
        if isinstance(amount, bool) or not isinstance(amount, (int, float)):
            return "amount_eur must be a number"
        if isinstance(amount, int) and abs(amount) > 2**53:
            return "amount_eur is too large"
        if not math.isfinite(amount) or amount < 0:
            return "amount_eur must be a finite number >= 0"
        if any(v is not None and (not isinstance(v, str) or len(v) > MAX_TEXT) for v in (reason, delegation_reason)):
            return f"reason fields must be strings of at most {MAX_TEXT} characters"
        if parent_receipt_hash is not None and (
            not isinstance(parent_receipt_hash, str) or parent_receipt_hash not in self._allowed_receipts
        ):
            return "parent_receipt_hash is not an allowed action of this ledger"
        return None

    # ----- executors

    def _run_bash(self, params: dict[str, Any], constraints: dict[str, Any]) -> tuple[dict[str, Any], str]:
        cmd = params.get("command")
        if not isinstance(cmd, str):
            raise _Denied("command must be a string", "BASH_COMMAND_DENIED")
        allowed = constraints.get("allowed_commands", [])
        if SHELL_METACHAR_RE.search(cmd):
            raise _Denied(f"command {cmd!r} uses shell metacharacters", "BASH_COMMAND_DENIED")
        try:
            argv = shlex.split(cmd)
        except ValueError as exc:
            raise _Denied(f"command {cmd!r} cannot be parsed: {exc}", "BASH_COMMAND_DENIED") from exc
        if not argv or argv[0] not in allowed:
            raise _Denied(f"command {argv[0] if argv else '(empty)'!r} not in {allowed}", "BASH_COMMAND_DENIED")
        for arg in argv[1:]:
            why = _arg_problem(arg, self.sandbox_dir)
            if why:
                raise _Denied(f"argument {arg!r} refused: {why}", "PATH_OUTSIDE_SANDBOX")
        try:
            links = _escaping_links(self.sandbox_dir)
        except (OSError, RuntimeError) as exc:
            raise _Denied(f"sandbox cannot be inspected: {type(exc).__name__}", "SANDBOX_UNREADABLE") from exc
        if links:
            raise _Denied(f"sandbox contains links pointing outside: {links[:5]}", "SANDBOX_COMPROMISED")
        try:
            proc = subprocess.run(
                argv, cwd=self.sandbox_dir, stdin=subprocess.DEVNULL, capture_output=True,
                timeout=BASH_TIMEOUT_S, check=False, env={"PATH": self._safe_path(), "LANG": "C.UTF-8"},
            )
        except FileNotFoundError:
            return {"exit_code": 127, "stdout": "", "stderr": f"{argv[0]}: command not found"}, f"{argv[0]}: not found"
        except subprocess.TimeoutExpired:
            return {"exit_code": None, "error": "TIMEOUT"}, f"{argv[0]}: timed out after {BASH_TIMEOUT_S}s"
        result = {
            "exit_code": proc.returncode,
            "stdout": proc.stdout.decode("utf-8", errors="replace"),
            "stderr": proc.stderr.decode("utf-8", errors="replace"),
        }
        return result, f"{argv[0]}: exit {proc.returncode}"

    def _safe_path(self) -> str:
        """Absolute PATH entries outside the sandbox only, so the agent cannot plant a binary."""
        keep = []
        for entry in os.environ.get("PATH", "/usr/bin:/bin").split(os.pathsep):
            if entry and os.path.isabs(entry) and not _inside(Path(entry).resolve(), self.sandbox_dir):
                keep.append(entry)
        return os.pathsep.join(keep) or "/usr/bin:/bin"

    def _check_http(self, params: dict[str, Any], constraints: dict[str, Any]) -> tuple[str, str]:
        method = params.get("method", "GET")
        url = params.get("url")
        if not isinstance(method, str) or not isinstance(url, str):
            raise _Denied("method and url must be strings", "HTTP_DENIED")
        method = method.upper()
        if URL_FORBIDDEN_RE.search(url):
            raise _Denied("url contains userinfo, backslashes, spaces or control characters", "HTTP_DENIED")
        try:
            parsed = urlparse(url)
            port = parsed.port
        except ValueError as exc:
            raise _Denied(f"url cannot be parsed: {exc}", "HTTP_DENIED") from exc
        if (parsed.scheme != "https" or parsed.hostname not in constraints.get("allowed_hosts", [])
                or port not in (None, 443) or method not in constraints.get("methods", ["GET"])):
            raise _Denied(f"HTTP request outside scope ({method} {url})", "HTTP_DENIED")
        clean = urlunparse(("https", parsed.hostname, parsed.path or "/", parsed.params, parsed.query, ""))
        return method, clean

    def _run_http(self, method: str, url: str) -> tuple[dict[str, Any], str]:
        status, body = self.http_handler(method, url)
        body = body if isinstance(body, bytes) else str(body).encode("utf-8")
        self._tls.raw = {"status": status, "body": body}
        return {"status": status, "body_sha256": sha256_prefixed(body), "bytes": len(body)}, f"HTTP {status}, {len(body)} bytes"

    def _run_handler(self, tool: str, params: dict[str, Any]) -> tuple[dict[str, Any], str]:
        output = self.tool_handlers[tool](params)
        try:
            if _shape_problem(output) is None and len(canonical_json(output).encode("utf-8")) <= MAX_INTENT_BYTES:
                return {"ok": True, "output": output}, f"{tool}: ok"
            raise ValueError("output too deep or too large to embed")
        except Exception:
            try:
                digest = sha256_prefixed(repr(output).encode("utf-8", "backslashreplace"))
            except Exception:
                digest = None
            return {"ok": True, "output_type": type(output).__name__, "output_repr_sha256": digest}, f"{tool}: ok"

    # ----- main entry

    def execute(
        self,
        tool: str,
        params: dict[str, Any],
        amount_eur: float = 0.0,
        reason: str | None = None,
        delegation_reason: str | None = None,
        parent_receipt_hash: str | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        with self._locked():
            self._sync()
            intent, amount, problem = self._normalize(tool, params, amount_eur, reason, delegation_reason,
                                                      parent_receipt_hash)
            env = self.envelope
            base = {
                "kind": "action",
                "authority_ref": env.authority_ref,
                "root_authority_ref": env.root_authority_ref(),
                "authority_chain": env.authority_chain(),
                "actor_ref": env.agent_id,
                "hop_count": env.delegation_depth,
                "parent_receipt_hash": parent_receipt_hash if problem is None else None,
                "intent": intent,
                "amount_eur": amount,
                "execution_mode": "boundary_executes",
            }

            def record(decision: str, result: dict[str, Any], summary: str, denial: str | None = None) -> dict[str, Any]:
                payload = {**base, "decision": decision,
                           "execution_duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                           "result_hash": sha256_prefixed(canonical_json(result)),
                           "result_summary": _clean(summary)}
                if denial is not None:
                    payload["denial_reason"] = _clean(denial)
                return self._append(payload)

            def deny(text: str, code: str) -> None:
                receipt = record("denied", {"error": code}, f"denied: {code}", text)
                raise WitnessDeniedError(text, receipt["receipt_hash"], receipt)

            if problem is not None:
                deny(problem, "INTENT_INVALID")
            for e in env.chain():
                if e.authority_ref in self._revoked:
                    deny(f"authority revoked: {e.authority_ref}", "AUTHORITY_REVOKED")
            now = datetime.now(timezone.utc)
            try:
                valid = (datetime.fromisoformat(env.valid_from.replace("Z", "+00:00")) <= now
                         <= datetime.fromisoformat(env.valid_until.replace("Z", "+00:00")))
            except (ValueError, TypeError):
                valid = False
            if not valid:
                deny("envelope is outside its validity window", "ENVELOPE_NOT_VALID")
            purchase = self._purchase(base)
            for e in env.chain():
                if _dec(amount) > _dec(e.budget["max_per_action"]):
                    deny(f"amount above max_per_action of {e.agent_id}", "BUDGET_EXCEEDED")
                if (self._spent.get(e.authority_ref, Decimal(0)) + self._reserved(e.authority_ref, purchase, amount)
                        > _dec(e.budget["max_total"])):
                    deny(f"total budget of {e.agent_id} exceeded", "BUDGET_EXCEEDED")

            scope = next((s for s in env.scopes if s.get("tool") == tool), None)
            if scope is None:
                deny(f"tool {tool!r} is not in scope", "TOOL_NOT_IN_SCOPE")
            constraints = scope.get("constraints", {})

            try:
                if tool == "bash":
                    runner: Callable[[], tuple[dict[str, Any], str]] = lambda: self._run_bash(params, constraints)
                elif tool == "http_request":
                    method, url = self._check_http(params, constraints)
                    runner = lambda: self._run_http(method, url)
                else:
                    if tool not in self.tool_handlers:
                        raise _Denied(f"no executor for {tool!r}; refusing to sign an action that did not run",
                                      "NO_EXECUTOR")
                    validator = self.tool_validators.get(tool)
                    if constraints and validator is None:
                        raise _Denied(f"constraints on {tool!r} have no validator", "CONSTRAINTS_UNENFORCEABLE")
                    if validator is not None:
                        try:
                            unit = getattr(validator, "budget_currency", None)
                            signed_unit = env.budget.get("currency", "EUR")
                            if unit is not None and unit(constraints) != signed_unit:
                                raise ValueError(f"the signed budget is in {signed_unit}, "
                                                 f"this payment is in {unit(constraints)}")
                            validator(params, constraints, amount)
                        except (ValueError, KeyError, TypeError) as exc:
                            raise _Denied(f"constraint check failed: {exc}", "CONSTRAINT_VIOLATION") from exc
                    if purchase is not None and getattr(self.tool_handlers[tool], "mandate", None) != env.root_authority_ref():
                        raise _Denied("the payment rail is bound to another envelope: its attempts would not share one number",
                                      "CONSTRAINT_VIOLATION")
                    runner = lambda: self._run_handler(tool, params)
            except _Denied as d:
                deny(d.reason, d.error_code)

            if self.two_phase or tool == "x402:pay":  # money that leaves just before a crash has to stay counted
                # Phase 1: sign and persist the intent BEFORE anything runs. The phase, the operation id
                # and the link are set here by the boundary, never taken from the caller.
                op_id = secrets.token_hex(16)
                prep = self._append({**base, "decision": "prepared", "phase": "prepare", "op_id": op_id,
                                     "execution_duration_ms": 0.0,
                                     "result_hash": sha256_prefixed(canonical_json({"prepared": op_id})),
                                     "result_summary": _clean(f"prepared: {tool}")})
                base = {**base, "phase": "execute", "op_id": op_id, "prepares": prep["receipt_hash"]}

            self._tls.__dict__.pop("raw", None)
            try:
                result, summary = runner()
            except _Denied as d:  # raised before anything ran
                deny(d.reason, d.error_code)
            except ActionNotExecuted as exc:  # the handler stopped before doing anything
                deny(_clean(str(exc)) or "handler did not execute the action", "NOT_EXECUTED")
            except Exception as exc:  # it may have partly run: record the failure as the outcome
                result = {"error": type(exc).__name__, "detail": _clean(str(exc))}
                summary = f"{tool}: raised {type(exc).__name__}"
            receipt = record("allowed", result, summary)
            self._charge(env.authority_chain(), amount, purchase)
            self._tls.last_output = self._tls.__dict__.pop("raw", result)
            return receipt
