"""Authority envelopes (rwe-1): who may do what, for how long, with how much money."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import canonical_json, sha256_prefixed, sign_ed25519, verify_ed25519

_FIELDS = (
    "version", "agent_id", "created_by", "purpose", "parent_authority_ref",
    "delegation_depth", "valid_from", "valid_until", "scopes", "budget",
    "revocation_endpoint",
)


class AuthorityAmplificationError(PermissionError):
    """A delegation tried to get more than its parent holds."""


class EnvelopeError(ValueError):
    """An envelope or envelope chain failed verification."""


# What these tools compare with `in`. On a text, `in` also finds parts of it: "eip155:84532" would allow "eip155:8453".
_LISTS = {"bash": ("allowed_commands",), "http_request": ("allowed_hosts", "methods"), "payment:transfer": ("allowed_destinations",),
          "x402:pay": ("allowed_destinations", "allowed_hosts", "networks", "assets")}


def _check_lists(scopes: Any) -> None:
    """Refuse a limit written as a text where a list is meant, before it is signed and again when it is loaded."""
    if not isinstance(scopes, (list, tuple)):
        raise ValueError("scopes must be a list")
    for scope in scopes:
        if not isinstance(scope, dict) or not isinstance(scope.get("constraints", {}), dict):
            raise ValueError("a scope and its constraints must be objects")
        tool, constraints = scope.get("tool"), scope.get("constraints", {})
        for key in _LISTS.get(tool, ()) if isinstance(tool, str) else ():
            value = constraints.get(key, [])
            if not isinstance(value, (list, tuple)) or not all(isinstance(v, str) and v for v in value):
                raise ValueError(f"{key} of {tool!r} must be a list of texts, such as [\"...\"], got {value!r}")


def _check_amount(name: str, value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a finite number >= 0, got {value!r}")
    return value


@dataclass
class AuthorityEnvelope:
    version: str
    agent_id: str
    created_by: str
    purpose: str
    authority_ref: str
    parent_authority_ref: str | None
    delegation_depth: int
    valid_from: str
    valid_until: str
    scopes: list[dict[str, Any]]
    budget: dict[str, Any]
    revocation_endpoint: str | None
    signature: str
    _ancestors: list["AuthorityEnvelope"] = field(default_factory=list, repr=False)

    @classmethod
    def issue(
        cls,
        private_key: Ed25519PrivateKey,
        agent_id: str,
        created_by: str,
        purpose: str,
        scopes: list[dict[str, Any]],
        max_per_action: float,
        max_total: float,
        currency: str | None = None,
        ttl_hours: int = 168,
        parent: "AuthorityEnvelope | None" = None,
        revocation_endpoint: str | None = None,
    ) -> "AuthorityEnvelope":
        _check_amount("max_per_action", max_per_action)
        _check_amount("max_total", max_total)
        _check_lists(scopes)
        if currency is None:
            currency = parent.budget.get("currency", "EUR") if parent is not None else "EUR"
        if not isinstance(currency, str) or not currency:
            raise ValueError("currency must be a non-empty string")
        if parent is not None:
            _check_same_currency(parent.budget, {"currency": currency})
            validate_delegation_narrowing(parent, scopes, max_per_action, max_total)
            valid_from, valid_until = parent.valid_from, parent.valid_until
        else:
            now = datetime.now(timezone.utc)
            valid_from = (now - timedelta(minutes=1)).isoformat()
            valid_until = (now + timedelta(hours=ttl_hours)).isoformat()

        core = {
            "version": "rwe-1",
            "agent_id": agent_id,
            "created_by": created_by,
            "purpose": purpose,
            "parent_authority_ref": parent.authority_ref if parent else None,
            "delegation_depth": (parent.delegation_depth + 1) if parent else 0,
            "valid_from": valid_from,
            "valid_until": valid_until,
            "scopes": scopes,
            "budget": {"currency": currency, "max_per_action": max_per_action, "max_total": max_total},
            "revocation_endpoint": revocation_endpoint,
        }
        authority_ref = sha256_prefixed(canonical_json(core))
        signature = sign_ed25519(private_key, canonical_json({**core, "authority_ref": authority_ref}))
        return cls(
            **core,
            authority_ref=authority_ref,
            signature=signature,
            _ancestors=[*parent._ancestors, parent] if parent else [],
        )

    # ----- identity

    def core(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in _FIELDS}

    def chain(self) -> list["AuthorityEnvelope"]:
        return [*self._ancestors, self]

    def authority_chain(self) -> list[str]:
        """Refs from the root envelope down to this one."""
        return [env.authority_ref for env in self.chain()]

    def root_authority_ref(self) -> str:
        return self.chain()[0].authority_ref

    def verify_signature(self, public_key: Ed25519PublicKey) -> bool:
        core = self.core()
        if sha256_prefixed(canonical_json(core)) != self.authority_ref:
            return False
        return verify_ed25519(public_key, canonical_json({**core, "authority_ref": self.authority_ref}), self.signature)

    # ----- storage

    def to_dict(self) -> dict[str, Any]:
        return {**self.core(), "authority_ref": self.authority_ref, "signature": self.signature}

    def save(self, path: str | Path) -> None:
        """Write the whole chain, root first, so ancestry survives a restart."""
        Path(path).write_text(json.dumps([env.to_dict() for env in self.chain()], indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path, issuer_key: Ed25519PublicKey) -> "AuthorityEnvelope":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        items = raw if isinstance(raw, list) else [raw]
        return cls.from_chain(items, issuer_key)

    @classmethod
    def from_chain(cls, items: list[dict[str, Any]], issuer_key: Ed25519PublicKey) -> "AuthorityEnvelope":
        """Rebuild and re-check a delegation chain. Every link is verified, nothing is trusted."""
        if not items:
            raise EnvelopeError("empty envelope chain")
        chain: list[AuthorityEnvelope] = []
        for depth, item in enumerate(items):
            try:
                env = cls(**{k: item[k] for k in (*_FIELDS, "authority_ref", "signature")})
            except (KeyError, TypeError) as exc:
                raise EnvelopeError(f"malformed envelope at depth {depth}: {exc}") from exc
            if env.version != "rwe-1":
                raise EnvelopeError(f"unsupported envelope version {env.version!r}")
            if not env.verify_signature(issuer_key):
                raise EnvelopeError(f"bad signature or authority_ref at depth {depth}")
            try:
                _check_lists(env.scopes)
            except ValueError as exc:
                raise EnvelopeError(f"at depth {depth}: {exc}") from exc
            if env.delegation_depth != depth:
                raise EnvelopeError(f"delegation_depth {env.delegation_depth} at position {depth}")
            if depth == 0:
                if env.parent_authority_ref is not None:
                    raise EnvelopeError("root envelope has a parent")
            else:
                parent = chain[-1]
                if env.parent_authority_ref != parent.authority_ref:
                    raise EnvelopeError(f"broken delegation link at depth {depth}")
                if (env.valid_from, env.valid_until) != (parent.valid_from, parent.valid_until):
                    raise EnvelopeError(f"validity window differs from parent at depth {depth}")
                try:
                    _check_same_currency(parent.budget, env.budget)
                    validate_delegation_narrowing(
                        parent, env.scopes, env.budget["max_per_action"], env.budget["max_total"]
                    )
                except AuthorityAmplificationError as exc:
                    raise EnvelopeError(f"amplification at depth {depth}: {exc}") from exc
            env._ancestors = list(chain)
            chain.append(env)
        return chain[-1]


def _check_same_currency(parent: dict[str, Any], child: dict[str, Any]) -> None:
    """Limits are compared as numbers, so both must count the same thing."""
    ours, theirs = child.get("currency", "EUR"), parent.get("currency", "EUR")
    if ours != theirs:
        raise AuthorityAmplificationError(f"budget in {ours!r}, parent in {theirs!r}")


def _scopes_by_tool(scopes: list[dict[str, Any]], who: str) -> dict[str, dict[str, Any]]:
    by_tool: dict[str, dict[str, Any]] = {}
    for scope in scopes:
        tool = scope.get("tool")
        if not isinstance(tool, str):
            raise AuthorityAmplificationError(f"{who} scope without a tool name")
        if tool in by_tool:
            # Two scopes for one tool would make "which one applies" ambiguous.
            raise AuthorityAmplificationError(f"{who} lists tool '{tool}' twice")
        by_tool[tool] = scope.get("constraints", {})
    return by_tool


def validate_delegation_narrowing(
    parent: AuthorityEnvelope,
    requested_scopes: list[dict[str, Any]],
    max_per_action: float,
    max_total: float,
) -> None:
    _check_amount("max_per_action", max_per_action)
    _check_amount("max_total", max_total)
    if max_per_action > parent.budget["max_per_action"]:
        raise AuthorityAmplificationError(
            f"max_per_action {max_per_action} > parent {parent.budget['max_per_action']}"
        )
    if max_total > parent.budget["max_total"]:
        raise AuthorityAmplificationError(f"max_total {max_total} > parent {parent.budget['max_total']}")

    parent_by_tool = _scopes_by_tool(parent.scopes, "parent")
    for tool, c in _scopes_by_tool(requested_scopes, "child").items():
        if tool not in parent_by_tool:
            raise AuthorityAmplificationError(f"tool '{tool}' absent from parent envelope")
        p = parent_by_tool[tool]

        if tool == "http_request":
            for key, default in (("allowed_hosts", []), ("methods", ["GET"])):
                extra = set(c.get(key, default)) - set(p.get(key, default))
                if extra:
                    raise AuthorityAmplificationError(f"{key} not in parent: {sorted(extra)}")
        elif tool == "bash":
            extra = set(c.get("allowed_commands", [])) - set(p.get("allowed_commands", []))
            if extra:
                raise AuthorityAmplificationError(f"commands not in parent: {sorted(extra)}")
        elif tool == "payment:transfer":
            extra = set(c.get("allowed_destinations", [])) - set(p.get("allowed_destinations", []))
            if extra or ("allowed_destinations" in p and "allowed_destinations" not in c):
                raise AuthorityAmplificationError(f"destinations not in parent: {sorted(extra) or 'all'}")
            if "max_amount" in p and c.get("max_amount", math.inf) > p["max_amount"]:
                raise AuthorityAmplificationError("max_amount above parent")
            unknown = (set(c) | set(p)) - {"allowed_destinations", "max_amount"}
            if unknown and {k: c.get(k) for k in unknown} != {k: p.get(k) for k in unknown}:
                raise AuthorityAmplificationError(f"unknown constraints must match parent: {sorted(unknown)}")
        elif c != p:
            # Unknown constraint semantics cannot be proven narrower, so they must be identical.
            raise AuthorityAmplificationError(f"constraints for '{tool}' must match the parent exactly")
