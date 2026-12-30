"""Close an EIP-3009 authorization from a proof of the token's storage, not from a node's answer.

closure.py records what one node said authorizationState returned. A node that lies, or is wrong, is believed.
Here the node hands over an EIP-1186 proof (eth_getProof). check_proof() replays it offline, up from the storage
word to the state root of a block whose hash the caller supplies. A wrong answer no longer verifies.

What is checked, in order:
1. the header fields hash to `final_block_hash`, so number, timestamp and state root come from that block;
2. the token account is in that state and runs the code named in the profile;
3. for a proxy, the implementation slot holds the expected address and that account runs the expected code;
4. the word authorizationState reads is zero, or one, in the token's storage.

What the caller still has to trust:
- that `final_block_hash` is a final block of the right chain. No storage proof can show finality. A header does not
  name its chain either;
- the profile. The place of the word differs between tokens, and a wrong place reads zero, exactly like an
  authorization nobody used. A profile must be measured on the token's real code, never guessed.

A word equal to one means used or cancelled. The proof cannot tell which; closure.close() needs the event for that.

Asking the node for a proof of this word was put forward by Roberto Locatelli on x402-foundation/wg-tax#10. This is
a separate implementation.
"""

from __future__ import annotations

from typing import Any, Callable

from .closure import EXPIRED, OPEN
from .evmproof import (EMPTY_ROOT, _HEADER, _HEADER_LATER, _decode, _encode, _word, header_hash, mapping_slot,  # noqa: F401
                       token_storage, trie_value)
from .keccak import keccak256
from .onchain import REFUSED, _deadline, _hex_field, _int, _quantity, _rpc_post

SET = "used_or_cancelled"


def authorization_slot(payer: str, nonce: str, mapping_slot: int) -> bytes:
    """Where mapping(address => mapping(bytes32 => bool)) at `mapping_slot` keeps (payer, nonce)."""
    outer = keccak256(bytes(12) + bytes.fromhex(_hex_field(payer, 40)[2:]) + mapping_slot.to_bytes(32, "big"))
    return keccak256(bytes.fromhex(_hex_field(nonce, 64)[2:]) + outer)


def read_proof(rpc_url: str, profile: dict[str, Any], payer: str, nonce: str, tag: str = "finalized",
               post: Callable[[str, list[Any]], Any] | None = None) -> dict[str, Any]:
    """Fetch the proofs from a node. Nothing in the result is believed before check_proof()."""
    post = post or _rpc_post(rpc_url)

    def call(method: str, params: list[Any]) -> Any:
        answer = post(method, params)
        if not isinstance(answer, dict) or answer.get("error") or answer.get("result") is None:
            raise LookupError(f"{method}: {str(answer)[:200]}")
        return answer["result"]

    if _int(call("eth_chainId", [])) != profile["chain_id"]:
        raise ValueError("node is on another chain")
    block = call("eth_getBlockByNumber", [tag, False])
    height = hex(_quantity(block["number"]))
    proxied = profile.get("implementation") is not None
    slots = ["0x" + authorization_slot(payer, nonce, profile["states_slot"]).hex()]
    if proxied:
        slots.append(profile["implementation_slot"])
    token = call("eth_getProof", [profile["token"], slots, height])
    out = {"schema": "witness-eip3009-proof-1", "header": {k: block[k] for k, _ in _HEADER + _HEADER_LATER if block.get(k) is not None},
           "token_proof": token["accountProof"], "state_proof": token["storageProof"][0]["proof"]}
    if proxied:
        out["implementation_slot_proof"] = token["storageProof"][1]["proof"]
        out["implementation_proof"] = call("eth_getProof", [profile["implementation"], [], height])["accountProof"]
    return out


def check_proof(payment: dict[str, Any], proof: dict[str, Any], profile: dict[str, Any], final_block_hash: str) -> dict[str, Any]:
    """Offline. `payment` comes from onchain.receipt_payments(), so its deadline is the signed one."""
    out: dict[str, Any] = {"source": "onchain-eip3009-proof", "method": "eip3009",
                           "comparison": "block.timestamp >= valid_before", "result": REFUSED, "reason": None,
                           "block": None, "receipt_hash": None, "valid_before": None}
    try:
        token = _hex_field(profile["token"], 40)
        if _hex_field(payment["asset"], 40) != token or type(profile["chain_id"]) is not int \
                or payment["network"] != f"eip155:{profile['chain_id']}":
            raise ValueError("profile is for another token or chain")
        states = mapping_slot(profile["states_slot"])
        # without the signed deadline a set word can still be reported, an unset one cannot be told apart
        deadline = None if payment["valid_before"] is None else _deadline(payment["valid_before"])

        storage, at = token_storage(proof, profile, final_block_hash)
        word = _word(storage, authorization_slot(payment["from"], payment["nonce"], states), proof["state_proof"])
        if word not in (0, 1):
            raise ValueError("the word is not a boolean: the profile points at the wrong place")
        if not word and deadline is None:
            raise ValueError("not used, but no signed deadline to say whether it still can be")
        result = SET if word else EXPIRED if at["timestamp"] >= deadline else OPEN
        out.update(result=result, block=at, valid_before=deadline, receipt_hash=payment["receipt_hash"])
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError) as exc:
        out["reason"] = str(exc) or "invalid input"
    return out
