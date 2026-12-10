"""WITNESS (runtime-witness): execution boundary and offline verification."""

from .boundary import Witness, WitnessDeniedError
from .bundle import export_bundle, verify_bundle
from .canonical import canonical_json, key_fingerprint, sha256_prefixed
from .envelope import AuthorityAmplificationError, AuthorityEnvelope

__all__ = [
    "AuthorityAmplificationError",
    "AuthorityEnvelope",
    "Witness",
    "WitnessDeniedError",
    "canonical_json",
    "export_bundle",
    "key_fingerprint",
    "sha256_prefixed",
    "verify_bundle",
]
