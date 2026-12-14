"""WITNESS (runtime-witness): execution boundary and offline verification."""

from .boundary import ActionNotExecuted, Witness, WitnessDeniedError
from .bundle import export_bundle, verify_bundle
from .canonical import canonical_json, key_fingerprint, sha256_prefixed
from .phases import judge_phases
from .confinement import judge_completeness
from .envelope import AuthorityAmplificationError, AuthorityEnvelope

__all__ = [
    "ActionNotExecuted",
    "AuthorityAmplificationError",
    "AuthorityEnvelope",
    "Witness",
    "WitnessDeniedError",
    "canonical_json",
    "export_bundle",
    "judge_phases",
    "judge_completeness",
    "key_fingerprint",
    "sha256_prefixed",
    "verify_bundle",
]
