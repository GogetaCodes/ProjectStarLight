"""
backend/llm package (BF7).

Canonical location of the LLM narrative subsystem. The master prompt's
"No LLM Injection" rule is enforced by keeping every module here tied
to the :class:`~backend.llm.contracts.ThreatContext` boundary.

Public surface:

* :class:`NarrativeGenerator` — the production narrative generator.
* :class:`ThreatContext` / :class:`NarrativeResponse` — typed contracts.
* :func:`verify_manifest_from_env` — Ed25519 weights-manifest check.
"""
from llm.contracts import NarrativeResponse, ThreatContext
from llm.manifest import ManifestVerification, verify_manifest_from_env
from llm.narrative_generator import NarrativeGenerator

__all__ = [
    "ManifestVerification",
    "NarrativeGenerator",
    "NarrativeResponse",
    "ThreatContext",
    "verify_manifest_from_env",
]
