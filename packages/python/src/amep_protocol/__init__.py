"""AMEP: Agentic Mandate Evidence Protocol.

Verify AMEP evidence packets and produce signed AMEP objects.

    from amep_protocol import evaluate, verdict
    results = evaluate(packet, keys)          # one result per invocation (spec 10)
    r = evaluate_predicted(packet, "i-1", body, keys)   # one call judged before it runs (AuthZEN binding 1.1)
    print(verdict(results).outcome)           # preserved | violated | unresolved

    from amep_protocol import sdk             # keys, signing and object builders
"""
from . import sdk, verdicts
from .core import (PREDICTED_SKIPPED, Malformed, PredictedResult, Result, approval_digest, canon, capped_digest, digest, evaluate,
                   evaluate_predicted, evaluate_text, is_guardrail, parse_strict, signing_input, to_time, unsafe_number, verdict,
                   verify_sig)

__version__ = "0.3.10"
SPEC_VERSION = "0.3.0-draft.1"

__all__ = ["Malformed", "PREDICTED_SKIPPED", "PredictedResult", "Result", "approval_digest", "canon", "capped_digest", "digest",
           "evaluate", "evaluate_predicted", "evaluate_text", "is_guardrail",
           "signing_input",
           "parse_strict", "sdk", "verdicts", "to_time", "unsafe_number", "verdict", "verify_sig", "__version__",
           "SPEC_VERSION"]
