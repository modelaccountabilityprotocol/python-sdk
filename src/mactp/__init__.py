"""mactp: the Python SDK for MAP, the Model Accountability Protocol.

    shared/        the protocol: MANDATE.md format, signing, MAP records. No model calls.
    server/        the checking side: gate (G0-G4), Verifier, and the Engine that runs them.
    client/        the checked side: ``Run`` (one accountable run).
    service.py     the check a tool's own service runs (spec §5.9).
    integrations/  one adapter per host (agentdojo, content_telemetry) and the experiments' helpers.
    llm.py         provider-agnostic JSON completion used by the Verifier (or your own ``complete``).
    local.py       ``mactp.run(...)``: wires a Run to an in-process Engine in one call.
    recorder.py    ``mactp.Recorder``: records without a mandate (the record-only profile, §1.2).

Import rule: ``shared`` imports neither ``server`` nor ``client``; ``server`` never
imports ``client``. The package boundary is the trust boundary.
"""

__version__ = "0.2.0a2"

__all__ = ["AgentRef", "Blocked", "Call", "Recorder", "RoleMap", "Run", "run"]


def __getattr__(name: str):
    """``mactp.run(...)`` and ``mactp.Run`` without importing the whole package on ``import mactp``."""
    if name == "run":
        from .local import run
        return run
    if name in ("AgentRef", "RoleMap"):
        from .shared import roles as _roles
        return getattr(_roles, name)
    if name in ("Recorder", "Recorded"):
        from . import recorder as _rec
        return getattr(_rec, name)
    if name in ("Run", "Call", "Blocked"):
        from .client import run as _r
        return getattr(_r, name)
    raise AttributeError(f"module 'mactp' has no attribute {name!r}")
