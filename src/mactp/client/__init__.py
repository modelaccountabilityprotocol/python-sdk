"""The checked side. ``Run``: the client's handle on one accountable run, which asks a ``Decider`` (the
in-process Engine, or later a remote Verifier) to decide each call and writes the outcomes. The
Responsible role (R, the Doer) is the host framework's agent; adapters in ``mactp.integrations`` wrap it.
(The experiments' model-written task mandates moved to ``mactp.integrations.experiments`` on Dec 30, 2026.)"""

from .run import Blocked, Call, Run

__all__ = ["Blocked", "Call", "Run"]
