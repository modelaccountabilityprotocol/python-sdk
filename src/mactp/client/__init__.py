"""The checked side. ``Run``: the client's handle on one accountable run, which asks a ``Decider`` (the
in-process Engine, or later a remote Verifier) to decide each call and writes the outcomes. The
Accountable role (A) compiles the principal's request into a signed task mandate before any data is
seen. The Responsible role (R, the Doer) is the host framework's agent; adapters in
``mactp.integrations`` wrap it."""

from .compiler import compile_task_mandate
from .run import Blocked, Call, Run

__all__ = ["Blocked", "Call", "Run", "compile_task_mandate"]
