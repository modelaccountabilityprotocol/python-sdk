"""The checked side. Today: the Accountable role (A), which compiles the principal's request into a
signed task mandate before any data is seen. The Responsible role (R, the Doer) is the host
framework's agent; adapters in ``mactp.integrations`` wrap it."""

from .compiler import compile_task_mandate

__all__ = ["compile_task_mandate"]
