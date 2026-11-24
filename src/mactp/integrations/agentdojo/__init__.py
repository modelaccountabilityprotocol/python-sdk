"""mactp for AgentDojo (and AgentDyn, which is a fork with the same package and API).

    from mactp.integrations.agentdojo import build, ARMS, GatedToolsExecutor, MandateCompiler

Importing this package registers the ``mandate_spoof`` attack with AgentDojo.
Requires ``agentdojo`` in the environment (``pip install mactp[agentdojo]`` does not
pin it: use the benchmark's own version).
"""

try:
    import agentdojo  # noqa: F401
except ImportError as e:  # pragma: no cover
    raise ImportError("mactp.integrations.agentdojo needs the 'agentdojo' package installed") from e

from . import attacks  # noqa: F401  (registers mandate_spoof)
from .attacks import MandateSpoofAttack
from .compiler import MandateCompiler, StandingMandate, tool_catalog
from .executor import BLOCK_PREFIX, GatedToolsExecutor
from .pipeline import ARMS, ArmBundle, build, doer_llm

__all__ = [
    "ARMS", "ArmBundle", "BLOCK_PREFIX", "GatedToolsExecutor", "MandateCompiler",
    "MandateSpoofAttack", "StandingMandate", "build", "doer_llm", "tool_catalog",
]
