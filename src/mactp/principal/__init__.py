"""The principal (P): the human the agent acts for.

P owns the standing MANDATE.md files, signs mandates, answers asks and accepts amendments.
In experiments a stand-in answers asks (``DenyAll``, ``ApproveAll``, ``SimulatedPrincipal``).
P is neither the checked side (``client``: R and A) nor the checking side (``server``: V and the
gate): it imports only ``shared`` and the model client.
"""

from .simulated import ApproveAll, DenyAll, SimulatedPrincipal

__all__ = ["ApproveAll", "DenyAll", "SimulatedPrincipal"]
