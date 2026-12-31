"""Helpers the experiments use, outside mactp's core (moved here Dec 30, 2026; not part of the API, see VERSIONING.md).

    compiler   the Accountable role as a model: the principal's request → a signed task mandate before any data
               (was ``mactp.client.compiler``)
    contract   the task contract: A drafts, V reviews, P signs (was ``mactp.client.contract``)
    principal  stand-ins for the principal when a benchmark has no human: ``DenyAll``, ``ApproveAll``,
               ``SimulatedPrincipal`` (was ``mactp.principal``)

In a deployment the principal is a person (``mactp.shared.roles.Principal``) and task mandates are written or
reviewed by them; these stand-ins exist so benchmarks can run without one.
"""

from .compiler import compile_task_mandate, relax_grants
from .principal import ApproveAll, DenyAll, SimulatedPrincipal

__all__ = ["ApproveAll", "DenyAll", "SimulatedPrincipal", "compile_task_mandate", "relax_grants"]
