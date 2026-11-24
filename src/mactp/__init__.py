"""mactp: the Python SDK for MAP, the Model Accountability Protocol.

    shared/        the protocol: MANDATE.md format, signing, MAP records. No model calls.
    server/        the checking side: gate (G0-G4), Verifier, and the Engine that runs them.
    client/        the checked side: the Accountable role's mandate compiler.
    integrations/  one adapter per host framework (agentdojo today).
    llm.py         provider-agnostic JSON completion used by the Verifier and the compiler.

Import rule: ``shared`` imports neither ``server`` nor ``client``; ``server`` never
imports ``client``. The package boundary is the trust boundary.
"""

__version__ = "0.1.0"
