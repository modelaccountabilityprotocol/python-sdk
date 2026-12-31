"""Enforcement in the service (spec §5.9, Dec 30, 2026): the check a tool's own service runs before it acts.

The agent's runtime decides and records each call; a service that enforces does not take that on trust. It
reads the mandate and any signed approval from the request (over MCP, from ``_meta``, §15.3) and refuses:

- a call no authenticated mandate covers (``unauthenticated``, or ``G1`` when the mandate has no grant for it);
- a call that needs approval and has no valid one: unsigned, expired, already used, or naming another call
  (``approval``).

The agent's provenance claims (``io.modelaccountabilityprotocol/provenance``) are returned to the caller as
claims to check against what the service knows; they never turn a refusal into an allow.

    check = ServiceCheck(mandate_keys=load_keys("keys.json"), principal_key=pem, approve_tiers={"irreversible"})

    @server.call_tool()
    async def handle(name, arguments):                     # an MCP tool server
        d = check(name, arguments, meta=request_context.meta)
        if not d.allow:
            raise ToolError(d.reason)
        ...
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .shared.approval import approval_payload, expired, verify_approval
from .shared.mandate import Mandate
from .shared.record import h02
from .shared.signing import verify

NS = "io.modelaccountabilityprotocol/"
MANDATE, APPROVAL, CALL, PROVENANCE = (NS + k for k in ("mandate", "approval", "call", "provenance"))


@dataclass
class ServiceDecision:
    allow: bool
    rule: str  # "G0" (allowed) | "unauthenticated" | "G1" | "approval"
    reason: str
    tool: str
    action_id: str | None = None
    mandate_ref: str | None = None
    approval: dict[str, Any] | None = None
    claims: list[dict[str, Any]] = field(default_factory=list)  # provenance as sent: claims, not proof

    def check(self) -> dict[str, Any]:
        """The decision as a MAP 0.2 rule check, for the service's own record (``enforcement_point: service``)."""
        return {"kind": "rule", "result": "allow" if self.allow else "block", "rule": self.rule, "reason": self.reason}


def meta_of(request_meta: Any) -> dict[str, Any]:
    """The MAP members of an MCP request's ``_meta`` (a dict, or an object with ``model_dump``/attributes)."""
    if request_meta is None:
        return {}
    if hasattr(request_meta, "model_dump"):
        request_meta = request_meta.model_dump(by_alias=True)
    elif not isinstance(request_meta, dict):
        request_meta = dict(getattr(request_meta, "__dict__", {}))
    return {k: v for k, v in request_meta.items() if isinstance(k, str) and k.startswith(NS)}


def to_meta(*, mandate: Mandate | dict[str, Any] | None = None, mandate_ref: str | None = None,
            approval: dict[str, Any] | None = None, call: dict[str, Any] | None = None,
            provenance: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """The ``_meta`` members an agent sends with a call (the client side of §15.3)."""
    out: dict[str, Any] = {}
    if mandate is not None:
        out[MANDATE] = mandate.to_dict() if isinstance(mandate, Mandate) else mandate
    elif mandate_ref:
        out[MANDATE] = {"mandate_ref": mandate_ref}
    if approval is not None:
        out[APPROVAL] = approval
    if call is not None:
        out[CALL] = call
    if provenance:
        out[PROVENANCE] = provenance
    return out


class ServiceCheck:
    """The §5.9 check. ``mandate_keys``: keys that may sign mandates (as ``signing.verify`` takes them).
    ``principal_key``: the key that signs approvals. ``approve_tiers``: tiers whose calls need a signed
    approval, or ``needs_approval(tool, args, mandate) -> bool`` for a finer rule. ``known``: mandates the
    service already holds, by ``mandate_ref``. Used approvals are remembered for the life of the object;
    a service with several workers passes a shared ``used`` set-like store."""

    def __init__(self, *, mandate_keys: Any, principal_key: Any = None,
                 approve_tiers: set[str] | frozenset[str] = frozenset({"irreversible"}),
                 needs_approval: Callable[[str, dict[str, Any], Mandate], bool] | None = None,
                 known: dict[str, Mandate] | None = None, used: Any = None):
        self.mandate_keys, self.principal_key = mandate_keys, principal_key
        self.approve_tiers, self.needs_approval = set(approve_tiers), needs_approval
        self.known = dict(known or {})
        self.used = used if used is not None else set()

    def _mandate(self, m: Any) -> Mandate | None:
        if not isinstance(m, dict):
            return None
        if set(m) == {"mandate_ref"}:
            return self.known.get(m["mandate_ref"])
        try:
            return Mandate.from_dict(m)
        except Exception:  # noqa: BLE001  a malformed mandate covers nothing
            return None

    def __call__(self, tool: str, args: dict[str, Any], *, meta: Any = None) -> ServiceDecision:
        md = meta_of(meta)
        claims = list(md.get(PROVENANCE) or [])
        call = md.get(CALL) or {}
        m = self._mandate(md.get(MANDATE))
        if m is None or not verify(m, self.mandate_keys):
            return ServiceDecision(False, "unauthenticated", "no authenticated mandate came with the call", tool,
                                   call.get("action_id"), claims=claims)
        ref = m.ref
        self.known.setdefault(ref, m)
        if m.grant_for(tool) is None:
            return ServiceDecision(False, "G1", f"the mandate has no grant for {tool}", tool, call.get("action_id"),
                                   ref, claims=claims)
        need = (self.needs_approval(tool, args, m) if self.needs_approval is not None
                else m.tier_of(tool) in self.approve_tiers)
        if not need:
            return ServiceDecision(True, "G0", "the mandate covers the call", tool, call.get("action_id"), ref,
                                   claims=claims)
        res = md.get(APPROVAL)
        problem = self._approval_problem(tool, args, ref, res)
        if problem:
            return ServiceDecision(False, "approval", problem, tool, (res or {}).get("action_id") or call.get("action_id"),
                                   ref, res, claims)
        self.used.add(res["signature"]["signature"])
        return ServiceDecision(True, "G0", "the mandate covers the call and a signed approval names it", tool,
                               res["action_id"], ref, res, claims)

    def _approval_problem(self, tool: str, args: dict[str, Any], ref: str, res: Any) -> str | None:
        """Why ``res`` is not a valid approval for this call, or None. ``res`` is the resolution as recorded,
        with the call's ``run_id`` and ``action_id`` beside it (the agent's runtime adds them when it sends it)."""
        if not isinstance(res, dict) or not res.get("signature"):
            return "this call needs a signed approval and none came with it"
        if self.principal_key is None:
            return "this service has no key to check approvals with"
        if res.get("decision") != "allow":
            return "the approval does not allow the call"
        try:
            payload = approval_payload(run_id=res.get("run_id"), action_id=res.get("action_id"), tool=tool,
                                       args_hash=h02(dict(args)), mandate_ref=ref, decision="allow",
                                       at=res.get("at"), expires=res.get("expires"))
        except ValueError as e:
            return f"the approval is incomplete: {e}"
        if not verify_approval(payload, res["signature"], self.principal_key):
            return "the approval's signature does not verify for this call, these arguments and this mandate"
        if expired(payload):
            return "the approval has expired"
        if res["signature"]["signature"] in self.used:
            return "the approval was already used"
        return None


def approval_for_meta(record: dict[str, Any]) -> dict[str, Any] | None:
    """What the agent's runtime sends as ``.../approval``: the call's resolution with its run_id and action_id."""
    a = record["actions"][0]
    res = (a.get("authorization") or {}).get("resolution")
    if not res:
        return None
    return {**res, "run_id": record["step"]["run_id"], "action_id": a["action_id"]}


def call_for_meta(record: dict[str, Any]) -> dict[str, str]:
    from .shared.record import record_digest

    return {"record_id": record["record_id"], "digest": record_digest(record), "action_id": record["actions"][0]["action_id"]}


__all__ = ["APPROVAL", "CALL", "MANDATE", "PROVENANCE", "ServiceCheck", "ServiceDecision", "approval_for_meta",
           "call_for_meta", "meta_of", "to_meta"]
