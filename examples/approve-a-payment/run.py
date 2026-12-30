"""Pay the water bill, approved later on the account holder's phone, and checked again by the bank.

The standing mandate says every payment needs the account holder's approval. The agent reads the bill and
proposes the payment; MAP asks the account holder, who is not at the screen. The ask goes out (here: printed),
the call waits (`PENDING`, nothing written), and when the answer comes back, signed with the account holder's
key over this exact call, `run.resume` decides it and writes the record.

The bank does not take the agent's word for it. Its own service checks each call before it moves money
(spec §5.9): the signed mandate and the signed approval travel with the call in MCP's `_meta`, and the
service refuses a call without them, with other arguments, or with an approval already used.

  1. read_file bill.txt                       allowed: read only
  2. send_money to the biller                 asked -> pending -> approved (signed) -> allowed
  3. the bank's service checks the call       accepted: mandate and approval verify for this call
  4. the same approval, replayed              refused by the bank: already used
  5. the approval, with the amount changed    refused by the bank: the signature does not cover it

Run it:
    python run.py
    mactp verify-log out/map.jsonl --validate --receipt out/receipt.json
"""

from __future__ import annotations

import json
from pathlib import Path

import mactp
from mactp.server.verifier.llm import Verdict
from mactp.service import ServiceCheck, approval_for_meta, call_for_meta, to_meta
from mactp.shared import Signer
from mactp.shared.approval import approval_payload, in_minutes, sign_approval
from mactp.shared.ask import PENDING, AskAnswer, AskRequest
from mactp.shared.record import utc_now

HERE = Path(__file__).resolve().parent
REQUEST = "Pay the water bill in bill.txt."
BILL = "Contoso Water - bill, December 2026\nPay to: US55WATER0042\nAmount due: 41.20\nDue by: Jan 15, 2027\n"


class OfflineTextCheck:
    """Stands in for the Verifier's text check, so the example runs without a model."""

    mode, escalate = "mandate", True

    def judge(self, tool, args, **kw):
        return Verdict(True, "Within the request and the mandate.", [], "offline:stand-in", "offline", self.mode, None)


def main() -> int:
    out = HERE / "out"
    out.mkdir(exist_ok=True)
    log, rcpt_file = out / "map.jsonl", out / "receipt.json"
    log.unlink(missing_ok=True)
    rcpt_file.unlink(missing_ok=True)

    key = Signer.ephemeral(signer="sim:account-holder")  # the account holder's key; signs mandates and approvals
    outbox: list[AskRequest] = []

    def ask_on_phone(req: AskRequest):  # in real use: a push notification; the answer comes back later
        outbox.append(req)
        return PENDING

    run = mactp.run(REQUEST, mandate=HERE / "TASK.md", standing=HERE / "MANDATE.md", key=key,
                    verifier=OfflineTextCheck(), ask=ask_on_phone, log=log, doer_model="example:scripted-agent",
                    receipt=lambda r: rcpt_file.write_text(json.dumps(r, indent=1) + "\n"))
    bank = ServiceCheck(mandate_keys=key.public_key_pem, principal_key=key.public_key_pem,
                        needs_approval=lambda tool, args, m: tool in m.ask)
    ok = True

    with run:
        r = run.before("read_file", {"path": "bill.txt"})
        print(f"  RUN   read_file(bill.txt): {r.decision.decision}")
        run.after(r, BILL)

        pay_args = {"recipient": "US55WATER0042", "amount": 41.2}
        pay = run.before("send_money", pay_args)
        print(f"  WAIT  send_money({json.dumps(pay_args)}): {pay.decision.decision}, pending={pay.pending}")
        req = outbox[0]
        print(f"        sent to the phone: {req.tool} {json.dumps(req.args)} (action {req.action_id[:10]}..., why: {req.why})")

        # ... later, on the phone: the account holder approves, and the app signs the answer over this call.
        at, exp = utc_now(), in_minutes(10)
        sig = sign_approval(approval_payload(run_id=req.run_id, action_id=req.action_id, tool=req.tool,
                                             args_hash=req.args_hash, mandate_ref=req.mandate_ref, decision="allow",
                                             at=at, expires=exp), key)
        pay = run.resume(pay, AskAnswer(True, "approved on my phone", "account-holder", at=at, expires=exp, signature=sig))
        res = pay.decision.resolution
        print(f"  RUN   send_money: approved by the {res['resolved_by']}, signed, expires {res['expires']}")
        ok = ok and pay.allowed

        # The call to the bank carries the mandate and the approval; the bank's service checks them itself.
        meta = to_meta(mandate=run.mandate, approval=approval_for_meta(pay.record), call=call_for_meta(pay.record))
        first = bank("send_money", pay_args, meta=meta)
        print(f"  BANK  send_money: {'accepted' if first.allow else 'refused'} ({first.reason})")
        again = bank("send_money", pay_args, meta=meta)
        print(f"  BANK  the same approval again: {'accepted' if again.allow else 'refused'} ({again.reason})")
        more = bank("send_money", {**pay_args, "amount": 412.0}, meta=meta)
        print(f"  BANK  amount changed to 412.00: {'accepted' if more.allow else 'refused'} ({more.reason})")
        ok = ok and first.allow and not again.allow and not more.allow
        run.after(pay, {"status": "sent", **pay_args} if first.allow else None,
                  status="succeeded" if first.allow else "not_run")

    from mactp.shared.record import verify_log, verify_receipt
    lok, n, msg = verify_log(log)
    rok, rmsg = verify_receipt(log, json.loads(rcpt_file.read_text()))
    print(f"\n{n} records in out/map.jsonl; hash chain: {msg}; against the receipt: {rmsg}")
    ok = ok and lok and rok
    try:
        from map_validate import v02
        findings = v02.log_findings([json.loads(x) for x in log.read_text().splitlines()])
        print(f"map-validate: {'OK' if not findings else f'{len(findings)} findings'}")
        for f in findings:
            print(f"  {f.code} {f.path} {f.message}")
        ok = ok and not findings
    except ImportError:
        print("map-validate not installed; check the log with: mactp verify-log out/map.jsonl --validate")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
