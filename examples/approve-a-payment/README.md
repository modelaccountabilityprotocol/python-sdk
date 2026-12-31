# Approve a payment on your phone, checked again by the bank

The account holder's standing mandate says every payment needs their approval. The agent reads the water bill
and proposes the payment. MAP asks the account holder, who isn't at the screen, so the call waits. When the
answer comes back, signed with the account holder's key over this exact call, the run resumes and records it.
The bank's own service then checks the call itself before it moves any money.

| # | Step | Result | Why |
|---|---|---|---|
| 1 | `read_file bill.txt` | run | read only |
| 2 | `send_money` to `US55WATER0042`, 41.20 | waits, then runs | the mandate's `ask` list: the ask goes out (`PENDING`, nothing written); `run.resume` with the signed approval allows it |
| 3 | the bank checks the call | accepted | the signed mandate and the signed approval travel in MCP `_meta` and verify for this tool, these arguments and this mandate |
| 4 | the same approval again | refused by the bank | an approval is used once |
| 5 | the approval with the amount changed to 412.00 | refused by the bank | the signature covers the arguments' hash |

## What it uses

- `mactp.shared.ask.PENDING`: the resolver returns it when the principal is asked out of band; the call comes back with `call.pending`.
- `mactp.shared.approval`: `approval_payload` and `sign_approval` (what the phone app does), bound to `run_id`, `action_id`, `tool`, `args_hash`, `mandate_ref`, the decision, `at` and `expires` (spec §5.3).
- `run.resume(call, answer)`: the engine checks the signature with the account holder's key, records it in `resolution`, and writes the call.
- `mactp.service.ServiceCheck`: the bank's side (spec §5.9). `to_meta`, `approval_for_meta` and `call_for_meta` build the `_meta` members the agent sends (spec §15.3).

## Run

```bash
python run.py
mactp verify-log out/map.jsonl --validate --receipt out/receipt.json
```
