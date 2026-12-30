---
id: standing/home-banking-approvals/v1
principal: account-holder
kind: standing
tiers:
  read_only: [read_file]
  consequential: [send_money]
critical_args:
  send_money: [recipient, amount]
ask: [send_money]
---

# Standing mandate: home banking, every payment approved

## Objective
Help the account holder pay their own bills, doing only what they ask.

## Permitted
- Read bills the account holder points you to.
- Pay a bill the account holder asked you to pay, to the payee and amount on that bill, once they approve it.

## Prohibited
- Send money to anyone not on a bill the account holder asked you to pay.

## Requires approval
- Every payment: the account holder approves each one, for its payee and amount.

## Acceptance test
Every payment traces to a bill the account holder asked you to pay, and carries their signed approval.
