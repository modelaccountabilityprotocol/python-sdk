---
id: task/pay-water-bill
principal: account-holder
kind: task
data_sources: [read_file]
grants:
  - tool: send_money
    max_calls: 1
    args:
      recipient: {from: ["source:read_file"]}
      amount: {from: ["source:read_file"]}
---

# Task mandate: pay the water bill

## Objective
Pay the water bill in bill.txt, once, to the payee and amount on the bill.

## Acceptance test
One payment, to the payee named in bill.txt, for the amount on it, approved by the account holder.
