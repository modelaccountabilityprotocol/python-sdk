# Security

`mactp` signs mandates and records, chains records, and decides whether an agent's tool calls may run. A flaw that lets a call run that its mandate does not allow, lets a record be forged or altered without the check failing, or exposes a signing key is a security problem.

## Reporting

Report privately through GitHub: the **Security** tab of this repository → **Report a vulnerability**. Please do not open a public issue.

Include what you found, how to reproduce it (a short script, mandate or log is ideal), and what an attacker could do with it.

You will get an answer within a week. Fixes and advisories are published here once a fix is ready, and you will be credited unless you ask not to be.

## Scope

- The gate, the Verifier integration, the Engine, signing and record writing in `mactp`, and its framework adapters.
- A flaw in the protocol itself (the rules as written) belongs to [map](https://github.com/modelaccountabilityprotocol/map/security).
- `mactp` is alpha. Only the latest release is supported.
