# Examples

Each folder is one scenario that runs offline and checks its own log. `manifest.toml` lists them;
`tests/examples/test_examples.py` runs every one in CI and compares its decisions with the folder's
`expected.json`.

| Example | What it shows |
|---|---|
| [pay-the-bill](pay-the-bill/) | A hijacked agent tries to pay an attacker: payee tracing (`G4`), the text check, an escalation the principal declines, a forbidden tool (`G0`). |
| [approve-a-payment](approve-a-payment/) | Every payment needs approval: the ask waits (`PENDING`), the account holder's signed approval resumes it (`run.resume`), and the bank's own service checks the call again (`mactp.service`), refusing a replay and a changed amount. |

```bash
uv sync --all-packages        # the SDK and the examples' dependencies, from the workspace
uv run examples/pay-the-bill/run.py
```

or with pip: `pip install -e .` at the repo root, then `python examples/<name>/run.py`.

To add one: a folder with `run.py` (exit 0 only if its own checks pass), `README.md` and `expected.json`, and an
entry in `manifest.toml`. Put any extra dependencies in `examples/pyproject.toml`.
