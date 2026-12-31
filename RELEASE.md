# Releasing mactp

Work happens on `dev`; `main` holds released code only. A release merges `dev` into `main` and tags it. The
spec and the SDK are released together when the MAP version changes (`v0.2` in `map` with `v0.2.0` here).

## Before

1. **Spec.** If the release follows a spec change, the `map` repo is tagged first (for 0.2.0: `v0.2`), and the
   schemas are re-pinned at that tag: `python tools/pin_schema.py ../map` (with `../map` checked out at the tag).
   Commit `schema/` and `PINNED.json`.
2. **Green on `dev`.** `ci-ok` passes on the last `dev` commit: tests on 3.10, 3.12 and 3.13, the schema pin
   matching `map` at the pinned commit, every example in `examples/manifest.toml`.
3. **The published records still hold.** The experiment runs published with the launch are MAP-Action preview
   records (`map_version: "0.2-draft"`). Three checks, all expected to pass with nothing changed:
   - *The SDK's preview records* (in CI): `tests/replay/test_preview_replay.py` replays the 38 preview records the
     SDK's tests write and compares them with `tests/replay/preview-sdk.tsv`, field for field apart from the per-run
     fields listed in `tests/replay/compare.py` (`PER_RUN`: the hash chain, the signing key's id, trace ids,
     `mandate_ref`). `ci-ok` covers it.
   - *The experiments' preview records* (a maintainer, needs actai and AgentDyn at `5353cf761`): actai
     `experiments/tools/replay/replay.sh` replays exp-01-agentdyn's offline tests. Expect
     `55 records before, 55 after, 0 tests differ`.
   - *The published evidence* (a maintainer): `mactp audit` on every run folder of the published bundle
     (doi:10.7910/DVN/2USO1T; actai keeps it extracted at `experiments/exp-01-agentdyn/results/paper-evidence`):

     ```bash
     cd paper-evidence && mactp audit $(find runs -name map_records.jsonl -exec dirname {} \; | sort -u)
     ```

     Expect 134 folders, all `ok`, 121,449 records, no problems. Signatures from runs before Dec 2, 2026 are reported
     as unverifiable (their keys were never saved), not as failures. Checked for 0.2.0 on Dec 30, 2026.
4. **Version.** Set `version` in `pyproject.toml` (for example `0.2.0`), then `uv lock`.
5. **Notes.** In `CHANGELOG.md`, rename "unreleased, on `dev`" to the version and date, and state the conformance
   level and the MAP version it writes. In `ROADMAP.md`, tick what shipped and move what didn't. In `README.md`,
   update the status line and the install lines (`@vX.Y.Z`).

## Release

6. Open a pull request from `dev` to `main` titled `Release vX.Y.Z`. Wait for `ci-ok`.
7. Merge it with a merge commit (not squash), so `main` keeps `dev`'s history.
8. Tag the merge commit on `main`, annotated:

   ```bash
   git switch main && git pull
   git tag -a vX.Y.Z -m "mactp X.Y.Z: <one line>"
   git push origin vX.Y.Z
   ```

9. Create the GitHub Release for the tag, with the CHANGELOG section as its notes.

## After

10. Check the install line in a clean environment:
    `pip install "mactp @ git+https://github.com/modelaccountabilityprotocol/python-sdk@vX.Y.Z" && mactp version`.
11. Update the docs site's install lines and status page in the `map` repo if they name a version.
12. Merge `main` back into `dev` if the release commit changed anything there.

Not on PyPI yet; publishing there is a later step and will be added here when it starts.
