# Releasing mactp

Work happens on `dev`; `main` holds released code only. A release merges `dev` into `main` and tags it. The
spec and the SDK are released together when the MAP version changes (`v0.2` in `map` with `v0.2.0` here).

## Before

1. **Spec.** If the release follows a spec change, the `map` repo is tagged first (for 0.2.0: `v0.2`), and the
   schemas are re-pinned at that tag: `python tools/pin_schema.py ../map` (with `../map` checked out at the tag).
   Commit `schema/` and `PINNED.json`.
2. **Green on `dev`.** `ci-ok` passes on the last `dev` commit: tests on 3.10, 3.12 and 3.13, the schema pin
   matching `map` at the pinned commit, every example in `examples/manifest.toml`.
3. **Replay.** The maintainers' replay of the published experiments shows their records unchanged (the
   MAP-Action preview records must stay byte-identical).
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
