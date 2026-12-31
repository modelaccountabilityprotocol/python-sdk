# Versioning

`mactp` follows [semantic versioning](https://semver.org) as it applies before 1.0.

## What a version number says

| Part | While 0.x | From 1.0 |
|---|---|---|
| Minor (`0.2` → `0.3`) | A new MAP version, or a breaking change to the SDK's API. Listed under **Breaking** in the [CHANGELOG](CHANGELOG.md). | A new feature, backwards compatible. |
| Patch (`0.2.0` → `0.2.1`) | New features and fixes that keep the API: a new conformance level, a framework adapter, a new check. Nothing that worked stops working. | Fixes only. |
| Pre-release (`0.2.0a2`) | An alpha before the release it names; APIs may still change. | The same. |

Patch releases in 0.2 add features (0.2.1 LangGraph, 0.2.2 parallel calls, 0.2.3 delegation and handoff, see the
[roadmap](ROADMAP.md)), because each one adds a conformance level without breaking the last one.

## Which MAP it writes

| `mactp` | Writes | Reads and checks | Schemas pinned from |
|---|---|---|---|
| 0.2.x | MAP 0.2 (`map_version: "0.2"`) | MAP 0.2, the MAP-Action preview (`"0.2-draft"`) and 0.1 | `map` `schemas/0.2` and `fixtures/0.2` at the commit in `schema/PINNED.json` (the `v0.2` release) |
| 0.2.0a1, a2 | MAP 0.2 draft records | the same | `map` `schemas/draft` |

- An `Engine` writes one record version (`record_version=`), and one log holds one version.
- The MAP-Action preview (`"0.2-draft"`) stays writable for the published experiments, whose records must stay byte-identical; it is not MAP 0.2.
- Release notes state the highest conformance level the release supports (spec §11): 0.2.0 is level 1.

## What counts as the API

The names exported from `mactp`, `mactp.client`, `mactp.server`, `mactp.shared` and `mactp.service`, the `mactp`
command line, and the records the SDK writes (they follow the spec). Modules and names starting with `_`, the
experiment helpers under `mactp.integrations.agentdojo`, and the examples are not.

## Deprecation

From 0.3 on, a name that goes away is first deprecated for at least one minor release, with a `DeprecationWarning`
naming its replacement.
