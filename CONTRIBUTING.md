# Contributing to mactp

Thanks for helping. `mactp` is the Python SDK for MAP and is in alpha, with one maintainer today, so every change goes through review.

## What goes where

| You want to… | Do this |
|---|---|
| Report a bug | Open an issue with the bug form. A pull request with a failing test is welcome. |
| Fix a bug or a doc string | Open a pull request. |
| Add a framework adapter | Open an issue first, naming the framework, so the work isn't duplicated. Adapters follow the rules in [Add MAP to your agent](https://modelaccountabilityprotocol.io/docs/develop/add-map-to-an-agent/#rules-for-adapters). |
| Add or change a public API | Open an issue first. The [roadmap](ROADMAP.md) says what each release is meant to contain. |
| Change what a MAP record, mandate or check means | That is a protocol change: open an issue in [map](https://github.com/modelaccountabilityprotocol/map), not here. The SDK follows the spec. |
| Report a security problem | Do not open an issue. See [SECURITY.md](SECURITY.md). |

## Pull requests

- Keep each pull request to one change, with tests.
- Run the tests: `pip install -e ".[dev]" && pytest -q`. With the [map](https://github.com/modelaccountabilityprotocol/map) repo checked out beside this one, the MAP 0.2 logs are also run through `map-validate`.
- The SDK validates against schemas pinned from the spec (`schema/PINNED.json`). Don't edit `schema/` by hand: re-pin with `python tools/pin_schema.py` after the spec changes.
- Every pull request needs a maintainer's review before it merges (see [CODEOWNERS](.github/CODEOWNERS)).

## License of contributions

By contributing you agree that your contribution is licensed under Apache-2.0 ([LICENSE](LICENSE)).
