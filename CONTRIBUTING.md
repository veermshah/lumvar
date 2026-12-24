# Contributing to Lumvar

Thanks for helping. Bug reports, examples, docs fixes and code are all welcome.

## Before you start

- Open an issue first for anything larger than a small fix, so we can agree on the approach.
- Run `cargo test --workspace` before opening a pull request. New diagnostics need an entry in the code registry (`crates/lumvar-syntax/src/codes.rs`) and a UI test in `tests/ui/`.
- Keep `docs/agent-guide.md` accurate: every program in it is compiled by the test suite.

## License

Lumvar is licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)). Any contribution you intentionally submit for inclusion in Lumvar (for example, via a pull request) is licensed under the same terms, without any additional terms or conditions.
