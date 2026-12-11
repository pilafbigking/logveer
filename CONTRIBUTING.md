# Contributing to Logveer

Thanks for helping. Bug reports with a pair of logs (redacted is fine — `logveer redact`
helps) are the most useful contribution; please never attach logs containing other
people's personal data.

## Licensing of contributions

Logveer is licensed under the [Apache License 2.0](LICENSE). Contributions are accepted
under the same license, **inbound = outbound**: as stated in section 5 of the license,
anything you intentionally submit for inclusion (a pull request, a patch, a suggested
change) is licensed under Apache-2.0, without additional terms. There is no CLA. Only
submit work you have the right to license this way.

## Development

```bash
cargo build --release -p logveer-cli          # target/release/logveer
```

Before sending a change, all of these must pass:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Performance and size tests are `#[ignore]`d; run them with
`cargo test --release -- --ignored --nocapture`. Ranking changes should come with the
before/after numbers of the evaluation scripts in `bench/` (see `bench/README.md`).

- New dependencies must be MIT, Apache-2.0, BSD, ISC, Zlib or Unicode licensed.
- Commit messages in English.
- The desktop app in `src-tauri/` and `src/` is frozen; changes there are unlikely to be merged.

Project conventions for contributors and AI sessions are in `AGENTS.md`; the product
spec is `SPEC.md` (both in Chinese).
