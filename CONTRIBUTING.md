# Contributing to io-seeker

Thanks for taking a look. This is a small, focused tool, so the bar for changes
is mostly about keeping it simple and in the same style as the rest of the code.

## Getting set up

```sh
git clone https://github.com/aZtech0x/io-seeker.git
cd io-seeker
cargo test
```

The tool has no runtime dependencies and builds with a recent stable Rust
edition 2024 toolchain. Dependencies are kept deliberately minimal — prefer the
standard library or an existing crate over adding a new one, and avoid pulling
in cryptography or heavyweight parsing crates unless there's a strong reason.

## Before you open a pull request

Please run the same checks CI runs:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Making a change

- **Branch** off `main` (e.g. `feat/domains`, `fix/url-trimming`).
- Keep changes focused; one feature or fix per PR.
- Add or update tests for behaviour changes. Tests live next to the code
  (`#[cfg(test)] mod tests`).
- Update `README.md` if you add a flag, and add an entry under `## [Unreleased]`
  in `CHANGELOG.md`.
- Bump the version in `Cargo.toml` for a feature or fix release (the changelog
  follows [Semantic Versioning](https://semver.org/)).

## Code style

- Prefer clarity over cleverness; the codebase is deliberately small and
  dependency-light (no `unsafe`, no crypto/format crates).
- No `unsafe`. File reading is bounded (streamed in chunks) and never modifies
  input.
- New IOC types should reuse the existing pipeline (`IocType`, `Suspicion`,
  `Hit`, `normalize`) rather than adding a parallel path.
- Keep regexes linear-time (the `regex` crate's guarantee).

## Reporting bugs / requesting features

Open an issue using one of the templates, or a plain issue if the template
doesn't fit. Include the command you ran and the output/version
(`io-seeker --version`) where you can.

## Security note

If you think you've found a security issue, please open an issue describing the
impact without attaching any real malware samples or sensitive data.
