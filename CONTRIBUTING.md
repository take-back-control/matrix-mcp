# Contributing

Issues and pull requests are welcome at <https://github.com/take-back-control/matrix-mcp>.

The minimum Rust version is 1.96; CI uses 1.98.0. Before submitting:

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
cargo deny check
```

- Add a regression test for every bug fix.
- Keep environment-specific values in configuration.
- Never commit tokens, personal data or real addresses; use `example.com` or `example.org`.
- Use conventional commits, such as `fix(auth): reject an expired token`.

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).
