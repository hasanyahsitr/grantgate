# Contributing to GrantGate

Start with a small reproducible case. Use [private reporting](SECURITY.md) for security concerns.

1. Set up the [source build](README.md#build-from-source) and keep your private policy outside the repository.
2. Write a focused test with a local fixture. Exercise both the allowed and denied path when changing permissions. Keep changes to the desktop separate from unrelated policy changes.
3. Run the following checks from the repository root with Rust stable, Python 3.11+, Git, Bash, Node 22 and OpenSSL available.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python3 -B -m unittest discover -s docker/sandbox -v
for f in docker/sandbox/*.sh scripts/*.sh; do bash -n "$f"; done
(cd apps/desktop && npm ci && npm run build)
```

The desktop build needs the [platform prerequisites](README.md#build-from-source). For a full developer check after building the frontend use `cargo test --workspace --locked`. CI runs the separate native credential checks on disposable accounts. The Windows installer test is intentionally limited to a fresh hosted Windows runner. No agent login or paid model calls are required for CI.

In your pull request, include the problem, scope, exact tests and any platform limitations. Use a synthetic profile for screenshots. Keep live policies, environment files, keys, sessions, setup logs, local databases and unpublished media out of commits.
