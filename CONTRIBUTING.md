# Contributing

Contributions are welcome. Pull requests are restricted to collaborators, so start by opening an issue.

## How it works

1. **Open an issue first.** Describe the bug, use case, or change you have in mind. For bugs, include the client/OS you hit it on and how to reproduce it.
2. **Share a patch if you have one.** Link a commit or branch on your fork in the issue. If it fits, we will cherry-pick your commits (keeping your git authorship) or open up PR access if it makes more sense to iterate on a pull request.

## Patches

- Keep changes small, focused, and tied to a real bug or use case.
- Include tests for the behavior you are fixing or adding. For protocol behavior, cite the relevant MS-SMB2 / MS-FSA section when you have it.
- Use single-line [Conventional Commits](https://www.conventionalcommits.org/) (`fix:`, `feat:`, `docs:`, etc.). Skip commit bodies unless a change really needs the extra context.
- Run the checks before sharing:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

- AI tools are fine, just read and test the diff yourself. Please don't send unreviewed AI-generated patches.
