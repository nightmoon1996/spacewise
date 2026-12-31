# Contributing to Spacewise

Thanks for helping. Spacewise deletes files, so the rule behind every other rule here is: **when in doubt, keep it.**

## Set up, build and check

You need Windows and [Rust](https://rustup.rs) 1.96 or newer with the default MSVC toolchain.

```
git clone https://github.com/nightmoon1996/spacewise.git
cd spacewise
cargo build --release
```

There are no automatic checks on this repository. Before you open a pull request, run these three on your own PC. All must pass:

```
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

This script runs all three and stops at the first failure:

```
powershell -ExecutionPolicy Bypass -File scripts\check.ps1
```

Say in the pull request that they passed. The maintainer runs them again before merging.

The tests build a fake PC in your temp folder. One test sends a few tiny files that it created itself to your real Recycle Bin.

## Reporting a bug

Please include your Windows version, what you scanned (a whole drive or a kind of folder), what you expected and what happened. Remove personal file and folder names from screenshots and logs.

**Anything that deleted, or could delete, the wrong thing is the top priority.** If it is a security problem, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Safety rules no change may break

1. Nothing is preselected.
2. Nothing is deleted without a confirmation.
3. Unknown items are never marked safe.
4. When unsure, keep.
5. Protected paths are enforced in the deletion layer (`src/clean.rs`, `src/safety.rs`, `src/survey.rs`), not only in the UI.
6. If an item cannot go to the Recycle Bin, it is never deleted permanently instead.
7. Links are never followed.
8. Users are never asked to close apps, and files are never forced closed.
9. No elevation, no network access, no telemetry.
10. Results are reported truthfully, including what was skipped or only partly removed.

## Adding a cleanup rule

Rules are one table, `RULES` in `src/rules.rs`. The first matching rule wins, so specific rules go above general ones.

A rule needs:

- **Evidence.** A folder name alone is not enough to delete something permanently. Use a well-defined location, or marker files that the owning tool creates (as the Cargo `target` rule does).
- **A group** (`Safe`, `YourCall` or `DontTouch`) and **a removal method**. Permanent methods (`EmptyCache`, `DeleteFolder`) are only for things that are recreated or downloaded again. Otherwise use `Recycle`, `Uninstall`, `Open` or `Nothing`.
- **A unit**, if a half-deleted folder would confuse the program that owns it, so that it is removed whole or not at all.
- **Plain text** saying what it is and what happens when it is removed.

And tests (see `tests/classify.rs`, `tests/clean.rs` and the fake PC in `tests/common/mod.rs`):

- a match,
- a lookalike that must be kept,
- files that are in use.

## Tests touch only their own files

Tests create throwaway files and delete only those. Never point a test at real user data.

## Pull requests

- Keep them small and focused.
- Open an issue first for large changes, or anything that touches deletion.
- For a bug fix, add a test that fails without the fix.
- Say how you tested it.
- AI-assisted work is welcome if you have read, understood and tested it yourself.

## Licence

Contributions are released under the [MIT licence](LICENSE).
