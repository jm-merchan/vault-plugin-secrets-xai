# Contributing

## Pull requests

1. Branch from `main` (`feature/...` or `fix/...`).
2. Keep commits focused; do not force-push `main`.
3. Open a PR and wait for review / CI before merging.
4. Prefer `gh pr create` / Cursor Origin PR flow over pushing directly to `main`.

This repo ships Cursor project hooks under `.cursor/` that:

- inject current branch / open-PR context at session start
- ask before force-push, hard reset, direct push to `main`, or `gh pr merge|close`
- nudge a PR follow-up when the agent stops on a feature branch

## Releases

1. Push a version tag from an up-to-date `main`: `git tag v0.0.2 && git push origin v0.0.2`. A tag with a hyphen, such as `v0.0.2-rc1`, becomes a pre-release.
2. The Release workflow builds and signs the files, then creates a draft release with them attached.
3. Review the draft on GitHub and publish it.

Do not create the release by hand first: if it is already published, the workflow stops and leaves it unchanged.
