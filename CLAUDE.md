# CLAUDE.md

Guidance for Claude Code working in this repository.

## What this is

`revisor` is a Go CLI that audits a gopass store: weak, reused, leaked (Have I Been Pwned) and old passwords, logins with a URL but no TOTP, and entries with passkeys. The README has the checks; `docs/privacy.md` has the privacy model.

## Commands

```bash
just ci      # golangci-lint, go test -race, go mod tidy -diff, build, goreleaser check
just snapshot  # the whole release into dist/, not published (needs syft, or add --skip=sbom)
just test
just lint
```

## Layout

`cmd/revisor/main.go` calls `internal/cmd`. `internal/domain` (entry parsing, the audit, the HIBP k-anonymity logic) imports nothing from `internal/infra` and does no I/O; it defines the `Store`, `History`, `Scorer` and `Ranges` interfaces that `internal/infra` (gopass, gitlog, hibp, strength, config) implements.

## Rules that matter

- **Never decrypt in revisor.** Entries come from `gopass show` through `os/exec`; do not add a GPG library.
- **Secrets are `[]byte` and are cleared.** `gopass.ReadAll` wipes buffers it outgrows, `Auditor.Run` clears each entry after `inspect`, and `entry.Parse` aliases the input instead of copying it. Do not turn a password into a `string`; the one view for zxcvbn is `unsafe.String` in `infra/strength`.
- **Only a 5-character SHA-1 prefix leaves the machine**, with `Add-Padding: true`. `hibp.Client.Range` refuses anything that is not a prefix; keep that guard.
- **A report names entries only.** No password, hash or `passkey:` JSON goes into a `Finding`, a log line or an error.
- **No test touches a real store or the real API.** Tests use a fake `Runner` or a fake `gopass` script, a temp git repository and `httptest`. Never run `gopass show` on a real store while working here.
- **golangci-lint runs with `default: all`.** Suppress one line with `//nolint:<linter> // <reason>`; do not grow the disable list.
- **`configs/config.example.toml` must equal `config.Default()`**; a test checks it.
- **Releases use `homebrew_casks`**, not the deprecated `brews`. A `v*` tag runs `.github/workflows/release.yaml`: GoReleaser publishes the archives, an SBOM per archive (syft) and `checksums.txt`, commits `Casks/revisor.rb` to `elpasaporte/homebrew-tap` with the secret `HOMEBREW_TAP_GITHUB_TOKEN` (gopass `token/github/elpasaporte-homebrew-tap`), and `actions/attest` signs provenance for everything in `checksums.txt`. `docs/release.md` has the steps.
- **Keep `.goreleaser.yaml` in step with respaldo's**; the two differ only in names, files and the cask's text. The cask has no `dependencies`: goreleaser prints that list in a layout `brew style` refuses, which would fail the tap's CI, so gopass is named in `caveats`.
- The release's version comes from Go's own VCS stamping (`versioninfo` reads `debug.BuildInfo`), so a build from a clean tagged checkout prints the tag; there is no `-ldflags -X`.

## Public-repo hygiene

This repository is public. Never commit a key, a password, a store entry, a real `.gpg-id`, an email address, a token, or output from a real store.
