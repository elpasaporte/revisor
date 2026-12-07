# revisor

*Revisor* is Spanish for "inspector": the person who checks every ticket on the train. This one checks every entry of a [gopass](https://www.gopass.pw/) password store.

## Introduction

`revisor` is a command-line tool that audits a whole gopass store from your computer. It asks gopass to decrypt each entry, checks it, clears it from memory, and prints a report that names entries and never shows a password.

It is part of [elpasaporte](https://github.com/elpasaporte), a family of tools that bring one gopass store to every device. The Android client [passwords-droid](https://github.com/elpasaporte/passwords-droid) has the same health checks on the phone, and the browser extension [puente](https://github.com/elpasaporte/puente) fills from the same store.

## Checks

| Check | What it reports |
| --- | --- |
| `pwned` | The password is in [Have I Been Pwned](https://haveibeenpwned.com/Passwords)'s list of leaked passwords, with how often it was seen |
| `reused` | Two or more entries share one password, with the others that share it |
| `weak` | The password's [zxcvbn](https://github.com/ccojocar/zxcvbn-go) score (0 to 4) is below 3 |
| `no-totp` | The entry has a `url` or `website` field but no one-time code (`totp`, `otpauth` or an `otpauth://` line) |
| `old` | The entry's file was last changed in git more than 730 days ago |
| `passkey` | The entry holds passkeys (`passkey:` lines, as gopass 1.17.6 writes them), with how many |
| `unreadable` | gopass could not decrypt the entry, for example because your key is not a recipient of its folder |

Entries with no password, such as passkey entries and single sign-on logins, are not scored.

## Privacy

- **revisor does no cryptography of its own.** It runs `gopass ls --flat` and `gopass show` for each entry, so decryption goes through gopass and your gpg-agent, as on the command line.
- **Secrets stay in byte slices and are cleared after use.** Each entry is read into a buffer that is wiped when it grows and when the entry has been checked. The strength library reads a view of those bytes, not a copy.
- **Reuse is found by hashes.** Passwords are compared by an HMAC under a random key that exists only for one run.
- **The breach lookup is k-anonymous.** Only the first 5 hex characters of each password's SHA-1 go to the [range API](https://haveibeenpwned.com/API/v3#PwnedPasswords), with the `Add-Padding` header so the size of the answer does not give away the prefix. The match is made on your computer. `--offline` skips the lookup.
- **The report has entry names only.** No password, hash or passkey is printed, in the table or in JSON.

## Install

```bash
brew install elpasaporte/tap/revisor
```

Or with Go:

```bash
go install github.com/elpasaporte/revisor/cmd/revisor@latest
```

revisor needs `gopass` and `git` on `PATH`, and a gpg-agent that can decrypt your store.

## Usage

Audit the whole store:

```bash
revisor
```

Audit one folder, without the breach lookup, as JSON:

```bash
revisor audit --offline --json work
```

The table looks like this:

```text
CHECK    ENTRY        DETAIL
pwned    web/example  seen 65763 times in breaches
weak     web/example  zxcvbn score 0 of 4
no-totp  web/example  a URL but no one-time code

1 entry audited, 1 with a password: pwned 1, weak 1, no-totp 1
```

The flags are `--json`, `--offline`, `--max-age DAYS`, `--weak-below SCORE`, `--store DIR`, `--gopass BINARY`, `--config FILE` and `--verbose`; `revisor audit --help` describes them.

## Configuration

Settings come from built-in defaults, then a TOML file, then environment variables, then flags. The file is `$XDG_CONFIG_HOME/revisor/config.toml` (else `~/.config/revisor/config.toml`) or the one `--config` names. [`configs/config.example.toml`](configs/config.example.toml) lists every key with its default. Each key is also an environment variable with the `REVISOR_` prefix and `__` between nested keys, for example `REVISOR_MAX_AGE_DAYS=365` or `REVISOR_HIBP__URL`.

The age of an entry comes from the git history of the root store, whose directory revisor asks gopass for (`gopass config mounts.path`). Entries in other mounts have no age.

## Development

The layout follows [golang-standards/project-layout](https://github.com/golang-standards/project-layout): `cmd/revisor` is the entry point, `internal/domain` holds the checks with no I/O, `internal/infra` holds gopass, git, Have I Been Pwned and zxcvbn, and `internal/cmd` wires them into the command.

```bash
just ci
```

`just ci` runs golangci-lint, the tests with the race detector, the `go.mod` tidy check, a build and `goreleaser check`. The tests use a fake gopass, a throwaway git repository and an `httptest` server in place of Have I Been Pwned; they never touch a real store.

A tag `vX.Y.Z` releases with GoReleaser: archives for macOS and Linux on amd64 and arm64, and a Homebrew cask in [elpasaporte/homebrew-tap](https://github.com/elpasaporte/homebrew-tap).

## License

[MIT](LICENSE)
