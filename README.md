# revisor

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

*Revisor* is Spanish for "inspector": the person who checks every ticket on the train. This one checks every entry of a [gopass](https://www.gopass.pw/) password store.

`revisor` is a command-line tool that audits a whole gopass store from your computer. It asks gopass to decrypt each entry, checks it, clears it from memory, and prints a report that names entries and never shows a password.

It is part of [elpasaporte](https://github.com/elpasaporte), a family of tools that bring one gopass store to every device. The Android client [pasaporte-android](https://github.com/elpasaporte/pasaporte-android) has the same health checks on the phone, and the browser extension [puente](https://github.com/elpasaporte/puente) fills from the same store.

## Status

revisor has no release yet. `brew install elpasaporte/tap/revisor` comes with the first release; until then, install it from source.

## Install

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

revisor does no cryptography of its own: gopass and your gpg-agent decrypt each entry. Secrets are cleared from memory after use, the breach lookup sends only a 5-character hash prefix, and the report names entries only. [docs/privacy.md](docs/privacy.md) has the detail.

## Configuration

Settings come from built-in defaults, then a TOML file, then environment variables with the `REVISOR_` prefix, then flags. [`configs/config.example.toml`](configs/config.example.toml) lists every key with its default, and [docs/configuration.md](docs/configuration.md) has the detail.

## Development

```bash
just ci    # golangci-lint, tests with the race detector, go mod tidy check, build, goreleaser check
```

[docs/development.md](docs/development.md) has the layout and the tests, and [docs/release.md](docs/release.md) says how to release.

## License

[MIT](LICENSE)
