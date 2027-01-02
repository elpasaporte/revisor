# revisor

<p align="center">
  <img src=".github/assets/banner.webp" alt="revisor: a panda in a conductor cap looks at a ticket through a magnifying glass" width="880">
</p>

<p align="center">
  <a href="https://github.com/elpasaporte/revisor/actions/workflows/ci.yaml"><img src="https://img.shields.io/github/actions/workflow/status/elpasaporte/revisor/ci.yaml?branch=main&style=flat-square&label=ci" alt="ci"></a>
  <a href="https://github.com/elpasaporte/revisor/blob/main/go.mod"><img src="https://img.shields.io/github/go-mod/go-version/elpasaporte/revisor?style=flat-square&color=0891b2" alt="go"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6366f1?style=flat-square" alt="license"></a>
  <a href="https://elpasaporte.github.io"><img src="https://img.shields.io/badge/part_of-El_Pasaporte-312e81?style=flat-square" alt="El Pasaporte"></a>
</p>

*Revisor* is Spanish for the inspector who checks every ticket on the train. This one checks every entry of your [gopass](https://www.gopass.pw/) password store, and tells you which passwords to change.

- 🚨 **Leaked** passwords, from [Have I Been Pwned](https://haveibeenpwned.com/Passwords).
- ♻️ **Reused**, **weak** and **old** ones.
- ⏱️ **Logins without a one-time code.**
- 🤐 **Private**: the report names entries, and never shows a password.

It is part of [El Pasaporte](https://github.com/elpasaporte), a family of tools around one gopass store. [pasaporte-android](https://github.com/elpasaporte/pasaporte-android) has the same checks on the phone.

## 📦 Install

```bash
go install github.com/elpasaporte/revisor/cmd/revisor@latest
```

revisor needs `gopass` and `git` on `PATH`, and a gpg-agent that can decrypt your store.

> [!NOTE]
> revisor has no release yet, so you install it from source. `brew install elpasaporte/tap/revisor` comes with the first release.

## 🚀 Usage

Check the whole store:

```bash
revisor
```

```text
CHECK    ENTRY        DETAIL
pwned    web/example  seen 52373976 times in breaches
weak     web/example  zxcvbn score 0 of 4
no-totp  web/example  a URL but no one-time code

1 entry audited, 1 with a password: pwned 1, weak 1, no-totp 1
```

Check one folder, without the breach lookup, as JSON:

```bash
revisor audit --offline --json work
```

`revisor audit --help` describes all the flags.

## 🔍 Checks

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

## 🛡️ Privacy

revisor does no cryptography of its own: gopass and your gpg-agent decrypt each entry. Secrets are cleared from memory after use, the breach lookup sends only a 5-character hash prefix, and the report names entries only. [docs/privacy.md](docs/privacy.md) has the detail.

## ⚙️ Configuration

Settings come from built-in defaults, then a TOML file, then environment variables with the `REVISOR_` prefix, then flags. [`configs/config.example.toml`](configs/config.example.toml) lists every key with its default, and [docs/configuration.md](docs/configuration.md) has the detail.

## 🛠️ Development

```bash
just ci    # golangci-lint, tests with the race detector, go mod tidy check, build, goreleaser check
```

[docs/development.md](docs/development.md) has the layout and the tests, and [docs/release.md](docs/release.md) says how to release.

## License

[MIT](LICENSE). The illustration in the banner was made with an image model.
