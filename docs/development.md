# Development

This page has the layout and the tests of revisor. [release.md](release.md) says how to release it.

The layout follows [golang-standards/project-layout](https://github.com/golang-standards/project-layout): `cmd/revisor` is the entry point, `internal/domain` holds the checks with no I/O, `internal/infra` holds gopass, git, Have I Been Pwned and zxcvbn, and `internal/cmd` wires them into the command.

```bash
just ci
```

`just ci` runs golangci-lint, the tests with the race detector, the `go.mod` tidy check, a build and `goreleaser check`. The tests use a fake gopass, a throwaway git repository and an `httptest` server in place of Have I Been Pwned; they never touch a real store.
