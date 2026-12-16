# Configuration

This page says where revisor reads its settings. The [README](../README.md) has the use.

Settings come from built-in defaults, then a TOML file, then environment variables, then flags. The file is `$XDG_CONFIG_HOME/revisor/config.toml` (else `~/.config/revisor/config.toml`) or the one `--config` names. [`configs/config.example.toml`](../configs/config.example.toml) lists every key with its default. Each key is also an environment variable with the `REVISOR_` prefix and `__` between nested keys, for example `REVISOR_MAX_AGE_DAYS=365` or `REVISOR_HIBP__URL`.

The age of an entry comes from the git history of the root store, whose directory revisor asks gopass for (`gopass config mounts.path`). Entries in other mounts have no age.
