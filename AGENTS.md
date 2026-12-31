# Coding agents

Follow [CONTRIBUTING.md](CONTRIBUTING.md) for building, testing, reviewing
and releasing changes. Keep shared contributor guidance there.

When testing setup or uninstall, isolate your session from the user's agent
configuration. Set `HOME` to a temporary directory and unset `CODEX_HOME`,
`XDG_CONFIG_HOME`, `XDG_DATA_HOME` and `XDG_STATE_HOME` in the test process.
