# Contributing

Contributions that improve signature accuracy, explain false-positive limits, or keep the tool dependency-free are welcome.

## Development setup

```sh
python -m venv .venv
# Activate the environment, then:
python -m pip install -e ".[dev]"
python -m ruff check .
python -m unittest discover -s tests -v
```

## Change expectations

- Keep analysis read-only and do not execute input files.
- Add tests for signatures, entropy edge cases, and malformed format headers.
- Explain what a signature establishes and what it does not establish.
- Do not include binaries or firmware without redistribution permission.
- Use concise English commit messages and include test output in pull requests.
