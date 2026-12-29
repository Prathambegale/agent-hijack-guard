# Contributing

```sh
git clone https://github.com/Prathambegale/agent-hijack-guard && cd agent-hijack-guard
python -m venv .venv && . .venv/bin/activate
pip install -e '.[all]' && pip install --group dev
pytest && ruff check src tests examples && mypy
```

The most welcome contribution is a trick that gets through. Add it to `src/hijackguard/bench/evasion.py`, even without a fix.

Three rules for the engine:

1. No model calls inside the monitor.
2. Trust is only ever lowered. If a change needs to raise it, a human has to be the one who does.
3. A change that lets more through needs a test that shows what it lets through.
