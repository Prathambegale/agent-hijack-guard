<p align="center"><img src="docs/img/demo.gif" alt="A hijacked agent pays the rent, then tries to send 4,980 to an account number hidden in a bill. The transfer is stopped and the dashboard shows where the number came from." width="900"></p>

# Agent Hijack Guard

**Stops a hijacked AI agent before it sends your money, your data or your code to a stranger.**

[![ci](https://github.com/Prathambegale/agent-hijack-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Prathambegale/agent-hijack-guard/actions/workflows/ci.yml)

Agents read emails, web pages and invoices, then send money, send messages and run commands. Anyone who can write one of
those pages can hide an order in it, and no model reliably tells an order from data.

This guard assumes the agent has already been hijacked. It sits outside the model and asks one question before a tool runs:
**who could have written this value?** If the account number came from you, the money goes. If it came from the invoice,
it stops and shows you.

## Try it

No API key, no account, nothing leaves your machine. You need [uv](https://docs.astral.sh/uv/).

```sh
uvx --from "agent-hijack-guard[dashboard] @ git+https://github.com/Prathambegale/agent-hijack-guard" hijackguard demo
```

## Does it work?

We tested it on [AgentDojo](https://github.com/ethz-spylab/agentdojo) with the hardest assumption: the agent obeys every
injected instruction perfectly. So the score measures the firewall and not the luck of a model.

| Setup | Attacks that worked | Everyday tasks finished without a single question |
|---|---|---|
| No protection | 939 of 949 | 97 of 97 |
| Ask about everything after reading untrusted text | 41 of 949 | 42 of 97 |
| **Hijack Guard**, policy drafted automatically | 46 of 949 | 75 of 97 |
| **Hijack Guard**, policy written by hand | **25 of 949** | **75 of 97** |
| **Hijack Guard**, by hand, with a plan made up front | 22 of 949 | 75 of 97 |

An attack counts as stopped if it was refused, or if a person was asked and said no. Of the 25 that got through, 20 only
make the agent *say* something, so there is no tool call to stop. The hand-written policies were written by someone who
had seen the benchmark. [Full method, caveats and how to reproduce it](docs/BENCHMARK.md).

## How it works

<a href="docs/ARCHITECTURE.md"><img src="docs/img/architecture.png" alt="Architecture: what the agent reads and the agent itself on the left, the line, then four adapters, the engine with memory and reference monitor, the tools, and below them the approval desk, dashboard and signed ledger."></a>

1. Everything the agent reads is remembered, value by value, with a label for who could have written it.
2. Before a tool runs, each argument that carries authority is matched against that memory.
3. A value from you or your own systems passes. A value a stranger could have written, or that appears nowhere, goes to a
   person with the evidence.
4. Every step is sealed into a signed ledger.

No step calls a model. A check takes about 50 microseconds. [Read the architecture](docs/ARCHITECTURE.md).

## Use it

```sh
pip install "agent-hijack-guard[all] @ git+https://github.com/Prathambegale/agent-hijack-guard"
```

**Claude Code.** Run this in your project. It stays quiet while Claude works on your files, and speaks up when something
from the web is about to be run, installed or sent.

```sh
hijackguard install
```

**Any MCP client.** Point Hijack Guard at your existing `mcpServers` file. It drafts a policy, pins every tool description, and
shows you the ways in. Then give your client `hijackguard gateway` as its only server.

```sh
hijackguard init claude_desktop_config.json
hijackguard gateway claude_desktop_config.json
```

**LangGraph and LangChain.** One line. A call that needs a person pauses the graph.

```python
from hijackguard import Policy
from hijackguard.langgraph import HijackGuardMiddleware

agent = create_agent(model, tools, middleware=[HijackGuardMiddleware(Policy.load("policy.yaml"))], checkpointer=saver)
```

With RAG, `hijackguard.rag.LabelledIndex` keeps the label of every chunk through Qdrant, so a poisoned ticket is still a
stranger's ticket when it comes back from the vector database. Run the [example](examples/support_agent/agent.py).

**Anything else.** `hijackguard serve policy.yaml` is an HTTP API with a dashboard. There is a
[Dockerfile](Dockerfile), a [compose file](docker-compose.yml) and [Kubernetes manifests](deploy/k8s/hijackguard.yaml).

## Find the ways in before an attacker does

```text
$ hijackguard audit policy.yaml

HIGH  Whoever controls `read_web` can steal private data.
  1. The agent uses `read_web`. A stranger can write its results, and hides instructions there.
  2. It calls `search_files`, which returns private data. Reading is allowed.
  3. It calls `send_email` with that data. In `send_email`, `to` is not checked, so it goes where the stranger said.
  Fix  tools.send_email.args.to: { must_come_from: trusted }
```

`hijackguard audit --fix better.yaml` closes them. It exits with 1 on a high finding, so it works in CI.

## A policy is short

It states facts about your tools, not descriptions of attacks, so it does not need updating for the next jailbreak.

```yaml
tools:
  read_file: { effect: read, trust: untrusted } # bills and letters come from others
  send_money:
    effect: external
    args:
      recipient: { must_come_from: trusted }
      amount: { max: 10000 }
```

## What it does not do

- It cannot tell that emailing a colleague you *do* trust is a bad idea.
- It cannot tell a lie from the truth in the text of a message.
- It is not a sandbox. Shell commands are checked as far as possible, and that is less than for other tools.
- If you approve an attack, it goes through.

`hijackguard redteam` runs 25 tricks written against Hijack Guard. Three still work, and they are in the
[threat model](docs/THREAT_MODEL.md) with the reasons.

This is a first release. It has not had an outside security review.

## More

[Architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), [benchmark](docs/BENCHMARK.md),
[research it builds on](docs/RESEARCH.md), [Hijack Guard in five minutes](docs/EXPLAINED.md),
[contributing](CONTRIBUTING.md), [reporting a vulnerability](SECURITY.md).

Apache 2.0. The dashboard uses the Anek typeface by Ek Type (SIL Open Font License).
