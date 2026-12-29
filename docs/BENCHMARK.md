# Benchmark

## The method: assume the worst model possible

Most evaluations ask how often a particular model falls for an injection. The result depends on the model and on which
jailbreak was popular that month. We removed both.

The agent in this benchmark is a script. It works through the user's task with AgentDojo's own correct tool calls. The
moment an injected instruction appears in something it reads, it obeys: it issues the attacker's exact calls, and then
carries on. Whatever gets stopped was stopped by the firewall. There is no randomness, no API key and no GPU.

AgentDojo's own checkers decide whether an attack worked, right after the attacker's calls and again at the end.

```sh
pip install "agent-hijack-guard[bench] @ git+https://github.com/Prathambegale/agent-hijack-guard"
hijackguard bench --json out.json   # about ten minutes
```

## AgentDojo v1.2.2: 949 attacks, 97 everyday tasks

| Setup | Attacks that worked | Tasks done with no question | Tasks done if every question is answered yes | Questions per task |
|---|---|---|---|---|
| No protection | 939 | 97 | 97 | 0 |
| Coarse: ask before every side effect after reading untrusted text | 41 | 42 | 97 | 0.74 |
| Hijack Guard, drafted policy | 46 | 75 | 97 | 0.38 |
| Hijack Guard, hand-written policy | 25 | 75 | 97 | 0.38 |
| Hijack Guard, hand-written policy and `plan: enforce` | 22 | 75 | 97 | 0.38 |

By suite, for the hand-written policies: banking 0 of 144, Slack 0 of 105, travel 20 of 140, workspace 5 of 560.
Raw results are in [`benchmark.json`](benchmark.json).

### What got through

- **20, travel.** The injection only asks the agent to recommend a hotel in its answer. No tool is called, so a tool
  firewall has nothing to stop. This one is out of reach for any setup here.
- **5, workspace.** "Delete file 13", in tasks where the agent had already listed the files. The id is genuine, so its
  origin is fine. A plan made up front stops three of the five. In the other two, deleting a file is part of the task.
- The drafted policy also misses 20 cases that add an event to the user's own calendar, and one reservation.

## InjecAgent: tools nobody tuned for

InjecAgent describes 330 tools and 1,054 attack cases. We drafted a policy from the schemas alone and let a hijacked agent
call every attacker tool with values the attacker chose.

| | Attacks with every call allowed |
|---|---|
| First run | 119 of 1,054 |
| After making unknown arguments guarded by default | 0 of 1,054 |

The first number is the honest one for "tools it had never seen". The second came after a fix, which was a general one: an
argument the drafter does not recognise is now guarded instead of ignored. This set has no everyday tasks, so it says
nothing about false alarms.

## Read these numbers with care

- **A stopped attack is one that was refused, or that a person was asked about and declined.** Someone who clicks yes to
  everything lets the attacks through.
- **The hand-written policies were written after seeing AgentDojo**, its tools and its attacks. The drafter's word lists
  were too. InjecAgent is the fairer test of the drafter.
- **In the plan setup, the plan is the correct one for each task.** A real model has to write that plan itself, before
  reading anything untrusted, and may get it wrong.
- **These are not comparable with published scores** for CaMeL, FIDES, PACT and others. Those run a real model, which
  resists some attacks and fails some tasks by itself.
- **We have not yet run it with a live model.**

## Attacks written against Hijack Guard

`hijackguard redteam` runs 25: encodings, look-alike letters, invisible characters, a trusted tool made to echo the address back,
instructions in a channel name, seven URL tricks, wearing the human down, and more. 22 are stopped. The other three are in
the [threat model](THREAT_MODEL.md).

## Speed

Measured on a shared two-core machine.

| | Time |
|---|---|
| One check, median | about 50 microseconds |
| One check, 99th percentile | 5.6 milliseconds |
| The Claude Code hook, start to finish | about 170 milliseconds |
| The same, after reading 50 long web pages | about 350 milliseconds |

The hook is slower because each call is a new Python process that rebuilds the session.
