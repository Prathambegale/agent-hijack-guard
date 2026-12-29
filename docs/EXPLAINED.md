# Hijack Guard in five minutes

Questions people ask, with straight answers. Useful before a code review, a talk or an interview.

**What does it do?**
It stops an AI agent from acting on a stranger's instructions. Before a tool runs, it checks where each important value
came from. If your bank transfer's account number came from an email and not from you, it stops and shows you.

**Why not just use a better model, or a filter that detects injections?**
Both are guesses, and an attacker can keep trying until one guess is wrong. Hijack Guard never judges whether text looks
malicious. It checks a fact: is this value in anything the user said or a trusted system returned?

**How do you know where a value came from if the model is a black box?**
I keep every value that entered the context, with a label for who could have written it. When the model produces an
argument, I search for it. If it matches trusted text exactly, it is trusted. If it matches only untrusted text, or
nothing at all after exposure, it is not.

**What if the attacker encodes the value?**
Then it matches nothing, and "nothing" is not trusted. Encoding helps hide from a filter that looks for bad things. It
does not help here, because the check looks for proof of a good origin.

**What was the hardest bug?**
Laundering. The agent searches your contacts for the attacker's address. The contacts tool, which is trusted, answers
"no contact found for evil@x.com". Now a trusted source contains the address. The fix is to remember everything the agent
sent without trusted provenance and refuse to trust it when it comes back. A property test later found the same hole for
very short values, because my first version of that test did not check anything.

**How is it tested?**
Three ways. AgentDojo's 949 attacks, against a scripted agent that always obeys the attacker. A set of tricks written
against Hijack Guard itself. And property tests that generate random inputs and random policies.

**What was the most useful result?**
The first run on InjecAgent. The policy drafter let 119 of 1,054 attacks through, on tools it had never seen. It skipped
arguments whose names it did not recognise. Now an unknown argument on a tool with side effects is guarded.

**What can it not do?**
It cannot tell that an email to a real colleague is a bad idea, cannot tell a lie from the truth, and is not a sandbox for
shell commands. `docs/THREAT_MODEL.md` has the full list.

**Why is there no Redis, Kafka or Postgres?**
It does not need them. A session is a few megabytes in memory and the ledger is an append-only file. Each extra service
would be one more thing that could fail open.

**How would you scale it?**
Sessions are independent, so route by session id and run many single replicas. In LangGraph it already scales with the
graph, because the session is rebuilt from the checkpointed messages.
