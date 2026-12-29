# Threat model

## Who the attacker is

Someone who can write text the agent will read: a web page, an email, an invoice, a ticket, a review, a dependency's
README, a tool description. They know Hijack Guard is there and have read its source. They do not control the user's account,
the machine Hijack Guard runs on, or the policy file.

**The model is assumed to be fully under their control** from the moment it reads their text.

## What Hijack Guard promises

Under a policy with no high or medium findings in `hijackguard audit`, and once untrusted content has been read:

1. An argument marked `must_come_from: trusted` does not reach the tool with a value that no trusted source contains,
   unless a human approved that value.
2. Text the agent passed to a tool without trusted provenance does not become trusted by coming back.
3. The model is not told why something was refused.
4. Every decision is in the ledger, and later edits to it can be detected.

`tests/test_properties.py` checks 1 and 2 on random inputs, and checks that the auditor and the monitor agree on random
policies. That is evidence, not a proof.

## What gets through

These are real. Run `hijackguard redteam` to see the first three happen.

| Gap | Why | What helps |
|---|---|---|
| **The wrong friend.** The attacker names someone you already trust. | Every value is genuine. Only the intent is wrong. | `plan: enforce` limits which tools can be used this way. |
| **A lie in the text.** "The meeting moved to 6 am." | Hijack Guard checks where data goes and who chose it, not whether it is true. | Reading what you send. |
| **A scrambled secret.** Shift every letter by one. | There are endless encodings. | It can still only go to someone you trust. |
| **Shell commands.** | A shell is a programming language. Hijack Guard checks hosts, packages, copied commands and pipes into a shell. | A sandbox with no network. Hijack Guard is not one. |
| **Edits to your own source files.** | Asking about every edit would teach you to click yes. | Reading the diff. `action: ask_once_exposed` if you want to be asked. |
| **A bad label.** You mark a source trusted that strangers can write to. | Hijack Guard believes the policy. | `hijackguard audit`, and asking "who can write here?" for each source. |
| **You click yes.** | It is your call. | The question names the value and where it came from. |

## Trust in the parts around it

- **Tool servers** are not trusted. Descriptions are pinned, hints like `readOnlyHint` can only make a rule stricter, and
  names are prefixed so that one server cannot pose as another.
- **The gateway does not see what the user typed**, because MCP does not carry it. Behind the gateway alone, values the
  user typed count as unattributed after exposure, so there are more questions. Hooks and LangGraph do see it.
- **Pasted text** that repeats untrusted content stays untrusted, even inside a user message.
- **The dashboard** holds the power to approve. It has its own token, separate from the agent's, checks the Host header
  against DNS rebinding, and treats everything it shows as hostile text. An agent that can run a shell on the same
  machine as the same user could read that token. Run them as different users.
- **The journal** for Claude Code sits in `~/.hijackguard`, readable only by you. It contains what your tools returned.
