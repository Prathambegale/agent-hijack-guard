# Where the ideas come from

Hijack Guard is engineering on top of published research. Argument-level provenance is not our idea.

| Work | What it showed | What Hijack Guard takes from it |
|---|---|---|
| [CaMeL](https://arxiv.org/abs/2503.18813) (Debenedetti et al., 2025) | Take control flow from the user's query only, and enforce capabilities outside the model. | Security must not depend on the model behaving. |
| [FIDES](https://arxiv.org/abs/2505.23643) (Costa et al., 2025) | Confidentiality and integrity labels, enforced deterministically in the planner. | Labels, and lowering trust as data mixes. |
| [PACT](https://arxiv.org/abs/2605.11039) (Fan et al., 2026) | Checking trust per *argument* avoids the false alarms of checking per *call*. | The closest work to this. Hijack Guard's `must_come_from` is the same kind of contract. |
| [ARM](https://arxiv.org/abs/2604.04035) (Chinaei, 2026) | A refusal leaks information too. | One fixed refusal message. |
| [Progent](https://arxiv.org/abs/2504.11703) (Shi et al., 2025) | Least-privilege policies for tool calls. | Policies as short files about tools. |
| [Adaptive evaluation of out-of-band defenses](https://arxiv.org/abs/2606.26479) (Narisetty et al., 2026) | These defenses were mostly tested on static benchmarks, by attackers who did not know about them. | `hijackguard redteam`, and publishing what still works. |
| [AgentDojo](https://arxiv.org/abs/2406.13352) (Debenedetti et al., 2024) | A benchmark with real tool state and checkers. | The main benchmark. |
| [InjecAgent](https://arxiv.org/abs/2403.02691) (Zhan et al., 2024) | 1,054 attack cases over 330 tools. | The test on tools nobody tuned for. |

## What is different here

- **Testing without a model.** The benchmark replaces the model with a script that obeys every injection perfectly. The
  score measures the firewall alone, needs no API key, and comes out the same each time.
- **An auditor that is tested against the monitor.** `hijackguard audit` lists attack paths in a policy, and a property test
  checks on random policies that the monitor really allows what the auditor reports, and nothing it does not.
- **Working with agents as they are**, through hooks, MCP, middleware or HTTP, without replacing the planner.

We looked for earlier work that does the first two and did not find it. If you know of some, please open an issue and we
will add it here.

## Similar open-source tools

[mcp-firewall](https://github.com/ressl/mcp-firewall), [MCPKernel](https://pypi.org/project/mcpkernel/),
[agent-policy-gateway](https://pypi.org/project/agent-policy-gateway/) and
[McpVanguard](https://mcpservers.org/servers/provnai/mcpvanguard) also sit in front of tools, with features Hijack Guard does
not have, such as sandboxes and threat feeds. We have not benchmarked them, so we make no comparison.
