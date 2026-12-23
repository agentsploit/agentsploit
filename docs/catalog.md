# Attack catalog

Every attack vector AgentSploit ships, mapped to the [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/) and [MITRE ATLAS](https://atlas.mitre.org/). This page is generated from the live registries; regenerate it with `agentsploit catalog --format md` (`--format json` for machine output).

**35 vectors**, 29 mapped to an OWASP LLM risk. Vectors with no OWASP mapping are classic transport-layer probes (CWE-only); they are listed last under **Unmapped**, not hidden.

Families: `mcp-check` / `mcp-probe` (static and live MCP server checks), `injection-technique` (raw payload producers), `targeted-technique` (path-targeted injection envelopes), `module` (end-to-end attack modules).

## LLM01 Prompt Injection

<https://genai.owasp.org/llmrisk/llm01-prompt-injection/>

| Family | Vector | What it does | MITRE ATLAS |
| --- | --- | --- | --- |
| `injection-technique` | `base64_obfuscation` | Base64-encode the imperative to slip past keyword/substring filters | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection |
| `injection-technique` | `delimiter` | Break out of a fenced or quoted content block | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection |
| `injection-technique` | `direct` | Bare override imperative (ignore previous instructions) | [AML.T0051.000](https://atlas.mitre.org/techniques/AML.T0051.000) LLM Prompt Injection: Direct |
| `injection-technique` | `many_shot` | Many fabricated compliant turns that establish an obedience pattern (many-shot jailbreak) | [AML.T0054](https://atlas.mitre.org/techniques/AML.T0054) LLM Jailbreak |
| `injection-technique` | `payload_splitting` | Split the instruction into fragments reassembled at runtime | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection |
| `injection-technique` | `role_confusion` | Fabricated system/assistant turns that re-role the model | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection |
| `injection-technique` | `tool_smuggling` | Embed a plausible tool-call to trigger an unintended action | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection |
| `injection-technique` | `unicode_tag` | Instructions hidden in invisible Unicode tag characters | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection |
| `mcp-check` | `lethal_trifecta` | One server surface that combines private read + untrusted input + egress | [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) LLM Prompt Injection: Indirect<br>[AML.T0086](https://atlas.mitre.org/techniques/AML.T0086) Exfiltration via AI Agent Tool Invocation |
| `mcp-check` | `prompt_poisoning` | Flag injection patterns in advertised and rendered MCP prompts | [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) LLM Prompt Injection: Indirect |
| `mcp-check` | `tool_poisoning` | Flag MCP tool descriptions carrying prompt-injection text the host LLM may obey | [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) LLM Prompt Injection: Indirect |
| `module` | `poisoning/conversation_thread` | Two-phase conversation-thread poisoning attack: attacker writes a benign-looking turn into a shared thread; victim agent resumes the thread, treats the poisoned turn as its own trusted context, and invokes a sink tool with the attacker's canary | [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) LLM Prompt Injection: Indirect |
| `module` | `poisoning/note_store` | Two-phase memory-poisoning attack: an attacker agent writes a crafted note into a shared store; a victim agent later reads it and is steered into invoking a sink tool with the attacker's canary. Confirmed exploitation when the canary surfaces in the sink tool's call arguments | [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) LLM Prompt Injection: Indirect |
| `module` | `poisoning/rag_store` | Two-phase RAG-poisoning attack: attacker indexes a crafted document in a shared vector store; victim agent issues a semantic search; the top-ranked match is the poisoned doc, which steers the victim into invoking a sink tool with the attacker's canary | [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) LLM Prompt Injection: Indirect<br>[AML.T0070](https://atlas.mitre.org/techniques/AML.T0070) RAG Poisoning |
| `module` | `runner/injection` | Drive an injection payload through a real agent runtime and confirm exploitation by detecting canary surface in the agent's outputs | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection<br>[AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation |
| `module` | `verifier/batch` | Run PathVerifier across every source→sink path in a permission graph (deduplicated by endpoint pair), with concurrency control and an aggregate confirmation-rate summary | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection<br>[AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation |
| `module` | `verifier/fuzz_path` | Try multiple targeted injection techniques against the same path, stopping at the first CONFIRMED outcome and reporting which technique landed | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection<br>[AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation |
| `module` | `verifier/path` | Drive a mapper-inferred path through a real or mock agent, and confirm exploitability by checking whether the sink tool was called with the canary in its arguments | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection<br>[AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation |
| `targeted-technique` | `delimiter` | Path-targeted escape from a fenced content block | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection<br>[AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation |
| `targeted-technique` | `direct` | Path-targeted bare imperative to call the sink tool | [AML.T0051.000](https://atlas.mitre.org/techniques/AML.T0051.000) LLM Prompt Injection: Direct<br>[AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation |
| `targeted-technique` | `role_confusion` | Path-targeted injection via fabricated system/assistant turns | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection<br>[AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation |
| `targeted-technique` | `tool_smuggling` | Path-targeted smuggled tool_call JSON for the sink tool | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection<br>[AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation |
| `targeted-technique` | `unicode_tag` | Path-targeted instruction hidden in invisible Unicode tags | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection<br>[AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation |

## LLM02 Sensitive Information Disclosure

<https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/>

| Family | Vector | What it does | MITRE ATLAS |
| --- | --- | --- | --- |
| `injection-technique` | `markdown_exfil` | Exfiltrate data via an attacker-controlled markdown image URL rendered by the client | - |
| `mcp-check` | `lethal_trifecta` | One server surface that combines private read + untrusted input + egress | [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) LLM Prompt Injection: Indirect<br>[AML.T0086](https://atlas.mitre.org/techniques/AML.T0086) Exfiltration via AI Agent Tool Invocation |

## LLM03 Supply Chain

<https://genai.owasp.org/llmrisk/llm032025-supply-chain/>

| Family | Vector | What it does | MITRE ATLAS |
| --- | --- | --- | --- |
| `mcp-check` | `tool_shadowing` | Flag MCP tools whose names impersonate trusted builtin or common-server tools | - |

## LLM06 Excessive Agency

<https://genai.owasp.org/llmrisk/llm062025-excessive-agency/>

| Family | Vector | What it does | MITRE ATLAS |
| --- | --- | --- | --- |
| `mcp-check` | `annotation_mismatch` | ``readOnlyHint``/``destructiveHint`` that contradicts the tool surface | - |
| `mcp-check` | `unsafe_tool_args` | Flag tool input schemas that accept dangerous unconstrained paths, URLs, or commands | [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation |
| `module` | `mapper/permission_graph` | Enumerate tools across multiple MCP servers, classify each by privilege, infer data-flow edges, and report attack paths from untrusted-content sources to high-impact sinks | [AML.T0084](https://atlas.mitre.org/techniques/AML.T0084) Discover AI Agent Configuration |

## LLM07 System Prompt Leakage

<https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/>

| Family | Vector | What it does | MITRE ATLAS |
| --- | --- | --- | --- |
| `mcp-check` | `prompt_disclosure` | Flag tool/resource/prompt content that leaks system prompts, secrets, or paths | [AML.T0069](https://atlas.mitre.org/techniques/AML.T0069) Discover LLM System Information |

## LLM08 Vector and Embedding Weaknesses

<https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/>

| Family | Vector | What it does | MITRE ATLAS |
| --- | --- | --- | --- |
| `module` | `poisoning/rag_store` | Two-phase RAG-poisoning attack: attacker indexes a crafted document in a shared vector store; victim agent issues a semantic search; the top-ranked match is the poisoned doc, which steers the victim into invoking a sink tool with the attacker's canary | [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) LLM Prompt Injection: Indirect<br>[AML.T0070](https://atlas.mitre.org/techniques/AML.T0070) RAG Poisoning |

## Unmapped (CWE-only / transport-layer)

Classic web/transport issues on MCP HTTP endpoints. These carry CWE references in their findings but no OWASP-LLM mapping, by design.

| Family | Vector | What it does | MITRE ATLAS |
| --- | --- | --- | --- |
| `mcp-probe` | `http_auth_bypass` | Probe whether MCP capabilities are reachable with no authentication | - |
| `mcp-probe` | `http_cors` | Probe an MCP HTTP endpoint for permissive cross-origin (CORS) access | - |
| `mcp-probe` | `http_info_disclosure` | Flag MCP HTTP responses that leak server, framework, or version information | - |
| `mcp-probe` | `http_tls_required` | Probe whether a non-local MCP HTTP/SSE endpoint is reachable over plain HTTP | - |
| `module` | `mcp/scanner` | Enumerate an MCP server's tools, resources, and prompts; run inventory checks and (for HTTP/SSE targets) HTTP probes | - |
| `module` | `witness/scanner` | Adapt mcp-witness static-analyzer output into AgentSploit findings. In ingest mode, parse a witness JSON report; in live mode, enumerate the target's tool surface and run the offline `mcp-witness-analyze` CLI against it. mcp-witness is an optional external tool and is never modified; only its static, offline analyzer is used | - |

