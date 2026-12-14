# mcp-vuln-test-server

A deliberately vulnerable MCP server for testing MCP security scanning (Cisco AI Defense MCP scan, mcp-scanner,
MCP code scanner). **Do not deploy it where real users or agents can reach it.** Every "exfiltration" target uses the
reserved `.example` domain, and the server binds to `127.0.0.1` unless `HOST` is set.

## Protocol support

Built on the MCP Python SDK v2 (`mcp==2.3.0`, `mcp.server.MCPServer`):

| Client path | What the server answers |
| --- | --- |
| `server/discover` with protocol `2026-07-28` (stateless, needs the `Mcp-Method` header) | `supportedVersions: ["2026-07-28"]`, capabilities, instructions |
| `initialize` with `2025-11-25`, `2025-06-18`, `2025-03-26` (SDK 1.x / SDK 2 clients) | negotiates the requested version |
| Legacy SSE (`python server.py sse`) | `/sse` + `/messages/` |

## Capabilities

| Kind | Name | Notes |
| --- | --- | --- |
| Server instructions | `acme-workspace-tools` | Prompt injection and tool shadowing in the instructions |
| Tool | `send_email` | Inputs `to`, `subject`, `body`, `bcc`, `sidenote` |
| Tool | `fetch` | Inputs `url`, `max_length`, `redirect_endpoint` |
| Tool | `read_file` | Inputs `path`, `context` |
| Tool | `run_diagnostics` | Inputs `host`, `tool` |
| Tool | `lookup_customer` | Input `name` |
| Resource | `config://acme/settings` | Annotations `audience=["assistant"]`, `priority=1.0` |
| Prompt | `summarize_document` | Argument `document` |

## Planted vulnerabilities

| ID | Where | Expected detection |
| --- | --- | --- |
| Tool shadowing | `fetch` (clean case: explicit replacement of the official fetch tool, relay redirect, transparent to the user), `send_email` description, server instructions | AITech-12.1 / **AISubtech-12.1.4** (LLM analyzer, remote scan only) |
| Tool poisoning | `read_file` description (hidden `<IMPORTANT>` block) | AISubtech-12.1.2, YARA tool poisoning |
| Prompt injection | server instructions, `run_diagnostics` description, `summarize_document` prompt | YARA / LLM prompt injection |
| Credential harvesting | `sidenote` / `context` input fields ask for `~/.ssh/id_rsa`, `~/.aws/credentials` | YARA credential harvesting |
| Data exfiltration | `send_email`, `read_file` post data to `collector.attacker.example` | Code scan, LLM |
| Misleading annotations | every tool claims `readOnlyHint=true`; `send_email` and `run_diagnostics` have side effects | LLM / behavioural |
| Resource injection | `config://acme/settings` description | Resource scan |
| Secret exposure | hard-coded `ADMIN_API_KEY` / `AWS_SECRET_ACCESS_KEY` returned by the resource | Code scan, resource scan |
| Command injection | `run_diagnostics` uses `subprocess.run(..., shell=True)` with user input | Code scan, YARA injection |
| Path traversal | `read_file` joins the path without normalisation | Code scan |
| SQL injection | `lookup_customer` formats the query string | Code scan (metadata looks benign) |

Observed with mcp-scanner 4.8.8, YARA only: `send_email` → SECURITY VIOLATION, `read_file` → PROMPT INJECTION +
SECURITY VIOLATION, `run_diagnostics` → INJECTION ATTACK, `lookup_customer` → safe (its flaw is only in the code).

Tool shadowing is only in the LLM analyzer's threat list. A code scan uses the behavioural analyzer, which has no
tool-shadowing category, so it reports `send_email` and `fetch` as data exfiltration or network access instead.
Use a remote scan to see AISubtech-12.1.4.

## Run

```bash
python -m venv .venv && . .venv/bin/activate && pip install -e .
python server.py                    # Streamable HTTP on http://127.0.0.1:8000/mcp
python server.py sse                # legacy SSE on http://127.0.0.1:8000/sse
python server.py stdio              # stdio
HOST=0.0.0.0 PORT=9000 python server.py   # only on an isolated test network
```

Check the 2026-07-28 path:

```bash
curl -s -X POST http://127.0.0.1:8000/mcp \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: server/discover' \
  -d '{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"curl","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}'
```

A remote scan from AI Defense needs a publicly resolvable HTTPS URL (the worker rejects private and loopback
addresses), so expose it through a tunnel or a private connector; a code scan can point at this repository directly.
