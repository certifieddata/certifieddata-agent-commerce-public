# @certifieddata/mcp-server

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-certifieddata-certifieddata-agent-commerce-public-8ef17cf2/badge.svg)](https://www.tensorblock.co/mcp/servers/github-certifieddata-certifieddata-agent-commerce-public-8ef17cf2)

[![CertifiedData MCP server](https://mcprush.com/badge/certifieddata-mcp/card.svg)](https://mcprush.com/to/certifieddata-mcp?ref=badge)

A stdio [Model Context Protocol](https://modelcontextprotocol.io) server for [CertifiedData](https://certifieddata.io). It lets Claude Desktop, Claude Code, Cursor and any other MCP client verify CertifiedData certificates and receipts, certify provenance manifests, browse certified datasets, and run policy-gated agent purchases.

Every tool calls the public CertifiedData API with **your** API key. Authorization, spend policy, free allowances and quotas are enforced by the API, exactly as for any other client. This server has no bypass.

Docs: <https://certifieddata.io/agents/mcp>

Certificates and receipts are signed with Ed25519 over canonical JSON (RFC 8785), so you can check them yourself without this server or an account: use the open-source verifier at [github.com/certifieddata/verify](https://github.com/certifieddata/verify) or [certifieddata.io/verify](https://certifieddata.io/verify). The open dataset record format is published as the [CDR v1 spec](https://certifieddata.io/spec/cdr/v1).

## Quick start

```bash
npx -y @certifieddata/mcp-server
```

Set `CERTIFIEDDATA_API_KEY` to your key. Create one at <https://certifieddata.io/dashboard/cdp/api-keys>: `cdp_test_...` for sandbox, `cdp_live_...` for live.

Without a key, only the public tools work: `verify_certificate`, `verify_receipt` and `browse_marketplace`.

### Claude Desktop

Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "certifieddata": {
      "command": "npx",
      "args": ["-y", "@certifieddata/mcp-server"],
      "env": {
        "CERTIFIEDDATA_API_KEY": "cdp_test_..."
      }
    }
  }
}
```

### Claude Code

Run once, as a single line, with your key in place of `cdp_test_YOURKEY`. `--scope user` makes the server available in every project.

macOS / Linux / WSL:

```bash
claude mcp add certifieddata --scope user -e CERTIFIEDDATA_API_KEY=cdp_test_YOURKEY -- npx -y @certifieddata/mcp-server
```

Windows, Command Prompt (cmd.exe). `cmd /c` is needed because `npx` is a `.cmd` script on Windows:

```bat
claude mcp add certifieddata --scope user -e CERTIFIEDDATA_API_KEY=cdp_test_YOURKEY -- cmd /c npx -y @certifieddata/mcp-server
```

Windows PowerShell (5.1 or 7). PowerShell strips a bare `--` before it reaches `claude`, which then fails with `error: unknown option '-y'`, so quote it. PowerShell also has no trailing `\` line continuation:

```powershell
claude mcp add certifieddata --scope user -e CERTIFIEDDATA_API_KEY=cdp_test_YOURKEY '--' cmd /c npx -y @certifieddata/mcp-server
```

Or, in PowerShell, pipe the entry to `claude mcp add-json`:

```powershell
'{"type":"stdio","command":"cmd","args":["/c","npx","-y","@certifieddata/mcp-server"],"env":{"CERTIFIEDDATA_API_KEY":"cdp_test_YOURKEY"}}' | claude mcp add-json certifieddata --scope user -
```

Troubleshooting: if a broken entry was added (for example, a multi-line command pasted into PowerShell only ran its first line), run `claude mcp remove certifieddata`, add it again with one of the lines above, then run `claude mcp list` to confirm `certifieddata` shows as connected.

### Cursor

Add to `~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project) using the same `mcpServers` block as Claude Desktop.

### Windows (Claude Desktop, Cursor, VS Code)

If the server fails to start on native Windows (for example with `spawn npx ENOENT`), launch it through `cmd /c`:

```json
{
  "mcpServers": {
    "certifieddata": {
      "command": "cmd",
      "args": ["/c", "npx", "-y", "@certifieddata/mcp-server"],
      "env": {
        "CERTIFIEDDATA_API_KEY": "cdp_test_..."
      }
    }
  }
}
```

## Environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `CERTIFIEDDATA_API_KEY` | For authenticated tools | `cdp_test_...` (sandbox) or `cdp_live_...` (live). `CDAC_API_KEY` is accepted as a legacy alias. |
| `CERTIFIEDDATA_BASE_URL` | No | Defaults to `https://certifieddata.io`. `CDAC_BASE_URL` is a legacy alias. |
| `CERTIFIEDDATA_ENV` | No | `sandbox` or `live`. Inferred from the key prefix if omitted. `CDAC_ENV` is a legacy alias. |

## Tools

| Tool | Key needed | What it does |
| --- | --- | --- |
| `verify_certificate` | No | Verify a certificate by ID: signature, schema and revocation checks, signing key. |
| `verify_receipt` | No | Verify a payment receipt's Ed25519 signature and SHA-256 hash. |
| `browse_marketplace` | No | List certified synthetic datasets and prices. |
| `certify_manifest` | Yes | Submit a provenance manifest and receive signed certificates. |
| `check_spend_policy` | Yes | Read the agent's active payment policy. |
| `check_remaining_budget` | Yes | Server-computed spend against daily and monthly limits. |
| `authorize_purchase` | Yes | Create a policy-gated payment authorization. No money moves. |
| `execute_purchase` | Yes | Execute an authorization. Charges the configured rail and delivers the dataset. |
| `get_agent_identity` | Yes | Fetch an agent's DID, public keys and attestations. |
| `verify_agent_attestation` | Yes | Issue a challenge nonce for an agent identity. |
| `get_license` | Yes | Read a dataset license issued to your account. |
| `rotate_license_token` | Yes | Mint a fresh 48-hour download URL for an active license. |
| `commerce_propose_action` | Yes | Propose a governed action through the Certified Commerce Gateway. |
| `commerce_get_action` | Yes | Read an action you proposed. |
| `commerce_execute_action` | Yes | Execute an allowed or approved action. |
| `commerce_reconcile_action` | Yes | Re-drive an indeterminate action with the same idempotency key. |
| `commerce_append_lifecycle_event` | Yes | Append a refund, dispute, reversal or correction event. |
| `commerce_get_evidence` | Yes | Fetch signed evidence and lifecycle events for an action. |

Actions the policy marks `approval_required` must be approved by a human in the CertifiedData dashboard. No tool here can approve anything.

## Pricing

- Free: your first certificate, certificate verification, 3 notarizations, and 3 free certificates per verified account.
- Pay as you go: $99 per certificate; $5 per notarization (5 for $15).

Current prices and datasets: <https://certifieddata.io/pricing>.

## Notes

- Certificates and receipts are evidence of provenance. They are not a compliance or legal opinion.
- Send hashes, never raw data, to `certify_manifest`.
- The server logs to stderr only and never prints your key.

## Links

- Website: <https://certifieddata.io>
- MCP docs: <https://certifieddata.io/agents/mcp>
- CDR v1 spec: <https://certifieddata.io/spec/cdr/v1>
- Open-source verifier (npm and PyPI): <https://github.com/certifieddata/verify>
- Questions: <https://certifieddata.io/contact>

## Maintainers: releasing

Releases are tag-driven by [`publish-mcp-server.yml`](../../.github/workflows/publish-mcp-server.yml). It publishes to npm with trusted publishing (OIDC, provenance, no token) and then to the [official MCP Registry](https://registry.modelcontextprotocol.io) as `io.github.certifieddata/mcp-server` using GitHub OIDC.

1. Bump `version` in `package.json` and both versions in `server.json` (top level and `packages[0]`).
2. Merge to `main`, then `git tag mcp-server-v<version> && git push origin mcp-server-v<version>`.

One-time setup:

1. npm trusted publishing cannot do a package's first publish. Publish `0.1.0` once by hand from this directory: `npm install && npm run build && npm publish --access public` (use your npm login and OTP).
2. On npmjs.com open the package's Settings, then Trusted Publisher, then GitHub Actions. Organization `certifieddata`, repository `certifieddata-agent-commerce-public`, workflow `publish-mcp-server.yml`, environment blank.
3. After the manual publish, push the tag `mcp-server-v0.1.0`. The workflow sees the version is already on npm, skips the npm step, and publishes the registry entry.
