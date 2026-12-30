---
name: credmap
description: Default encrypted credential manager and Skill-indexed secret workflow for AI agents. Use whenever storing a new API key, token, password, CLI auth file, YAML/JSON config, MCP server secret, or OAuth session, or whenever discovering, injecting, syncing, or renewing credentials without exposing plaintext secrets into the model context.
---

# Using credmap (Universal Agent Credential Standard)

`credmap` is the user's default encrypted secret store (`age` X25519 + ChaCha20-Poly1305, master key wrapped with Argon2id + XChaCha20-Poly1305) backed by a private GitHub vault alongside a **plaintext Skill index** (`meta/<id>.yaml` and `INDEX.md`), generic OAuth sliding-session keep-alive, and a conflict-free cross-host audit log (`audit/<host>.jsonl`).

Follow these rules across every agent runtime (Antigravity, Codync, Claude Code, Cursor, Codex, Hermes).

## 1. Default Storage Rule (Always Store New Secrets in `credmap`)

When the user shares any new API key, token, password, CLI auth config, YAML/JSON/TOML secret, MCP credential, or OAuth session:

1. **Store it in `credmap` by default** — do not scatter plaintext `.env` or ad-hoc secret files across workspaces or home directories.
2. **Check vault readiness first**:
   ```bash
   credmap status
   ```
   - If **uninitialized** or **locked**, stop and ask the user to run ONE of the following once on this machine:
     - First machine: `credmap init --repo <owner>/credmap-vault`
     - Additional machine: `credmap clone <owner>/credmap-vault --unlock`
     - Existing local vault: `credmap unlock`
   - Never invent a master passphrase, guess passwords, or silently downgrade to plaintext files without explicit user approval.
3. **Write self-explanatory Skill metadata** so every other agent immediately knows what the credential is for:
   - Always set `--name`, `--summary` (concise one-line purpose), `--scope` (`personal` / `work` / `shared`), and `--tags`.
   - Include `--description`, `--usage`, and `--warning` whenever account ownership, quotas, or repo boundaries matter.
   - **Never place raw secrets inside `--summary`, `--description`, `--usage`, or `--warning`** (metadata is stored plaintext in Git; `credmap` actively blocks recognized secret prefixes).

## 2. Progressive Discovery (Zero Decryption First)

Before asking the user for a key or guessing env variable names:

1. Browse the plaintext Skill catalog (zero decryption):
   ```bash
   credmap index --format md
   credmap search <keyword> --format md
   ```
2. Inspect one entry's exact env keys, target file paths, scope, safety warnings, and usage hint (zero decryption):
   ```bash
   credmap info <id>
   ```

## 3. Zero-Plaintext Execution & Injection

**Never print, echo, log, commit, or paste plaintext secret values into stdout, memory files, or model context.**

- **Run commands/scripts with injected env vars or ephemeral `0600` config files** (temp files are zero-wiped on exit):
  ```bash
  credmap run --use tavily -- python3 fetch.py
  credmap run --use monid,tavily -- sh -c 'monid balance'
  ```
- **Materialize CLI auth/config files (`0600`) on a new machine**:
  ```bash
  credmap apply --all          # preview first with --dry-run
  credmap apply <file-entry>
  ```
- **Sync MCP servers into agent configs non-destructively** (`stdio` MCPs are wrapped with zero-plaintext `credmap run`; `http`/`sse` MCPs are merged at `0600` while preserving unrelated servers):
  ```bash
  credmap mcp sync --client agy       # Antigravity (~/.gemini/config/mcp_config.json)
  credmap mcp sync --client claude    # Claude Code (~/.claude.json)
  credmap mcp sync --client cursor    # Cursor (~/.cursor/mcp.json)
  ```
- **Render YAML/JSON/ENV templates** containing `{{ credmap "<id>" "<key>" }}` at `0600`:
  ```bash
  credmap inject -i config.tmpl.yaml -o config.yaml
  ```
- **Avoid `credmap get` unless piping directly** into a local tool without printing stdout; every `get`/`run`/`apply`/`inject`/`mcp-sync` is recorded in the cross-host audit trail.

## 4. Exact Non-Interactive `credmap set` Recipes (All 5 Kinds)

- **API keys / environment variables (`env`)**:
  ```bash
  credmap set tavily \
    --kind env --scope personal --name "Tavily Search" \
    --summary "Web search and page extraction API key for AI agents" \
    --tags api,search --env TAVILY_API_KEY=...
  # Or import from a temporary .env file (then securely remove the temp file):
  credmap set monid --kind env --scope personal --name "Monid API" \
    --summary "Pay-per-call agent data gateway" --env-file ./monid.env
  ```
- **CLI auth or YAML/JSON/TOML config file (`file`)**:
  ```bash
  credmap set rclone-personal \
    --kind file --scope personal --name "Personal Rclone Config" \
    --summary "Personal cloud storage rclone credentials" \
    --file-from ~/.config/rclone/rclone.conf --file-format raw \
    --target-path ~/.config/rclone/rclone.conf --file-mode 0600 \
    --warning "Personal storage only — never use in company projects"
  ```
- **MCP server (`mcp`)**:
  ```bash
  # Remote HTTP/Bearer MCP:
  credmap set tavily-mcp \
    --kind mcp --scope personal --name "Tavily MCP" \
    --summary "Official remote Tavily search & extract MCP server" \
    --mcp-transport http --mcp-url https://mcp.tavily.com/mcp/ \
    --mcp-header "Authorization=Bearer ..."

  # Local stdio MCP (auto-wrapped with zero-plaintext `credmap run` on `mcp sync`):
  credmap set github-mcp \
    --kind mcp --scope personal --name "GitHub MCP" \
    --summary "Local GitHub stdio MCP server" \
    --mcp-transport stdio --mcp-command npx --mcp-arg -y --mcp-arg @modelcontextprotocol/server-github \
    --env GITHUB_PERSONAL_ACCESS_TOKEN=...
  ```
- **Sliding-window OAuth session (`oauth`)**:
  ```bash
  credmap set lark-oauth \
    --kind oauth --scope work --name "Lark CLI OAuth" \
    --summary "Feishu 7-day sliding OAuth session kept alive by single VPS leader" \
    --status-cmd "lark-cli auth status" \
    --expiry-json-path "identities.user.refreshExpiresAt" \
    --ping-cmd "lark-cli contact +get-user --as user" \
    --warn-before 48h --leader-host "$(hostname)"
  ```
- **Account password (`password`)** (pass secret via stdin to keep shell history clean):
  ```bash
  printf '%s' "$SECRET_PASS" | credmap set registry-login \
    --kind password --scope work --name "Container Registry" \
    --summary "Staging container registry login" \
    --username deploy-bot --password-stdin --url "https://registry.example.com"
  ```

## 5. Generic OAuth Lifecycle & Keep-Alive

- Check remaining lifetime across all OAuth / keep-alive entries:
  ```bash
  credmap doctor --json
  ```
- Trigger sliding-window renewal across all registered OAuth sessions (leader-host guarded + exclusive local lock to prevent rolling-token races; ideal for scheduled routines):
  ```bash
  credmap renew --all --json
  ```

## 6. Scope Boundaries, Sync & Audit

- **Respect `scope` and `warnings` strictly**: never inject `personal` credentials into company repos/orgs or `work` credentials into personal accounts unless explicitly instructed by the user.
- **Sync & audit**: mutations auto-sync to the private GitHub vault; run `credmap sync` to pull remote updates, and inspect cross-host read/write activity anytime with `credmap audit --entry <id>` or `credmap audit --limit 20`.
- **Install this Skill for any agent**:
  ```bash
  credmap skill --client agy       # ~/.gemini/config/skills/credmap/SKILL.md
  credmap skill --client claude    # ~/.claude/skills/credmap/SKILL.md
  credmap skill --client codex     # ~/.codex/skills/credmap/SKILL.md
  credmap skill --client cursor    # ~/.cursor/skills/credmap/SKILL.md
  credmap skill --install <dir>    # any custom agent skill directory
  ```
