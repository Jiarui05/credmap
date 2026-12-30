# ✦ credmap

<p align="center">
  <strong>Colorful, agent-native encrypted CLI & TUI secret manager backed by GitHub, <code>age</code> (X25519 + ChaCha20-Poly1305), Argon2id, generic OAuth keep-alive, and Skill-style plaintext indexes.</strong><br/>
  <sub>彩色零信任 GitHub 同步密钥管理器 · 为人类与 AI Agent 设计的明文 Skill 索引 · 一次解锁免密 · 通用 OAuth 滑动保活 · 跨主机防冲突读取审计 · 6 大终端美学主题 · 中英双语</sub>
</p>

<p align="center">
  <img alt="Go" src="https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat-square&logo=go&logoColor=white" />
  <img alt="Crypto" src="https://img.shields.io/badge/Crypto-age%20X25519%20%2B%20Argon2id-ff66c4?style=flat-square" />
  <img alt="TUI" src="https://img.shields.io/badge/TUI-Charmbracelet%20Bubble%20Tea-c084fc?style=flat-square" />
  <img alt="Themes" src="https://img.shields.io/badge/Themes-6%20Built--in-50fa9b?style=flat-square" />
  <img alt="License" src="https://img.shields.io/badge/License-MIT-38e8ff?style=flat-square" />
</p>

<p align="center">
  <img src="docs/screenshots/tui-bubblegum.png" alt="credmap Bubblegum Pop TUI" width="960" />
</p>

---

## Why credmap?

Traditional password managers store opaque key/value pairs without context, so AI agents and scripts cannot tell which token belongs to which account, how to inject it, or what safety boundaries apply.

`credmap` separates **human & agent-readable Skill metadata** from **strongly encrypted payloads** inside your own private GitHub repository:

```text
credmap-vault/                  # Your private GitHub repo (zero plaintext secrets)
├── vault.key.enc               # Master X25519 key wrapped with Argon2id + XChaCha20-Poly1305
├── INDEX.md                    # Auto-generated Skill overview (humans, Git & AI agents)
├── meta/
│   ├── tavily.yaml             # Plaintext purpose, schema, usage hint & safety warnings
│   ├── memory-mcp.yaml
│   └── lark-oauth.yaml         # Optional OAuth keep-alive config (status_cmd / ping_cmd / leader_host)
├── vault/
│   ├── tavily.age              # Per-entry age ciphertext (X25519 + ChaCha20-Poly1305)
│   └── memory-mcp.age
└── audit/
    ├── macbook-pro.jsonl       # Per-host append-only read/write audit trail (conflict-free)
    └── prod-vps.jsonl
```

## OAuth Lifecycle Doctor & Cross-Host Audit

Monitor sliding-window OAuth sessions (`lark-cli`, `gh`, `rclone`, Google OAuth, etc.) with automatic expiry parsing and single-leader renewal, and inspect every read/injection across all machines with zero secret leakage:

<p align="center">
  <img src="docs/screenshots/doctor-bubblegum.png" alt="credmap OAuth Lifecycle Doctor" width="960" />
</p>

<p align="center">
  <img src="docs/screenshots/audit-bubblegum.png" alt="credmap Cross-Host Audit Log" width="960" />
</p>

## 6 Built-in Aesthetic Schools (`--theme`)

Switch instantly via `--theme <name>`, `CREDMAP_THEME`, or `~/.config/credmap/config.yaml` (`--lang zh|en` supported across all 6 themes):

| Theme | Aesthetic School | Preview |
| --- | --- | --- |
| **`bubblegum`** *(default)* | Charmbracelet pop-candy gradients & vivid pastel pills | <img src="docs/screenshots/tui-bubblegum.png" alt="bubblegum" width="420" /> |
| **`mocha`** | Catppuccin soft pastel dark for long sessions | <img src="docs/screenshots/theme-mocha.png" alt="mocha" width="420" /> |
| **`cyberpunk`** | High-contrast hard-edged neon HUD | <img src="docs/screenshots/theme-cyberpunk.png" alt="cyberpunk" width="420" /> |
| **`gruvbox`** | Warm analog retro industrial terminal | <img src="docs/screenshots/theme-gruvbox.png" alt="gruvbox" width="420" /> |
| **`swiss`** | 90% monochrome editorial minimalism | <img src="docs/screenshots/theme-swiss.png" alt="swiss" width="420" /> |
| **`flexoki`** | Warm daylight paper & printing ink | <img src="docs/screenshots/theme-flexoki.png" alt="flexoki" width="420" /> |

## Highlights (v0.2.0)

- **Single vault, unlock once**: Run `credmap unlock` once per authorized machine with your master passphrase. The unwrapped `age` identity is stored locally with strict `0700`/`0600` permissions — every subsequent read, injection, or sync is completely passwordless on that machine.
- **Audited modern cryptography**:
  - **Entry encryption**: [`filippo.io/age`](https://age-encryption.org/) v1 (`X25519` + `HKDF-SHA256` + `ChaCha20-Poly1305` AEAD, unique random file key per entry).
  - **Master key envelope**: `Argon2id` (64 MiB, 3 passes, 4 threads, random 16-byte salt) + `XChaCha20-Poly1305` AEAD with recipient public key bound as AAD.
  - **Secret-leak guard**: Refuses to store recognized secret patterns (`sk-`, `ghp_`, `tvly-`, `AGE-SECRET-KEY-`, etc.) inside plaintext `meta/*.yaml` or audit logs.
- **5 payload & lifecycle types**:
  - `env` — API keys & `.env` key-value sets
  - `file` — `yaml` / `json` / `toml` / CLI auth configs (ephemeral `0600` temp file in `credmap run`, or batch hydrate via `credmap apply --all`)
  - `mcp` — MCP server definitions with seamless `credmap mcp sync --client agy|claude|cursor`
  - `oauth` — Sliding-window OAuth sessions with automatic expiry parsing (JSON dot-path, JWT `exp`, OAuth JSON), `credmap doctor` health dashboard, and leader-guarded `credmap renew --all --json`
  - `password` — username / password / URL / TOTP / notes
- **Seamless CLI & MCP auth integration**:
  - `credmap run --use <id> -- <cmd>` — zero-plaintext child process env & ephemeral `0600` file injection (temp files zero-wiped on exit)
  - `credmap apply --all` — batch materialize CLI auth/config files (`rclone.conf`, `hosts.yml`, etc.) at `0600`
  - `credmap mcp sync --client agy|claude|cursor` — wraps `stdio` MCPs with zero-plaintext `credmap run` and non-destructively merges `http`/`sse` MCPs at `0600` while preserving unrelated servers
  - `credmap inject -i config.tmpl.yaml -o config.yaml` — expand `{{ credmap "<id>" "<key>" }}` templates at `0600`
- **Cross-host read audit log**: Every `get`, `run`, `apply`, `inject`, `mcp-sync`, `renew`, `reveal`, `set`, `delete`, `unlock`, `lock`, and `sync` is logged locally (`~/.local/share/credmap/audit.jsonl`) and mirrored into conflict-free per-host `audit/<hostname>.jsonl`.

## Quickstart

### 1. Build & install

```bash
git clone https://github.com/Jiarui05/credmap.git
cd credmap
make install
credmap version
```

### 2. Initialize a new vault (or clone on a second machine)

```bash
# First machine (creates vault, wraps master key, unlocks once, binds private repo)
credmap init --repo <owner>/credmap-vault

# Any other machine with `gh` logged in
credmap clone <owner>/credmap-vault --unlock
```

### 3. Add credentials (Charmbracelet form or scriptable CLI)

```bash
# Interactive colorful Charm form (Chinese or English)
credmap --lang zh add

# API key (env)
credmap set tavily \
  --kind env --scope personal --name "Tavily Search" \
  --summary "Web search API key for personal AI agents" \
  --tags api,search --env TAVILY_API_KEY=...

# Sliding-window OAuth session (e.g. lark-cli)
credmap set lark-oauth \
  --kind oauth --scope work --name "Lark CLI OAuth" \
  --summary "Feishu 7-day sliding OAuth session kept alive by VPS leader" \
  --status-cmd "lark-cli auth status" \
  --expiry-json-path "identities.user.refreshExpiresAt" \
  --ping-cmd "lark-cli contact +get-user --as user" \
  --warn-before 48h --leader-host prod-vps
```

### 4. Daily commands (Humans & AI Agents)

```bash
credmap --lang zh                         # Full-height colorful Bubble Tea TUI
credmap --theme cyberpunk                 # Switch among 6 built-in themes
credmap index --format md                 # Plaintext Skill index (zero decryption)
credmap info cloudflare-personal          # Detailed Skill card + recent audit trail
credmap run --use tavily -- python app.py # Inject env/files without printing secrets
credmap apply --all                       # Materialize all CLI auth files (0600)
credmap mcp sync --client agy             # Sync MCP servers (zero-plaintext stdio wrapper)
credmap inject -i app.tmpl.yaml -o app.yaml
credmap doctor                            # OAuth expiry health dashboard
credmap renew --all --json                # Leader-guarded sliding OAuth renewal (for routines)
credmap audit --limit 20                  # Cross-host read/write audit table
credmap sync                              # Pull, regenerate INDEX.md, push
credmap lock                              # Zero-wipe local unwrapped key
```

### 5. Install the Universal Agent Skill

Teach Antigravity, Codync, Claude Code, Codex, Cursor, or any custom agent to store new credentials in `credmap` by default, discover metadata without decrypting, inject secrets without printing plaintext, and keep OAuth sessions alive:

```bash
credmap skill --client agy       # Antigravity / Codync (~/.gemini/config/skills/credmap/SKILL.md)
credmap skill --client claude    # Claude Code (~/.claude/skills/credmap/SKILL.md)
credmap skill --client codex     # Codex (~/.codex/skills/credmap/SKILL.md)
credmap skill --client cursor    # Cursor (~/.cursor/skills/credmap/SKILL.md)
credmap skill --install <dir>    # Any custom agent skill directory
```

## Security Model

| Layer | Protection |
| --- | --- |
| Private GitHub repo (`vault/*.age`, `vault.key.enc`) | Only strong ciphertext leaves your machine. Compromising GitHub alone yields zero secret values. |
| Local authorized machine (`~/.config/credmap/identity.key`) | `0700` dir + `0600` file permissions verified on every load; `credmap lock` zero-overwrites before removal. |
| Child process & stdio MCP (`credmap run`, `mcp sync`) | Env vars live only in child process; stdio MCP configs contain zero plaintext tokens; ephemeral files are `0600` and zero-wiped on exit. |
| OAuth rolling-token safety (`credmap renew`) | Exclusive local `flock` + `leader_host` guard prevents multi-device refresh races. |
| Audit log (`audit/<host>.jsonl`) | Logs action, entry ID, actor, host, sanitized executable basename (never arguments), and redacted errors — never secret values. |

## License

MIT © 2026 Jerry Li ([`Jiarui05`](https://github.com/Jiarui05))
