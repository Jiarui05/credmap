package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/Jiarui05/credmap/internal/i18n"
	"github.com/Jiarui05/credmap/internal/ui"
	"github.com/Jiarui05/credmap/internal/vault"
	"github.com/spf13/cobra"
)

// EmbeddedSkillMarkdown is the canonical Agent Skill installed for Antigravity / Claude Code / Codex / Cursor.
const EmbeddedSkillMarkdown = `---
name: credmap
description: Discover and safely inject credentials (API keys, env vars, YAML/JSON/CLI auth configs, MCP configs, OAuth keep-alive sessions, passwords) managed by credmap without exposing plaintext secrets into the model context.
---

# Using credmap (Zero-Plaintext Agent Workflow)

` + "`credmap`" + ` stores encrypted secrets (` + "`age` X25519 + ChaCha20-Poly1305" + `) in a private GitHub vault alongside a **plaintext Skill index** (` + "`meta/<id>.yaml`" + ` and ` + "`INDEX.md`" + `), tracks OAuth sliding-session health, and records every read in a cross-host audit log.

## Golden Rules

1. **Discover without decrypting first**:
   - Run ` + "`credmap index --format md`" + ` (or ` + "`credmap search <keyword> --format md`" + `) to see available credentials, summaries, scopes (` + "`personal`" + ` / ` + "`work`" + ` / ` + "`shared`" + `), and safety warnings.
   - Run ` + "`credmap info <id>`" + ` to inspect exact env key names, file env vars, usage hints, and boundaries — zero secrets are decrypted.
2. **Respect scope and warnings**:
   - Never inject ` + "`personal`" + ` credentials into company repos/services or ` + "`work`" + ` credentials into personal projects unless explicitly instructed by the user.
3. **Prefer zero-plaintext injection over ` + "`credmap get`" + `**:
   - Inject env vars or ephemeral ` + "`0600`" + ` config files directly into child processes:
     ` + "```bash" + `
     credmap run --use monid,tavily -- python3 script.py
     ` + "```" + `
   - Hydrate CLI auth files (` + "`0600`" + `) on a new machine: ` + "`credmap apply --all`" + `
   - Sync MCP configs non-destructively (stdio wrapped with zero-plaintext ` + "`credmap run`" + `; HTTP merged at ` + "`0600`" + `):
     ` + "```bash" + `
     credmap mcp sync --client agy    # or claude / cursor
     ` + "```" + `
   - Render config templates with ` + "`{{ credmap \"<id>\" \"<key>\" }}`" + `: ` + "`credmap inject -i config.tmpl.yaml -o config.yaml`" + `
4. **OAuth health & sliding renewal**:
   - Check OAuth session expiry: ` + "`credmap doctor --json`" + `
   - Renew all sliding-window OAuth sessions (leader-host guarded): ` + "`credmap renew --all --json`" + `
5. **Never echo, print, commit, or store secret values in memory/logs**:
   - Only use ` + "`credmap get <id> --key <KEY>`" + ` when piping directly into another local tool; never print the raw value to stdout for inspection.
6. **If locked, stop and ask the human**:
   - If a command reports the vault is locked, ask the user to run ` + "`credmap unlock`" + ` once on this machine. Never guess or brute-force the master passphrase.
7. **Auditability**:
   - Inspect cross-host read history anytime with ` + "`credmap audit --entry <id>`" + `.
`

func newSkillCmd() *cobra.Command {
	var installPath string
	cmd := &cobra.Command{
		Use:   "skill",
		Short: "Print or install the credmap Agent SKILL.md",
		RunE: func(cmd *cobra.Command, args []string) error {
			if installPath == "" {
				fmt.Fprint(cmd.OutOrStdout(), EmbeddedSkillMarkdown)
				return nil
			}
			dest := vault.ExpandHome(installPath)
			if info, err := os.Stat(dest); err == nil && info.IsDir() {
				dest = filepath.Join(dest, "SKILL.md")
			} else if filepath.Ext(dest) == "" {
				dest = filepath.Join(dest, "SKILL.md")
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(dest, []byte(EmbeddedSkillMarkdown), 0o644); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), ui.SuccessStyle.Render("✓ "+i18n.T("已安装 credmap SKILL.md 至 ", "Installed credmap SKILL.md to "))+dest)
			return nil
		},
	}
	cmd.Flags().StringVar(&installPath, "install", "", "Write SKILL.md to the given directory or file path (e.g. ~/.gemini/config/skills/credmap)")
	return cmd
}
