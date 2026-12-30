package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Jiarui05/credmap/internal/i18n"
	"github.com/Jiarui05/credmap/internal/ui"
	"github.com/Jiarui05/credmap/internal/vault"
	"github.com/Jiarui05/credmap/skills"
	"github.com/spf13/cobra"
)

// EmbeddedSkillMarkdown exposes the embedded universal Agent SKILL.md.
var EmbeddedSkillMarkdown = skills.CredmapSkillMarkdown

// SkillClientDir maps well-known agent runtimes to their standard credmap skill directory.
func SkillClientDir(client string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(client)) {
	case "agy", "antigravity":
		return "~/.gemini/config/skills/credmap", nil
	case "claude", "claude-code":
		return "~/.claude/skills/credmap", nil
	case "codex":
		return "~/.codex/skills/credmap", nil
	case "cursor":
		return "~/.cursor/skills/credmap", nil
	default:
		return "", fmt.Errorf("unsupported skill client %q (supported: agy, claude, codex, cursor)", client)
	}
}

func newSkillCmd() *cobra.Command {
	var (
		installPath string
		client      string
	)
	cmd := &cobra.Command{
		Use:   "skill",
		Short: "Print or install the universal credmap Agent SKILL.md",
		RunE: func(cmd *cobra.Command, args []string) error {
			if installPath == "" && client == "" {
				fmt.Fprint(cmd.OutOrStdout(), EmbeddedSkillMarkdown)
				return nil
			}
			target := installPath
			if target == "" {
				dir, err := SkillClientDir(client)
				if err != nil {
					return err
				}
				target = dir
			}
			dest := vault.ExpandHome(target)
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
	cmd.Flags().StringVar(&client, "client", "", "Install SKILL.md to a standard agent directory: agy, claude, codex, cursor")
	return cmd
}
