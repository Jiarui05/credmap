package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Jiarui05/credmap/internal/i18n"
	"github.com/Jiarui05/credmap/internal/ui"
	"github.com/Jiarui05/credmap/internal/vault"
	"github.com/spf13/cobra"
)

func newMCPCmd(rc *rootContext) *cobra.Command {
	mcpCmd := &cobra.Command{
		Use:   "mcp",
		Short: "Sync encrypted MCP entries into agy / Claude Code / Cursor configs",
	}

	var (
		client     string
		configPath string
		entries    []string
		credmapBin string
		dryRun     bool
		asJSON     bool
	)

	syncCmd := &cobra.Command{
		Use:   "sync",
		Short: "Merge vault MCP entries into client config (zero-plaintext stdio wrapper + 0600 HTTP merge)",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			var ids []string
			for _, raw := range entries {
				for _, p := range strings.Split(raw, ",") {
					if t := strings.TrimSpace(p); t != "" {
						ids = append(ids, t)
					}
				}
			}
			res, err := vault.SyncMCP(svc, vault.MCPSyncOptions{
				Client:     vault.MCPClient(client),
				ConfigPath: configPath,
				EntryIDs:   ids,
				CredmapBin: credmapBin,
				DryRun:     dryRun,
			})
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}
			fmt.Fprintln(out, ui.RenderMCPSyncResult(res, detectTermWidth(96)))
			return nil
		},
	}

	syncCmd.Flags().StringVar(&client, "client", "agy", "Target MCP client: agy, claude, cursor")
	syncCmd.Flags().StringVar(&configPath, "path", "", "Override target MCP JSON config file path")
	syncCmd.Flags().StringArrayVar(&entries, "entry", nil, "Sync only specific MCP entry IDs (repeatable or comma-separated)")
	syncCmd.Flags().StringVar(&credmapBin, "credmap-bin", "", "Override credmap binary path used in stdio wrapper commands")
	syncCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview changes without writing target config file")
	syncCmd.Flags().BoolVar(&asJSON, "json", false, "Output sync summary as JSON")

	mcpCmd.AddCommand(syncCmd)
	return mcpCmd
}

func newInjectCmd(rc *rootContext) *cobra.Command {
	var (
		inputPath  string
		outputPath string
	)

	cmd := &cobra.Command{
		Use:   "inject -i <template> [-o <output>]",
		Short: "Render {{ credmap \"<id>\" \"<key>\" }} placeholders in any YAML/JSON/ENV template (audited)",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			var tmpl []byte
			if strings.TrimSpace(inputPath) == "" || inputPath == "-" {
				tmpl, err = io.ReadAll(os.Stdin)
				if err != nil {
					return err
				}
			} else {
				tmpl, err = os.ReadFile(vault.ExpandHome(inputPath))
				if err != nil {
					return fmt.Errorf("read template %s: %w", inputPath, err)
				}
			}
			if len(tmpl) == 0 {
				return errors.New("empty template input")
			}

			res, err := vault.InjectTemplate(svc, tmpl, outputPath)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if res.OutputPath != "" {
				fmt.Fprintln(out, ui.SuccessStyle.Render("✓ "+i18n.T("已注入渲染模板至 ", "Rendered template to "))+res.OutputPath+" "+ui.MutedStyle.Render(fmt.Sprintf("(0600, %d %s)", res.Substituted, i18n.T("处替换", "substitutions"))))
				return nil
			}
			_, err = out.Write(res.Rendered)
			return err
		},
	}

	cmd.Flags().StringVarP(&inputPath, "in", "i", "", "Template input path (or '-' for stdin)")
	cmd.Flags().StringVarP(&outputPath, "out", "o", "", "Output path written with 0600 permissions (stdout if omitted)")
	return cmd
}
