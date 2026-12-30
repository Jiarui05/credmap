package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Jiarui05/credmap/internal/audit"
	"github.com/Jiarui05/credmap/internal/model"
	"github.com/Jiarui05/credmap/internal/ui"
	"github.com/Jiarui05/credmap/internal/vault"
	"github.com/spf13/cobra"
)

func newIndexCmd(rc *rootContext) *cobra.Command {
	var (
		format string
		kind   string
		scope  string
		tag    string
		query  string
	)
	cmd := &cobra.Command{
		Use:   "index",
		Short: "Browse the plaintext Skill index of credentials (zero decryption)",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			metas, err := svc.SearchMetas(query, kind, scope, tag)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			switch strings.ToLower(format) {
			case "json":
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(metas)
			case "md", "markdown":
				fmt.Fprint(out, vault.RenderAgentIndexMarkdown(metas))
				return nil
			default:
				return renderIndexRows(out, svc, metas)
			}
		},
	}
	cmd.Flags().StringVar(&format, "format", "table", "Output format: table, md, json")
	cmd.Flags().StringVar(&kind, "kind", "", "Filter by kind (env, password, file, mcp, oauth)")
	cmd.Flags().StringVar(&scope, "scope", "", "Filter by scope (personal, work, shared)")
	cmd.Flags().StringVar(&tag, "tag", "", "Filter by tag")
	cmd.Flags().StringVar(&query, "query", "", "Filter by free-text query")
	return cmd
}

func newListCmd(rc *rootContext) *cobra.Command {
	var (
		kind  string
		scope string
		tag   string
	)
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List stored credentials with color badges (zero decryption)",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			return printIndexTable(cmd.OutOrStdout(), svc, "", kind, scope, tag)
		},
	}
	cmd.Flags().StringVar(&kind, "kind", "", "Filter by kind")
	cmd.Flags().StringVar(&scope, "scope", "", "Filter by scope")
	cmd.Flags().StringVar(&tag, "tag", "", "Filter by tag")
	return cmd
}

func newSearchCmd(rc *rootContext) *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "search <query>",
		Short: "Search credential Skill metadata by keyword (zero decryption)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			metas, err := svc.SearchMetas(args[0], "", "", "")
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			switch strings.ToLower(format) {
			case "json":
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(metas)
			case "md":
				fmt.Fprint(out, vault.RenderAgentIndexMarkdown(metas))
				return nil
			default:
				return renderIndexRows(out, svc, metas)
			}
		},
	}
	cmd.Flags().StringVar(&format, "format", "table", "Output format: table, md, json")
	return cmd
}

func newInfoCmd(rc *rootContext) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "info <id>",
		Short: "Inspect Skill metadata, schema, usage hint, and boundaries for one entry (zero decryption)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			meta, err := svc.GetMeta(args[0])
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(meta)
			}
			var health *vault.HealthReport
			if meta.HasOAuthKeepAlive() && meta.KeepAlive != nil && strings.TrimSpace(meta.KeepAlive.StatusCmd) != "" {
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				rep := vault.InspectEntryHealth(ctx, svc, *meta, time.Now())
				cancel()
				health = &rep
			}
			recent, _ := svc.ReadAudit(audit.Filter{Entry: meta.ID, Limit: 4})
			fmt.Fprintln(out, ui.RenderSkillCard(*meta, health, recent, detectTermWidth(110)))
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output metadata as JSON")
	return cmd
}

func printIndexTable(w io.Writer, svc *vault.Service, query, kind, scope, tag string) error {
	metas, err := svc.SearchMetas(query, kind, scope, tag)
	if err != nil {
		return err
	}
	return renderIndexRows(w, svc, metas)
}

func renderIndexRows(w io.Writer, svc *vault.Service, metas []model.Meta) error {
	healthMap := make(map[string]*vault.HealthReport)
	for _, m := range metas {
		if m.HasOAuthKeepAlive() && m.KeepAlive != nil && strings.TrimSpace(m.KeepAlive.StatusCmd) != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			rep := vault.InspectEntryHealth(ctx, svc, m, time.Now())
			cancel()
			healthMap[m.ID] = &rep
		}
	}
	fmt.Fprintln(w, ui.RenderIndexTable(Version, svc.Status(), metas, healthMap, detectTermWidth(106)))
	return nil
}
