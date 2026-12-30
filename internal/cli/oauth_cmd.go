package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Jiarui05/credmap/internal/ui"
	"github.com/Jiarui05/credmap/internal/vault"
	"github.com/spf13/cobra"
)

func newDoctorCmd(rc *rootContext) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Inspect OAuth / sliding-session expiry health across vault entries",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			reports, err := vault.Doctor(context.Background(), svc)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(reports)
			}
			fmt.Fprintln(out, ui.RenderDoctorTable(reports, detectTermWidth(106)))
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output OAuth health reports as JSON")
	return cmd
}

func newRenewCmd(rc *rootContext) *cobra.Command {
	var (
		all    bool
		force  bool
		asJSON bool
	)
	cmd := &cobra.Command{
		Use:   "renew [entry-id]",
		Short: "Trigger sliding-window keep-alive renewal for OAuth entries (with leader-host guard & lock)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			entryID := ""
			if len(args) == 1 {
				entryID = strings.TrimSpace(args[0])
			}
			if entryID == "" {
				all = true
			}
			summary, err := vault.Renew(context.Background(), svc, vault.RenewOptions{
				EntryID: entryID,
				All:     all,
				Force:   force,
			})
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(summary)
			}
			fmt.Fprintln(out, ui.RenderRenewSummary(summary, detectTermWidth(106)))
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Renew all OAuth / keepalive entries")
	cmd.Flags().BoolVar(&force, "force", false, "Bypass leader_host check on this machine")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output renewal summary as JSON (ideal for PA routines)")
	return cmd
}
