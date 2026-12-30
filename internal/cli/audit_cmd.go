package cli

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Jiarui05/credmap/internal/audit"
	"github.com/Jiarui05/credmap/internal/ui"
	"github.com/spf13/cobra"
)

func newAuditCmd(rc *rootContext) *cobra.Command {
	var (
		entry  string
		action string
		actor  string
		host   string
		since  string
		limit  int
		asJSON bool
	)

	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Inspect cross-host credential read & mutation audit records",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}

			var sinceTime time.Time
			if strings.TrimSpace(since) != "" {
				parsed, err := parseSince(since)
				if err != nil {
					return err
				}
				sinceTime = parsed
			}

			events, err := svc.ReadAudit(audit.Filter{
				Entry:  entry,
				Action: action,
				Actor:  actor,
				Host:   host,
				Since:  sinceTime,
				Limit:  limit,
			})
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(events)
			}

			fmt.Fprintln(out, ui.RenderAuditTable(events, detectTermWidth(108)))
			return nil
		},
	}

	cmd.Flags().StringVar(&entry, "entry", "", "Filter by credential entry ID")
	cmd.Flags().StringVar(&action, "action", "", "Filter by action (get, run, apply, inject, mcp-sync, renew, set, delete, unlock, lock, sync, reveal)")
	cmd.Flags().StringVar(&actor, "actor", "", "Filter by actor substring (e.g. agent, human)")
	cmd.Flags().StringVar(&host, "host", "", "Filter by hostname substring")
	cmd.Flags().StringVar(&since, "since", "", "Filter events since duration (24h, 7d) or date (YYYY-MM-DD / RFC3339)")
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum number of events to display")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output audit records as JSON")
	return cmd
}

func parseSince(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if strings.HasSuffix(s, "d") {
		daysStr := strings.TrimSuffix(s, "d")
		if days, err := strconv.Atoi(daysStr); err == nil && days >= 0 {
			return time.Now().Add(-time.Duration(days) * 24 * time.Hour), nil
		}
	}
	if dur, err := time.ParseDuration(s); err == nil {
		return time.Now().Add(-dur), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("invalid --since value %q (use e.g. 24h, 7d, 2026-12-30, or RFC3339)", raw)
}
