package cli

import (
	"fmt"
	"io"

	"github.com/Jiarui05/credmap/internal/syncer"
	"github.com/Jiarui05/credmap/internal/ui"
	"github.com/spf13/cobra"
)

func newSyncCmd(rc *rootContext) *cobra.Command {
	return &cobra.Command{
		Use:   "sync",
		Short: "Pull remote vault updates, regenerate INDEX.md, and push local changes & audit logs",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			res, err := svc.Sync()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if res.Remote == "" {
				fmt.Fprintln(out, ui.SuccessStyle.Render("✓ Local INDEX.md refreshed")+" "+ui.MutedStyle.Render("(no git remote configured yet)"))
				return nil
			}
			fmt.Fprintln(out, ui.SuccessStyle.Render("✓ Synced with ")+res.Remote)
			printSyncNote(out, res)
			return nil
		},
	}
}

func printSyncNote(w io.Writer, res syncer.SyncResult) {
	if res.Warning != "" {
		fmt.Fprintln(w, "  "+ui.WarnStyle.Render("⚠ "+res.Warning))
		return
	}
	if res.Pushed {
		fmt.Fprintln(w, "  "+ui.MutedStyle.Render("auto-synced to "+res.Remote))
	} else if res.Committed {
		fmt.Fprintln(w, "  "+ui.MutedStyle.Render("committed locally (no remote push configured)"))
	}
}
