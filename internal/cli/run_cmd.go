package cli

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/Jiarui05/credmap/internal/vault"
	"github.com/spf13/cobra"
)

func newRunCmd(rc *rootContext) *cobra.Command {
	var useEntries []string

	cmd := &cobra.Command{
		Use:   "run --use <id1,id2> -- <command> [args...]",
		Short: "Inject decrypted env vars / ephemeral 0600 files into a child command without exposing plaintext",
		Long: `Decrypts the specified entries in memory, injects them into a child process
(environment variables for env/password/mcp, ephemeral 0600 temp files for file entries),
logs a read audit record, runs the command, and wipes all temp files on exit.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			var ids []string
			for _, raw := range useEntries {
				for _, part := range strings.Split(raw, ",") {
					if t := strings.TrimSpace(part); t != "" {
						ids = append(ids, t)
					}
				}
			}
			if len(ids) == 0 {
				return errors.New("specify at least one entry with --use <id1,id2>")
			}
			if len(args) == 0 {
				return errors.New("specify the command to run after --")
			}

			svc, err := rc.openService()
			if err != nil {
				return err
			}

			code, err := vault.RunWithEntries(
				context.Background(),
				svc,
				ids,
				args,
				os.Stdin,
				cmd.OutOrStdout(),
				cmd.ErrOrStderr(),
			)
			if err != nil {
				return err
			}
			if code != 0 {
				return &ExitError{Code: code}
			}
			return nil
		},
	}

	cmd.Flags().StringArrayVarP(&useEntries, "use", "u", nil, "Credential IDs to inject (comma-separated or repeatable)")
	return cmd
}
