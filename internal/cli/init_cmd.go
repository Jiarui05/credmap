package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Jiarui05/credmap/internal/ui"
	"github.com/Jiarui05/credmap/internal/vault"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func newInitCmd(rc *rootContext) *cobra.Command {
	var (
		repo           string
		passphraseEnv  string
		passphraseIn   bool
		noAutoSync     bool
	)

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize a new encrypted credmap vault and unlock this machine once",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}

			passphrase, err := readPassphrase(passphraseEnv, passphraseIn, true)
			if err != nil {
				return err
			}

			res, err := svc.Init(vault.InitOptions{
				Passphrase: passphrase,
				Repo:       repo,
				AutoSync:   !noAutoSync,
			})
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			fmt.Fprintln(out, ui.SuccessStyle.Render("✓ Initialized encrypted credmap vault"))
			fmt.Fprintln(out, "  "+ui.KeyStyle.Render("Vault:     ")+res.VaultDir)
			fmt.Fprintln(out, "  "+ui.KeyStyle.Render("Recipient: ")+ui.CodeStyle.Render(res.Recipient))
			fmt.Fprintln(out, "  "+ui.KeyStyle.Render("Local Key: ")+res.KeyPath+" "+ui.MutedStyle.Render("(chmod 0600, unlocked once)"))
			if res.Sync.Remote != "" {
				syncMsg := "linked to " + res.Sync.Remote
				if res.Sync.Pushed {
					syncMsg += " (pushed)"
				} else if res.Sync.Warning != "" {
					syncMsg += " (" + res.Sync.Warning + ")"
				}
				fmt.Fprintln(out, "  "+ui.KeyStyle.Render("Git Sync:  ")+syncMsg)
			} else {
				fmt.Fprintln(out, "  "+ui.MutedStyle.Render("Tip: bind a private GitHub vault repo later with `git -C "+res.VaultDir+" remote add origin <url>` and `credmap sync`."))
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&repo, "repo", "", "Optional private GitHub repo (owner/repo or URL) for auto-sync")
	cmd.Flags().StringVar(&passphraseEnv, "passphrase-env", "", "Read master passphrase from an environment variable")
	cmd.Flags().BoolVar(&passphraseIn, "passphrase-stdin", false, "Read master passphrase from stdin")
	cmd.Flags().BoolVar(&noAutoSync, "no-auto-sync", false, "Disable automatic git push on entry changes")
	return cmd
}

func newCloneCmd(rc *rootContext) *cobra.Command {
	var (
		unlockNow     bool
		passphraseEnv string
		passphraseIn  bool
	)

	cmd := &cobra.Command{
		Use:   "clone <owner/repo|git-url>",
		Short: "Clone an existing private credmap vault via gh/git",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			if err := svc.Clone(args[0]); err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			fmt.Fprintln(out, ui.SuccessStyle.Render("✓ Cloned credmap vault to ")+svc.Paths.VaultDir)

			if unlockNow {
				passphrase, err := readPassphrase(passphraseEnv, passphraseIn, false)
				if err != nil {
					return err
				}
				if err := svc.Unlock(passphrase); err != nil {
					return err
				}
				fmt.Fprintln(out, ui.SuccessStyle.Render("✓ Unlocked once on this machine")+" "+ui.MutedStyle.Render("("+svc.KeyStore.Location()+")"))
				return nil
			}
			fmt.Fprintln(out, "  Next step: run "+ui.KeyStyle.Render("credmap unlock")+" once with your master passphrase.")
			return nil
		},
	}

	cmd.Flags().BoolVar(&unlockNow, "unlock", false, "Prompt and unlock immediately after cloning")
	cmd.Flags().StringVar(&passphraseEnv, "passphrase-env", "", "Read master passphrase from an environment variable (with --unlock)")
	cmd.Flags().BoolVar(&passphraseIn, "passphrase-stdin", false, "Read master passphrase from stdin (with --unlock)")
	return cmd
}

func newUnlockCmd(rc *rootContext) *cobra.Command {
	var (
		passphraseEnv string
		passphraseIn  bool
	)

	cmd := &cobra.Command{
		Use:   "unlock",
		Short: "Unlock the vault once on this machine with your master passphrase",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			passphrase, err := readPassphrase(passphraseEnv, passphraseIn, false)
			if err != nil {
				return err
			}
			if err := svc.Unlock(passphrase); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), ui.SuccessStyle.Render("✓ Vault unlocked on this machine"))
			fmt.Fprintln(cmd.OutOrStdout(), "  "+ui.MutedStyle.Render("Key stored at "+svc.KeyStore.Location()+" (chmod 0600). Subsequent reads/injections need no passphrase."))
			return nil
		},
	}

	cmd.Flags().StringVar(&passphraseEnv, "passphrase-env", "", "Read master passphrase from an environment variable")
	cmd.Flags().BoolVar(&passphraseIn, "passphrase-stdin", false, "Read master passphrase from stdin")
	return cmd
}

func newLockCmd(rc *rootContext) *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Wipe and remove the local unlocked key from this machine",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			if err := svc.Lock(); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), ui.WarnStyle.Render("✓ Vault locked")+" "+ui.MutedStyle.Render("(local unwrapped key securely wiped)"))
			return nil
		},
	}
}

func newStatusCmd(rc *rootContext) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show vault status, lock state, sync remote, and entry count",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			st := svc.Status()
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(st)
			}

			out := cmd.OutOrStdout()
			fmt.Fprintln(out, ui.Banner(Version, st.Unlocked, st.EntryCount, st.Remote))
			fmt.Fprintln(out)
			fmt.Fprintln(out, "  "+ui.KeyStyle.Render("Initialized: ")+fmt.Sprintf("%v", st.Initialized))
			fmt.Fprintln(out, "  "+ui.KeyStyle.Render("Unlocked:    ")+fmt.Sprintf("%v", st.Unlocked))
			fmt.Fprintln(out, "  "+ui.KeyStyle.Render("Vault Dir:   ")+st.VaultDir)
			fmt.Fprintln(out, "  "+ui.KeyStyle.Render("Local Key:   ")+st.KeyPath)
			if st.Recipient != "" {
				fmt.Fprintln(out, "  "+ui.KeyStyle.Render("Recipient:   ")+ui.CodeStyle.Render(st.Recipient))
			}
			if st.Remote != "" {
				fmt.Fprintln(out, "  "+ui.KeyStyle.Render("Remote:      ")+st.Remote)
			}
			fmt.Fprintln(out, "  "+ui.KeyStyle.Render("Auto Sync:   ")+fmt.Sprintf("%v", st.AutoSync))
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output status as JSON")
	return cmd
}

func readPassphrase(envVar string, fromStdin bool, confirm bool) (string, error) {
	if strings.TrimSpace(envVar) != "" {
		val := os.Getenv(envVar)
		if val == "" {
			return "", fmt.Errorf("environment variable %s is empty", envVar)
		}
		return val, nil
	}
	if fromStdin {
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", err
		}
		pass := strings.TrimRight(string(raw), "\r\n")
		if pass == "" {
			return "", errors.New("empty passphrase on stdin")
		}
		return pass, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		r := bufio.NewReader(os.Stdin)
		line, err := r.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		pass := strings.TrimRight(line, "\r\n")
		if pass == "" {
			return "", errors.New("non-interactive stdin: provide --passphrase-env or --passphrase-stdin")
		}
		return pass, nil
	}

	fmt.Fprint(os.Stderr, ui.KeyStyle.Render("Master passphrase: "))
	b1, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	p1 := string(b1)
	if strings.TrimSpace(p1) == "" {
		return "", errors.New("passphrase cannot be empty")
	}
	if confirm {
		fmt.Fprint(os.Stderr, ui.KeyStyle.Render("Confirm passphrase: "))
		b2, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		if p1 != string(b2) {
			return "", errors.New("passphrases do not match")
		}
	}
	return p1, nil
}
