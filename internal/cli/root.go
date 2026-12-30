package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/Jiarui05/credmap/internal/i18n"
	"github.com/Jiarui05/credmap/internal/ui"
	"github.com/Jiarui05/credmap/internal/vault"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// Version is overridden at build time via -ldflags.
var Version = "v0.2.0"

// ExitError allows commands (notably `credmap run`) to propagate exact child exit codes.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

type rootContext struct {
	vaultDir string
	lang     string
	theme    string
}

// NewRootCmd constructs the credmap Cobra command tree.
func NewRootCmd() *cobra.Command {
	rc := &rootContext{}

	root := &cobra.Command{
		Use:           "credmap",
		Short:         "Zero-knowledge, colorful, agent-friendly credential vault synced via GitHub",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			ui.InitColorProfile()
			_, cfg, _ := vault.ResolvePaths(rc.vaultDir)
			i18n.Set(i18n.Resolve(rc.lang, cfg.Lang))
			ui.SetTheme(ui.ResolveTheme(rc.theme, cfg.Theme))
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			st := svc.Status()
			if !st.Initialized {
				fmt.Fprintln(cmd.OutOrStdout(), ui.HeaderBar(Version, false, 0, "", "", detectTermWidth(96)))
				fmt.Fprintln(cmd.OutOrStdout())
				fmt.Fprintln(cmd.OutOrStdout(), ui.SubtitleStyle.Render(i18n.T("尚未初始化 Vault：", "No vault initialized yet at ")+st.VaultDir))
				fmt.Fprintln(cmd.OutOrStdout(), "  "+i18n.T("运行 ", "Run ")+ui.KeyStyle.Render("credmap init")+i18n.T(" 创建新库，或 ", " to create a new vault, or ")+ui.KeyStyle.Render("credmap clone <owner/repo>")+i18n.T(" 拉取已有私库。", " to connect an existing one."))
				return nil
			}
			if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
				return printIndexTable(cmd.OutOrStdout(), svc, "", "", "", "")
			}
			return launchTUILoop(svc)
		},
	}

	root.PersistentFlags().StringVar(&rc.vaultDir, "vault", "", "Override vault directory path (or set CREDMAP_VAULT_DIR)")
	root.PersistentFlags().StringVar(&rc.lang, "lang", "", "UI language: zh or en (or set CREDMAP_LANG)")
	root.PersistentFlags().StringVar(&rc.theme, "theme", "", "Color theme: bubblegum (default), mocha, cyberpunk, gruvbox, swiss, flexoki (or set CREDMAP_THEME)")

	root.AddCommand(
		newVersionCmd(),
		newTUICmd(rc),
		newInitCmd(rc),
		newCloneCmd(rc),
		newUnlockCmd(rc),
		newLockCmd(rc),
		newStatusCmd(rc),
		newAddCmd(rc),
		newSetCmd(rc),
		newGetCmd(rc),
		newRmCmd(rc),
		newApplyCmd(rc),
		newMCPCmd(rc),
		newInjectCmd(rc),
		newDoctorCmd(rc),
		newRenewCmd(rc),
		newIndexCmd(rc),
		newListCmd(rc),
		newInfoCmd(rc),
		newSearchCmd(rc),
		newRunCmd(rc),
		newSyncCmd(rc),
		newAuditCmd(rc),
		newSkillCmd(),
	)

	return root
}

func (rc *rootContext) openService() (*vault.Service, error) {
	return vault.Open(rc.vaultDir)
}

func detectTermWidth(fallback int) int {
	if w, _, err := term.GetSize(int(os.Stdout.Fd())); err == nil && w >= 60 {
		if w > 128 {
			return 128
		}
		return w - 2
	}
	return fallback
}

func launchTUILoop(svc *vault.Service) error {
	for {
		action, err := ui.RunTUI(svc, Version)
		if err != nil {
			return err
		}
		if action == ui.ActionAdd {
			if err := runInteractiveAddForm(svc); err != nil {
				if errors.Is(err, errFormCancelled) {
					continue
				}
				return err
			}
			continue
		}
		return nil
	}
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print credmap version and crypto primitives",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "credmap %s (age X25519 + ChaCha20-Poly1305 | Argon2id + XChaCha20-Poly1305)\n", Version)
		},
	}
}

func newTUICmd(rc *rootContext) *cobra.Command {
	var (
		snapshot  bool
		snapW     int
		snapH     int
		selectIdx int
	)
	cmd := &cobra.Command{
		Use:   "tui",
		Short: "Launch the interactive colorful Bubble Tea TUI",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			if !svc.Status().Initialized {
				return errors.New("vault not initialized; run `credmap init` or `credmap clone <owner/repo>` first")
			}
			if snapshot {
				fmt.Fprintln(cmd.OutOrStdout(), ui.RenderTUISnapshot(svc, Version, snapW, snapH, selectIdx))
				return nil
			}
			return launchTUILoop(svc)
		},
	}
	cmd.Flags().BoolVar(&snapshot, "snapshot", false, "Render one full TUI frame to stdout and exit")
	cmd.Flags().IntVar(&snapW, "width", 118, "Snapshot frame width")
	cmd.Flags().IntVar(&snapH, "height", 30, "Snapshot frame height")
	cmd.Flags().IntVar(&selectIdx, "select", 0, "Selected entry index for snapshot")
	_ = cmd.Flags().MarkHidden("snapshot")
	_ = cmd.Flags().MarkHidden("width")
	_ = cmd.Flags().MarkHidden("height")
	_ = cmd.Flags().MarkHidden("select")
	return cmd
}
