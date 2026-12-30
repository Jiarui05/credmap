package cli

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Jiarui05/credmap/internal/i18n"
	"github.com/Jiarui05/credmap/internal/model"
	"github.com/Jiarui05/credmap/internal/ui"
	"github.com/Jiarui05/credmap/internal/vault"
	"github.com/charmbracelet/huh"
	"github.com/spf13/cobra"
)

var errFormCancelled = errors.New("cancelled by user")

func newAddCmd(rc *rootContext) *cobra.Command {
	return &cobra.Command{
		Use:   "add",
		Short: "Interactively add a credential using a colorful Charmbracelet form",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			if !svc.Status().Unlocked {
				return errors.New(i18n.T("Vault 已锁定，请先运行一次 `credmap unlock`", "vault is locked; run `credmap unlock` once first"))
			}
			err = runInteractiveAddForm(svc)
			if errors.Is(err, errFormCancelled) {
				fmt.Fprintln(cmd.OutOrStdout(), ui.MutedStyle.Render(i18n.T("已取消。", "Cancelled.")))
				return nil
			}
			return err
		},
	}
}

func runInteractiveAddForm(svc *vault.Service) error {
	var (
		kindStr     = string(model.KindEnv)
		scopeStr    = string(model.ScopePersonal)
		id          string
		name        string
		summary     string
		description string
		tagsCSV     string
		warning     string
		usageHint   string
	)

	metaForm := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title(i18n.T("凭证类型", "Credential Kind")).
				Description(i18n.T("选择要加密保存的凭证或配置类型", "What kind of secret or configuration are you storing?")).
				Options(
					huh.NewOption(i18n.T("ENV   — API Key / 环境变量 (.env)", "ENV   — API keys / environment variables (.env)"), string(model.KindEnv)),
					huh.NewOption(i18n.T("FILE  — YAML / JSON / TOML / CLI 认证文件", "FILE  — YAML / JSON / TOML / CLI auth config file"), string(model.KindFile)),
					huh.NewOption(i18n.T("MCP   — MCP 服务配置（含认证头 / 环境变量）", "MCP   — MCP server config with auth headers / env"), string(model.KindMCP)),
					huh.NewOption(i18n.T("OAUTH — 滑动窗口 OAuth 会话（支持过期体检与自动保活）", "OAUTH — Sliding OAuth session (expiry doctor & keep-alive)"), string(model.KindOAuth)),
					huh.NewOption(i18n.T("PASS  — 账号 / 密码 / 登录地址", "PASS  — Login / username / password / URL"), string(model.KindPassword)),
				).
				Value(&kindStr),
			huh.NewSelect[string]().
				Title(i18n.T("归属范围", "Ownership Scope")).
				Options(
					huh.NewOption(i18n.T("个人 (personal)", "personal"), string(model.ScopePersonal)),
					huh.NewOption(i18n.T("工作 (work)", "work"), string(model.ScopeWork)),
					huh.NewOption(i18n.T("共享 (shared)", "shared"), string(model.ScopeShared)),
				).
				Value(&scopeStr),
		),
		huh.NewGroup(
			huh.NewInput().
				Title(i18n.T("条目 ID (slug)", "Entry ID (slug)")).
				Placeholder("e.g. monid, tavily, brain-mcp, lark-oauth").
				Value(&id).
				Validate(func(s string) error {
					return model.ValidateID(model.NormalizeID(s))
				}),
			huh.NewInput().
				Title(i18n.T("显示名称", "Display Name")).
				Placeholder("e.g. Monid API").
				Value(&name),
			huh.NewInput().
				Title(i18n.T("一句话用途说明（必填 — 供人机索引读取）", "Skill Summary (required — read by AI & humans)")).
				Placeholder(i18n.T("例如：跨平台社交内容抓取 API Key", "e.g. Monid cross-platform scraper API key")).
				Value(&summary).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" {
						return errors.New("summary is required")
					}
					if model.LooksLikeSecret(s) {
						return errors.New("do not put raw secrets in summary")
					}
					return nil
				}),
			huh.NewText().
				Title(i18n.T("详细说明（可选）", "Skill Description (optional)")).
				Placeholder(i18n.T("账号归属、额度说明、使用场景...", "Account ownership, quotas, when to use...")).
				Value(&description),
			huh.NewInput().
				Title(i18n.T("标签（逗号分隔，可选）", "Tags (comma-separated, optional)")).
				Placeholder("api, search, oauth").
				Value(&tagsCSV),
			huh.NewInput().
				Title(i18n.T("安全红线提示（可选）", "Safety Warning (optional)")).
				Placeholder(i18n.T("例如：仅限个人使用，严禁混入公司仓库", "e.g. Personal account only — never use in company repos")).
				Value(&warning),
			huh.NewInput().
				Title(i18n.T("快捷用法提示（留空自动生成）", "Usage Hint (optional, auto-filled if blank)")).
				Placeholder("credmap run --use monid -- python fetch.py").
				Value(&usageHint),
		),
	).WithTheme(huh.ThemeCharm())

	if err := metaForm.Run(); err != nil {
		if errors.Is(err, huh.ErrUserAborted) {
			return errFormCancelled
		}
		return err
	}

	kind := model.Kind(kindStr)
	meta := model.Meta{
		ID:          model.NormalizeID(id),
		Name:        strings.TrimSpace(name),
		Kind:        kind,
		Scope:       model.Scope(scopeStr),
		Summary:     strings.TrimSpace(summary),
		Description: strings.TrimSpace(description),
		Tags:        splitCSV(tagsCSV),
		UsageHint:   strings.TrimSpace(usageHint),
	}
	if strings.TrimSpace(warning) != "" {
		meta.Warnings = []string{strings.TrimSpace(warning)}
	}

	payload := model.Payload{Version: 1, Kind: kind}

	switch kind {
	case model.KindEnv:
		var envBlock string
		f := huh.NewForm(
			huh.NewGroup(
				huh.NewText().
					Title(i18n.T("环境变量（每行 KEY=VALUE）", "Environment Variables (KEY=VALUE per line)")).
					Placeholder("MONID_API_KEY=...\nMONID_BASE_URL=https://api.monid.ai").
					Value(&envBlock).
					Validate(func(s string) error {
						m, err := parseEnvLines(s)
						if err != nil {
							return err
						}
						if len(m) == 0 {
							return errors.New("enter at least one KEY=VALUE pair")
						}
						return nil
					}),
			),
		).WithTheme(huh.ThemeCharm())
		if err := f.Run(); err != nil {
			if errors.Is(err, huh.ErrUserAborted) {
				return errFormCancelled
			}
			return err
		}
		envMap, err := parseEnvLines(envBlock)
		if err != nil {
			return err
		}
		payload.Env = envMap

	case model.KindPassword:
		f := huh.NewForm(
			huh.NewGroup(
				huh.NewInput().Title(i18n.T("用户名 / 邮箱", "Username / Email")).Value(&payload.Username),
				huh.NewInput().Title(i18n.T("密码", "Password")).EchoMode(huh.EchoModePassword).Value(&payload.Password),
				huh.NewInput().Title(i18n.T("登录网址（可选）", "URL (optional)")).Value(&payload.URL),
				huh.NewInput().Title(i18n.T("TOTP 密钥（可选）", "TOTP Secret (optional)")).EchoMode(huh.EchoModePassword).Value(&payload.TOTP),
				huh.NewText().Title(i18n.T("加密备注（可选）", "Private Notes (optional)")).Value(&payload.Notes),
			),
		).WithTheme(huh.ThemeCharm())
		if err := f.Run(); err != nil {
			if errors.Is(err, huh.ErrUserAborted) {
				return errFormCancelled
			}
			return err
		}

	case model.KindFile:
		var sourcePath string
		payload.FileFormat = "yaml"
		payload.FileMode = "0600"
		f := huh.NewForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title(i18n.T("文件格式", "File Format")).
					Options(
						huh.NewOption("yaml", "yaml"),
						huh.NewOption("json", "json"),
						huh.NewOption("toml", "toml"),
						huh.NewOption("env", "env"),
						huh.NewOption("raw", "raw"),
					).
					Value(&payload.FileFormat),
				huh.NewInput().
					Title(i18n.T("从本地文件读取（留空则在下方粘贴）", "Load from local file path (leave blank to paste below)")).
					Placeholder("/path/to/config.yaml").
					Value(&sourcePath),
				huh.NewText().
					Title(i18n.T("文件内容（本地路径为空时使用）", "File Content (used if local path is blank)")).
					Value(&payload.FileContent),
				huh.NewInput().
					Title(i18n.T("默认落盘路径（供 `credmap apply --all` 使用）", "Default Target Path for `credmap apply --all`")).
					Placeholder("~/.config/app/config.yaml").
					Value(&payload.TargetPath),
				huh.NewInput().
					Title(i18n.T("临时文件路径环境变量名（可选）", "Run Env Var Name (optional)")).
					Value(&meta.FileEnvVar),
			),
		).WithTheme(huh.ThemeCharm())
		if err := f.Run(); err != nil {
			if errors.Is(err, huh.ErrUserAborted) {
				return errFormCancelled
			}
			return err
		}
		if strings.TrimSpace(sourcePath) != "" {
			raw, err := os.ReadFile(vault.ExpandHome(sourcePath))
			if err != nil {
				return fmt.Errorf("read %s: %w", sourcePath, err)
			}
			if utf8.Valid(raw) {
				payload.FileContent = string(raw)
				payload.FileEncoding = "utf8"
			} else {
				payload.FileContent = base64.StdEncoding.EncodeToString(raw)
				payload.FileEncoding = "base64"
			}
		}

	case model.KindMCP:
		var (
			transport   = "http"
			mcpURL      string
			mcpCmd      string
			mcpArgsLine string
			headersText string
			envText     string
		)
		f := huh.NewForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title(i18n.T("MCP 传输类型", "MCP Transport")).
					Options(
						huh.NewOption("http", "http"),
						huh.NewOption("sse", "sse"),
						huh.NewOption("stdio", "stdio"),
					).
					Value(&transport),
				huh.NewInput().Title(i18n.T("MCP 地址 (http/sse)", "MCP URL (for http/sse)")).Value(&mcpURL),
				huh.NewInput().Title(i18n.T("启动命令 (stdio)", "Command (for stdio)")).Value(&mcpCmd),
				huh.NewInput().Title(i18n.T("启动参数（空格分隔，stdio）", "Args (space-separated, for stdio)")).Value(&mcpArgsLine),
				huh.NewText().Title(i18n.T("请求头（每行 KEY=VALUE，可选）", "Headers (KEY=VALUE per line, optional)")).Placeholder("Authorization=Bearer ...").Value(&headersText),
				huh.NewText().Title(i18n.T("环境变量（每行 KEY=VALUE，可选）", "Env Vars (KEY=VALUE per line, optional)")).Value(&envText),
			),
		).WithTheme(huh.ThemeCharm())
		if err := f.Run(); err != nil {
			if errors.Is(err, huh.ErrUserAborted) {
				return errFormCancelled
			}
			return err
		}
		headers, err := parseEnvLines(headersText)
		if err != nil {
			return err
		}
		envMap, err := parseEnvLines(envText)
		if err != nil {
			return err
		}
		payload.MCP = &model.MCPPayload{
			Transport: transport,
			URL:       strings.TrimSpace(mcpURL),
			Command:   strings.TrimSpace(mcpCmd),
			Args:      strings.Fields(mcpArgsLine),
			Headers:   headers,
			Env:       envMap,
		}

	case model.KindOAuth:
		ka := &model.KeepAlive{WarnBefore: "48h"}
		f := huh.NewForm(
			huh.NewGroup(
				huh.NewInput().
					Title(i18n.T("状态检查命令（输出 JSON，可选）", "Status Command (outputs JSON, optional)")).
					Placeholder("lark-cli auth status").
					Value(&ka.StatusCmd),
				huh.NewInput().
					Title(i18n.T("过期时间 JSON 路径（可选，留空自动识别）", "Expiry JSON Path (optional, auto-detected if blank)")).
					Placeholder("identities.user.refreshExpiresAt").
					Value(&ka.ExpiryJSONPath),
				huh.NewInput().
					Title(i18n.T("滑动保活 Ping 命令（可选）", "Sliding Keep-Alive Ping Command (optional)")).
					Placeholder("lark-cli contact +get-user --as user").
					Value(&ka.PingCmd),
				huh.NewInput().
					Title(i18n.T("临期告警阈值（如 48h / 3d）", "Warning Threshold (e.g. 48h / 3d)")).
					Value(&ka.WarnBefore),
				huh.NewInput().
					Title(i18n.T("保活主节点主机名（防多机互踢，可选）", "Leader Hostname (prevents multi-host races, optional)")).
					Placeholder("prod-vps").
					Value(&ka.LeaderHost),
			),
		).WithTheme(huh.ThemeCharm())
		if err := f.Run(); err != nil {
			if errors.Is(err, huh.ErrUserAborted) {
				return errFormCancelled
			}
			return err
		}
		meta.KeepAlive = ka
	}

	res, err := svc.SetEntry(meta, payload)
	if err != nil {
		return err
	}
	fmt.Println(ui.SuccessStyle.Render("✓ "+i18n.T("已加密保存凭证 ", "Saved encrypted entry ")) + ui.KeyStyle.Render(meta.ID) + " " + ui.KindBadge(meta.Kind))
	printSyncNote(os.Stdout, res)
	return nil
}

func newSetCmd(rc *rootContext) *cobra.Command {
	var (
		kindStr              string
		name                 string
		scopeStr             string
		summary              string
		description          string
		tagsCSV              string
		usageHint            string
		warnings             []string
		envPairs             []string
		envFile              string
		username             string
		password             string
		passwordStdin        bool
		urlStr               string
		totp                 string
		notes                string
		extraPairs           []string
		fileFrom             string
		fileStdin            bool
		fileFormat           string
		targetPath           string
		fileMode             string
		fileEnvVar           string
		mcpTransport         string
		mcpURL               string
		mcpCommand           string
		mcpArgs              []string
		mcpHeaders           []string
		statusCmd            string
		expiryJSONPath       string
		accessExpiryJSONPath string
		pingCmd              string
		warnBefore           string
		leaderHost           string
		autoParsePayload     bool
	)

	cmd := &cobra.Command{
		Use:   "set <id>",
		Short: "Create or update an encrypted credential non-interactively",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			id := model.NormalizeID(args[0])
			kind := model.Kind(strings.ToLower(strings.TrimSpace(kindStr)))
			if err := model.ValidateKind(kind); err != nil {
				return err
			}

			meta := model.Meta{
				ID:          id,
				Name:        strings.TrimSpace(name),
				Kind:        kind,
				Scope:       model.Scope(strings.ToLower(strings.TrimSpace(scopeStr))),
				Summary:     strings.TrimSpace(summary),
				Description: strings.TrimSpace(description),
				Tags:        splitCSV(tagsCSV),
				UsageHint:   strings.TrimSpace(usageHint),
				Warnings:    warnings,
				FileEnvVar:  strings.TrimSpace(fileEnvVar),
			}

			hasKeepAlive := kind == model.KindOAuth || statusCmd != "" || expiryJSONPath != "" || pingCmd != "" || leaderHost != "" || warnBefore != "" || autoParsePayload
			if hasKeepAlive {
				wb := strings.TrimSpace(warnBefore)
				if wb == "" {
					wb = "48h"
				}
				meta.KeepAlive = &model.KeepAlive{
					StatusCmd:            strings.TrimSpace(statusCmd),
					ExpiryJSONPath:       strings.TrimSpace(expiryJSONPath),
					AccessExpiryJSONPath: strings.TrimSpace(accessExpiryJSONPath),
					PingCmd:              strings.TrimSpace(pingCmd),
					WarnBefore:           wb,
					LeaderHost:           strings.TrimSpace(leaderHost),
					AutoParsePayload:     autoParsePayload,
				}
			}

			payload := model.Payload{Version: 1, Kind: kind}

			switch kind {
			case model.KindEnv:
				envMap, err := collectEnvMap(envFile, envPairs)
				if err != nil {
					return err
				}
				if len(envMap) == 0 {
					return errors.New("env entry requires at least one --env KEY=VALUE or --env-file")
				}
				payload.Env = envMap

			case model.KindPassword:
				if passwordStdin {
					raw, err := io.ReadAll(os.Stdin)
					if err != nil {
						return err
					}
					password = strings.TrimRight(string(raw), "\r\n")
				}
				extra := make(map[string]string)
				for _, pair := range extraPairs {
					k, v, ok := strings.Cut(pair, "=")
					if !ok || strings.TrimSpace(k) == "" {
						return fmt.Errorf("invalid --extra %q: expected KEY=VALUE", pair)
					}
					extra[strings.TrimSpace(k)] = v
				}
				payload.Username = username
				payload.Password = password
				payload.URL = urlStr
				payload.TOTP = totp
				payload.Notes = notes
				if len(extra) > 0 {
					payload.Extra = extra
				}

			case model.KindFile:
				var raw []byte
				if fileStdin {
					raw, err = io.ReadAll(os.Stdin)
					if err != nil {
						return err
					}
				} else if fileFrom != "" {
					raw, err = os.ReadFile(vault.ExpandHome(fileFrom))
					if err != nil {
						return fmt.Errorf("read %s: %w", fileFrom, err)
					}
				} else {
					return errors.New("file entry requires --file-from <path> or --file-stdin")
				}
				assignFileBytes(&payload, raw, fileFormat, targetPath, fileMode)

			case model.KindMCP:
				headers := make(map[string]string)
				for _, pair := range mcpHeaders {
					k, v, ok := strings.Cut(pair, "=")
					if !ok || strings.TrimSpace(k) == "" {
						return fmt.Errorf("invalid --mcp-header %q: expected KEY=VALUE", pair)
					}
					headers[strings.TrimSpace(k)] = v
				}
				envMap, err := collectEnvMap(envFile, envPairs)
				if err != nil {
					return err
				}
				payload.MCP = &model.MCPPayload{
					Transport: mcpTransport,
					URL:       mcpURL,
					Command:   mcpCommand,
					Args:      mcpArgs,
					Headers:   headers,
					Env:       envMap,
				}

			case model.KindOAuth:
				// OAuth entries may carry an optional env map, an optional token JSON/file, or neither (CLI-managed local auth).
				envMap, err := collectEnvMap(envFile, envPairs)
				if err != nil {
					return err
				}
				if len(envMap) > 0 {
					payload.Env = envMap
				}
				if fileStdin {
					raw, err := io.ReadAll(os.Stdin)
					if err != nil {
						return err
					}
					assignFileBytes(&payload, raw, fileFormat, targetPath, fileMode)
				} else if fileFrom != "" {
					raw, err := os.ReadFile(vault.ExpandHome(fileFrom))
					if err != nil {
						return fmt.Errorf("read %s: %w", fileFrom, err)
					}
					assignFileBytes(&payload, raw, fileFormat, targetPath, fileMode)
				}
				payload.Notes = notes
			}

			res, err := svc.SetEntry(meta, payload)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintln(out, ui.SuccessStyle.Render("✓ "+i18n.T("已加密保存凭证 ", "Saved encrypted entry "))+ui.KeyStyle.Render(meta.ID)+" "+ui.KindBadge(meta.Kind))
			printSyncNote(out, res)
			return nil
		},
	}

	cmd.Flags().StringVar(&kindStr, "kind", "env", "Entry kind: env, password, file, mcp, oauth")
	cmd.Flags().StringVar(&name, "name", "", "Human display name")
	cmd.Flags().StringVar(&scopeStr, "scope", "personal", "Scope: personal, work, shared")
	cmd.Flags().StringVar(&summary, "summary", "", "Required one-line Skill description of what this credential is for")
	cmd.Flags().StringVar(&description, "description", "", "Detailed Skill context (account, quotas, notes)")
	cmd.Flags().StringVar(&tagsCSV, "tags", "", "Comma-separated tags")
	cmd.Flags().StringVar(&usageHint, "usage", "", "Usage hint for agents & humans")
	cmd.Flags().StringArrayVar(&warnings, "warning", nil, "Safety boundary warning (repeatable)")
	cmd.Flags().StringArrayVar(&envPairs, "env", nil, "Environment variable KEY=VALUE (repeatable)")
	cmd.Flags().StringVar(&envFile, "env-file", "", "Load KEY=VALUE pairs from a .env file")
	cmd.Flags().StringVar(&username, "username", "", "Username/email (kind=password)")
	cmd.Flags().StringVar(&password, "password", "", "Password value (kind=password)")
	cmd.Flags().BoolVar(&passwordStdin, "password-stdin", false, "Read password from stdin")
	cmd.Flags().StringVar(&urlStr, "url", "", "Login URL (kind=password)")
	cmd.Flags().StringVar(&totp, "totp", "", "TOTP secret (kind=password)")
	cmd.Flags().StringVar(&notes, "notes", "", "Encrypted notes")
	cmd.Flags().StringArrayVar(&extraPairs, "extra", nil, "Extra KEY=VALUE fields (kind=password)")
	cmd.Flags().StringVar(&fileFrom, "file-from", "", "Read file payload from local path (kind=file|oauth)")
	cmd.Flags().BoolVar(&fileStdin, "file-stdin", false, "Read file payload from stdin (kind=file|oauth)")
	cmd.Flags().StringVar(&fileFormat, "file-format", "yaml", "File format: yaml, json, toml, env, raw")
	cmd.Flags().StringVar(&targetPath, "target-path", "", "Default target path for `credmap apply`")
	cmd.Flags().StringVar(&fileMode, "file-mode", "0600", "Octal file permissions (e.g. 0600)")
	cmd.Flags().StringVar(&fileEnvVar, "file-env-var", "", "Env var name set to temp file path during `credmap run`")
	cmd.Flags().StringVar(&mcpTransport, "mcp-transport", "http", "MCP transport: http, sse, stdio")
	cmd.Flags().StringVar(&mcpURL, "mcp-url", "", "MCP server URL (kind=mcp)")
	cmd.Flags().StringVar(&mcpCommand, "mcp-command", "", "MCP stdio command (kind=mcp)")
	cmd.Flags().StringArrayVar(&mcpArgs, "mcp-arg", nil, "MCP stdio arg (repeatable)")
	cmd.Flags().StringArrayVar(&mcpHeaders, "mcp-header", nil, "MCP header KEY=VALUE (repeatable)")
	// OAuth keep-alive flags
	cmd.Flags().StringVar(&statusCmd, "status-cmd", "", "OAuth status command returning JSON (e.g. `lark-cli auth status`)")
	cmd.Flags().StringVar(&expiryJSONPath, "expiry-json-path", "", "JSON dot-path to primary refresh expiry (e.g. identities.user.refreshExpiresAt)")
	cmd.Flags().StringVar(&accessExpiryJSONPath, "access-expiry-json-path", "", "Optional JSON dot-path to short-lived access expiry")
	cmd.Flags().StringVar(&pingCmd, "ping-cmd", "", "Read-only command that triggers sliding OAuth renewal")
	cmd.Flags().StringVar(&warnBefore, "warn-before", "", "Warning lead time before expiry (default 48h, supports 7d/48h)")
	cmd.Flags().StringVar(&leaderHost, "leader-host", "", "Restrict automatic renewal to this hostname to avoid rolling-token races")
	cmd.Flags().BoolVar(&autoParsePayload, "auto-parse-payload", false, "Auto-extract JWT exp or OAuth JSON expiry from encrypted payload")
	return cmd
}

func newGetCmd(rc *rootContext) *cobra.Command {
	var (
		format string
		key    string
		reveal bool
	)

	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Decrypt and inspect an entry (recorded in audit log)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			entry, err := svc.GetEntry(args[0], "get")
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()

			if key != "" {
				val, ok := lookupSingleKey(entry, key)
				if !ok {
					return fmt.Errorf("key %q not found in entry %q", key, entry.Meta.ID)
				}
				fmt.Fprintln(out, val)
				return nil
			}

			switch strings.ToLower(format) {
			case "json":
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(entry)
			case "raw":
				if entry.Meta.Kind == model.KindFile || (entry.Meta.Kind == model.KindOAuth && entry.Payload.FileContent != "") {
					fmt.Fprint(out, entry.Payload.FileContent)
					return nil
				}
				if entry.Meta.Kind == model.KindPassword {
					fmt.Fprintln(out, entry.Payload.Password)
					return nil
				}
				fallthrough
			case "env":
				return writeEnvExport(out, entry)
			default:
				fmt.Fprintln(out, ui.RenderSkillCard(entry.Meta, nil, nil, detectTermWidth(96)))
				fmt.Fprintln(out)
				printDecryptedPretty(out, entry, reveal)
				return nil
			}
		},
	}

	cmd.Flags().StringVar(&format, "format", "pretty", "Output format: pretty, json, env, raw")
	cmd.Flags().StringVar(&key, "key", "", "Extract a single field/env key directly")
	cmd.Flags().BoolVar(&reveal, "reveal", false, "Show unmasked secret values in pretty output")
	return cmd
}

func newRmCmd(rc *rootContext) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:     "rm <id>",
		Aliases: []string{"delete"},
		Short:   "Remove an entry and sync deletion to GitHub",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			id := model.NormalizeID(args[0])
			if !yes {
				fmt.Fprintf(os.Stderr, i18n.T("确认删除凭证 %q？[y/N]: ", "Delete credential %q? [y/N]: "), id)
				r := bufio.NewReader(os.Stdin)
				line, _ := r.ReadString('\n')
				ans := strings.ToLower(strings.TrimSpace(line))
				if ans != "y" && ans != "yes" {
					fmt.Fprintln(cmd.OutOrStdout(), ui.MutedStyle.Render(i18n.T("已取消。", "Cancelled.")))
					return nil
				}
			}
			res, err := svc.DeleteEntry(id)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), ui.SuccessStyle.Render("✓ "+i18n.T("已删除凭证 ", "Deleted entry "))+ui.KeyStyle.Render(id))
			printSyncNote(cmd.OutOrStdout(), res)
			return nil
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Skip confirmation prompt")
	return cmd
}

func newApplyCmd(rc *rootContext) *cobra.Command {
	var (
		outputPath string
		all        bool
		dryRun     bool
		asJSON     bool
	)
	cmd := &cobra.Command{
		Use:   "apply [file-entry-id]",
		Short: "Materialize encrypted file entries to disk with 0600 permissions (single or --all)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()

			if all {
				results, err := svc.ApplyAll(dryRun)
				if err != nil {
					return err
				}
				if asJSON {
					enc := json.NewEncoder(out)
					enc.SetIndent("", "  ")
					return enc.Encode(results)
				}
				fmt.Fprintln(out, ui.RenderApplyResults(results, detectTermWidth(96)))
				for _, r := range results {
					if r.Status == "error" {
						return fmt.Errorf("apply failed for %s: %s", r.EntryID, r.Error)
					}
				}
				return nil
			}

			if len(args) != 1 {
				return errors.New("specify a file entry ID or pass --all")
			}
			if dryRun {
				m, err := svc.GetMeta(args[0])
				if err != nil {
					return err
				}
				target := strings.TrimSpace(outputPath)
				if target == "" {
					target = m.TargetPath
				}
				target = vault.ExpandHome(target)
				fmt.Fprintln(out, ui.RenderApplyResults([]vault.ApplyResult{{
					EntryID:    m.ID,
					TargetPath: target,
					FileMode:   m.FileMode,
					DryRun:     true,
					Status:     "planned",
				}}, detectTermWidth(96)))
				return nil
			}

			written, err := svc.ApplyFile(args[0], outputPath)
			if err != nil {
				return err
			}
			fmt.Fprintln(out, ui.SuccessStyle.Render("✓ "+i18n.T("已落盘文件凭证至 ", "Applied file entry to "))+written)
			return nil
		},
	}
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "Override destination file path (single entry mode)")
	cmd.Flags().BoolVar(&all, "all", false, "Materialize all file entries with target_path configured")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview target paths without writing files")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output batch results as JSON (with --all)")
	return cmd
}

func collectEnvMap(envFile string, envPairs []string) (map[string]string, error) {
	envMap := make(map[string]string)
	if envFile != "" {
		raw, err := os.ReadFile(vault.ExpandHome(envFile))
		if err != nil {
			return nil, fmt.Errorf("read env file: %w", err)
		}
		parsed, err := parseEnvLines(string(raw))
		if err != nil {
			return nil, err
		}
		for k, v := range parsed {
			envMap[k] = v
		}
	}
	for _, pair := range envPairs {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("invalid --env %q: expected KEY=VALUE", pair)
		}
		envMap[strings.TrimSpace(k)] = v
	}
	return envMap, nil
}

func assignFileBytes(payload *model.Payload, raw []byte, format, targetPath, fileMode string) {
	if utf8.Valid(raw) {
		payload.FileContent = string(raw)
		payload.FileEncoding = "utf8"
	} else {
		payload.FileContent = base64.StdEncoding.EncodeToString(raw)
		payload.FileEncoding = "base64"
	}
	payload.FileFormat = format
	payload.TargetPath = targetPath
	payload.FileMode = fileMode
}

func lookupSingleKey(entry *model.Entry, key string) (string, bool) {
	p := entry.Payload
	switch entry.Meta.Kind {
	case model.KindEnv:
		v, ok := p.Env[key]
		return v, ok
	case model.KindOAuth:
		if v, ok := p.Env[key]; ok {
			return v, true
		}
		if key == "content" && p.FileContent != "" {
			return p.FileContent, true
		}
		v, ok := p.Extra[key]
		return v, ok
	case model.KindPassword:
		switch strings.ToLower(key) {
		case "username":
			return p.Username, p.Username != ""
		case "password":
			return p.Password, p.Password != ""
		case "url":
			return p.URL, p.URL != ""
		case "totp":
			return p.TOTP, p.TOTP != ""
		case "notes":
			return p.Notes, p.Notes != ""
		default:
			v, ok := p.Extra[key]
			return v, ok
		}
	case model.KindFile:
		if key == "content" {
			return p.FileContent, true
		}
		if key == "target_path" {
			return p.TargetPath, p.TargetPath != ""
		}
	case model.KindMCP:
		if p.MCP != nil {
			if v, ok := p.MCP.Env[key]; ok {
				return v, true
			}
			if v, ok := p.MCP.Headers[key]; ok {
				return v, true
			}
			if key == "url" {
				return p.MCP.URL, p.MCP.URL != ""
			}
		}
	}
	return "", false
}

func writeEnvExport(w io.Writer, entry *model.Entry) error {
	p := entry.Payload
	switch entry.Meta.Kind {
	case model.KindEnv, model.KindOAuth:
		keys := make([]string, 0, len(p.Env))
		for k := range p.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "%s=%s\n", k, p.Env[k])
		}
	case model.KindMCP:
		if p.MCP != nil {
			keys := make([]string, 0, len(p.MCP.Env))
			for k := range p.MCP.Env {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(w, "%s=%s\n", k, p.MCP.Env[k])
			}
		}
	case model.KindPassword:
		prefix := "CREDMAP_" + model.EnvSafeID(entry.Meta.ID) + "_"
		if p.Username != "" {
			fmt.Fprintf(w, "%sUSERNAME=%s\n", prefix, p.Username)
		}
		if p.Password != "" {
			fmt.Fprintf(w, "%sPASSWORD=%s\n", prefix, p.Password)
		}
	default:
		return fmt.Errorf("format env is not supported for kind %q", entry.Meta.Kind)
	}
	return nil
}

func printDecryptedPretty(w io.Writer, entry *model.Entry, reveal bool) {
	maskOrShow := func(v string) string {
		if reveal {
			return v
		}
		return ui.MaskSecret(v)
	}
	p := entry.Payload
	switch entry.Meta.Kind {
	case model.KindEnv:
		keys := make([]string, 0, len(p.Env))
		for k := range p.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "  %s=%s\n", ui.KeyStyle.Render(k), maskOrShow(p.Env[k]))
		}
	case model.KindPassword:
		if p.Username != "" {
			fmt.Fprintf(w, "  %s %s\n", ui.KeyStyle.Render("username:"), p.Username)
		}
		if p.Password != "" {
			fmt.Fprintf(w, "  %s %s\n", ui.KeyStyle.Render("password:"), maskOrShow(p.Password))
		}
		if p.URL != "" {
			fmt.Fprintf(w, "  %s %s\n", ui.KeyStyle.Render("url:     "), p.URL)
		}
		if p.TOTP != "" {
			fmt.Fprintf(w, "  %s %s\n", ui.KeyStyle.Render("totp:    "), maskOrShow(p.TOTP))
		}
	case model.KindFile, model.KindOAuth:
		if p.FileContent != "" {
			if reveal {
				fmt.Fprintln(w, p.FileContent)
			} else {
				fmt.Fprintf(w, "  %s %d bytes (%s)\n", ui.KeyStyle.Render("file payload:"), len(p.FileContent), p.FileFormat)
			}
		}
		for k, v := range p.Env {
			fmt.Fprintf(w, "  %s=%s\n", ui.KeyStyle.Render(k), maskOrShow(v))
		}
	case model.KindMCP:
		if p.MCP != nil {
			fmt.Fprintf(w, "  %s %s\n", ui.KeyStyle.Render("transport:"), p.MCP.Transport)
			if p.MCP.URL != "" {
				fmt.Fprintf(w, "  %s %s\n", ui.KeyStyle.Render("url:      "), p.MCP.URL)
			}
			if p.MCP.Command != "" {
				fmt.Fprintf(w, "  %s %s %s\n", ui.KeyStyle.Render("command:  "), p.MCP.Command, strings.Join(p.MCP.Args, " "))
			}
			for k, v := range p.MCP.Headers {
				fmt.Fprintf(w, "  %s %s\n", ui.KeyStyle.Render("header."+k+":"), maskOrShow(v))
			}
			for k, v := range p.MCP.Env {
				fmt.Fprintf(w, "  %s=%s\n", ui.KeyStyle.Render("env."+k), maskOrShow(v))
			}
		}
	}
	if !reveal {
		fmt.Fprintln(w, ui.MutedStyle.Render("  "+i18n.T(
			"(已脱敏显示 — 加 --reveal 查看明文，或优先用 `credmap run --use "+entry.Meta.ID+" -- <cmd>` 安全注入)",
			"(values masked — pass --reveal, --key <k>, or use `credmap run --use "+entry.Meta.ID+" -- <cmd>`)",
		)))
	}
}

func parseEnvLines(raw string) (map[string]string, error) {
	res := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("invalid KEY=VALUE line: %q", line)
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		res[strings.TrimSpace(k)] = v
	}
	return res, scanner.Err()
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
