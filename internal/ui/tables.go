package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/Jiarui05/credmap/internal/audit"
	"github.com/Jiarui05/credmap/internal/i18n"
	"github.com/Jiarui05/credmap/internal/model"
	"github.com/Jiarui05/credmap/internal/vault"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/table"
)

func baseTableStyle() *table.Table {
	sp := CurrentSpec()
	headerFg := ColorViolet
	switch sp.Name {
	case ThemeBubblegum, ThemeCyberpunk:
		headerFg = ColorPink
	case ThemeGruvbox:
		headerFg = ColorOrange
	case ThemeSwiss, ThemeFlexoki:
		headerFg = ColorText
	}
	return table.New().
		Border(sp.Border).
		BorderStyle(lipgloss.NewStyle().Foreground(ColorBorder)).
		BorderHeader(true).
		BorderRow(false).
		StyleFunc(func(row, col int) lipgloss.Style {
			if row == table.HeaderRow {
				return lipgloss.NewStyle().
					Bold(true).
					Foreground(headerFg).
					Padding(0, 1)
			}
			return lipgloss.NewStyle().
				Foreground(ColorText).
				Padding(0, 1)
		})
}

// RenderIndexTable renders the flagship `credmap index` / `credmap ls` view with lipgloss/table.
func RenderIndexTable(version string, st vault.Status, metas []model.Meta, healthMap map[string]*vault.HealthReport, width int) string {
	if width < 72 {
		width = 112
	}
	oauthSummary := summarizeOAuthHeader(metas, healthMap)

	if len(metas) == 0 {
		return HeaderBar(version, st.Unlocked, st.EntryCount, st.Remote, oauthSummary, width) + "\n\n" +
			MutedStyle.Render("  "+i18n.T("暂无匹配凭证。运行 `credmap add` 或 `credmap set` 新增。", "No matching credentials. Run `credmap add` or `credmap set` to create one."))
	}

	headers := []string{
		i18n.T("类型", "KIND"),
		i18n.T("凭证 ID", "ENTRY ID"),
		i18n.T("归属", "SCOPE"),
		i18n.T("用途说明", "SUMMARY"),
		i18n.T("接口 / 状态", "INTERFACE / STATUS"),
	}

	rows := make([][]string, 0, len(metas))
	for _, m := range metas {
		iface := summarizeInterfaceForTable(m, healthMap[m.ID])
		summary := TruncateVisual(m.Summary, 38)
		if len(m.Warnings) > 0 {
			summary = TruncateVisual(m.Summary, 35) + " " + lipgloss.NewStyle().Foreground(ColorAmber).Render("⚠")
		}
		rows = append(rows, []string{
			KindBadge(m.Kind),
			lipgloss.NewStyle().Bold(true).Foreground(ColorText).Render(m.ID),
			ScopeBadge(m.Scope),
			SubtitleStyle.Render(summary),
			iface,
		})
	}

	renderedTbl := baseTableStyle().Headers(headers...).Rows(rows...).Render()
	finalW := maxInt(width, lipgloss.Width(renderedTbl))

	var parts []string
	parts = append(parts, HeaderBar(version, st.Unlocked, st.EntryCount, st.Remote, oauthSummary, finalW))
	parts = append(parts, "")
	parts = append(parts, renderedTbl)
	parts = append(parts, "")
	footer := "  " +
		KeycapColor("info <id>", i18n.T("查看 Skill 详情", "inspect Skill"), ColorCyan) + "   " +
		KeycapColor("run --use <id> -- <cmd>", i18n.T("安全注入运行", "inject safely"), ColorMint) + "   " +
		KeycapColor("doctor", i18n.T("OAuth 体检", "OAuth health"), ColorAmber)
	parts = append(parts, footer)
	return strings.Join(parts, "\n")
}

// RenderDoctorTable renders the OAuth / sliding-session health dashboard table.
func RenderDoctorTable(reports []vault.HealthReport, width int) string {
	if width < 72 {
		width = 108
	}
	sp := CurrentSpec()
	var healthy, warning, expired, errCnt int
	for _, r := range reports {
		switch r.Status {
		case vault.HealthHealthy:
			healthy++
		case vault.HealthWarning:
			warning++
		case vault.HealthExpired:
			expired++
		case vault.HealthError:
			errCnt++
		}
	}

	titleLeft := SectionTitle(sp.LogoGlyph + " " + i18n.T("OAuth 生命周期体检", "OAuth Lifecycle Doctor"))
	countCol := ColorCyan
	if sp.MonoMode {
		countCol = ColorSubtle
	} else if sp.IsLight {
		countCol = ColorSky
	}
	pills := []string{
		lipgloss.NewStyle().Bold(!sp.MonoMode).Foreground(countCol).Render(i18n.T(fmt.Sprintf("共 %d 项", len(reports)), fmt.Sprintf("%d checked", len(reports)))),
		semanticPill("ok", i18n.T(fmt.Sprintf("● %d 正常", healthy), fmt.Sprintf("● %d healthy", healthy))),
	}
	if warning > 0 {
		pills = append(pills, semanticPill("warn", i18n.T(fmt.Sprintf("● %d 临期", warning), fmt.Sprintf("● %d warning", warning))))
	}
	if expired+errCnt > 0 {
		pills = append(pills, semanticPill("bad", i18n.T(fmt.Sprintf("● %d 异常/过期", expired+errCnt), fmt.Sprintf("● %d expired/err", expired+errCnt))))
	}
	headerRight := strings.Join(pills, MutedStyle.Render(" · "))
	if len(reports) == 0 {
		gap := maxInt(2, width-lipgloss.Width(titleLeft)-lipgloss.Width(headerRight))
		return strings.Join([]string{
			titleLeft + strings.Repeat(" ", gap) + headerRight,
			GradientRule(width),
			"",
			MutedStyle.Render("  " + i18n.T("当前 Vault 中没有配置 OAuth / keepalive 条目。", "No OAuth or keepalive entries configured in this vault yet.")),
			MutedStyle.Render("  " + i18n.T("提示：用 `credmap set <id> --kind oauth --status-cmd ... --ping-cmd ...` 添加。", "Tip: add one with `credmap set <id> --kind oauth --status-cmd ... --ping-cmd ...`.")),
		}, "\n")
	}

	headers := []string{
		i18n.T("状态", "STATUS"),
		i18n.T("凭证", "ENTRY"),
		i18n.T("剩余有效期", "REMAINING"),
		i18n.T("到期时间", "EXPIRES AT"),
		i18n.T("保活主节点", "LEADER HOST"),
		i18n.T("来源 / 建议", "SOURCE / ACTION"),
	}

	rows := make([][]string, 0, len(reports))
	for _, r := range reports {
		statusBadge := doctorStatusBadge(r.Status)
		remCell := renderHealthBar(r)
		expCell := MutedStyle.Render("—")
		if r.ExpiresAt != nil {
			expCell = SubtitleStyle.Render(r.ExpiresAt.Local().Format("01-02 15:04"))
		}
		leaderCell := MutedStyle.Render(i18n.T("任意主机", "any host"))
		if r.LeaderHost != "" {
			if r.IsLeader {
				leaderCol := ColorMint
				if sp.MonoMode {
					leaderCol = ColorText
				}
				leaderCell = lipgloss.NewStyle().Bold(true).Foreground(leaderCol).Render("◆ " + r.LeaderHost)
			} else {
				leaderCell = MutedStyle.Render("◇ " + r.LeaderHost)
			}
		}
		actionCell := doctorAdviceCell(r)
		rows = append(rows, []string{
			statusBadge,
			lipgloss.NewStyle().Bold(true).Foreground(ColorText).Render(r.EntryID),
			remCell,
			expCell,
			leaderCell,
			actionCell,
		})
	}

	renderedTbl := baseTableStyle().Headers(headers...).Rows(rows...).Render()
	finalW := maxInt(width, lipgloss.Width(renderedTbl))
	gap := maxInt(2, finalW-lipgloss.Width(titleLeft)-lipgloss.Width(headerRight))

	var parts []string
	parts = append(parts, titleLeft+strings.Repeat(" ", gap)+headerRight)
	parts = append(parts, GradientRule(finalW))
	parts = append(parts, "")
	parts = append(parts, renderedTbl)
	parts = append(parts, "")
	parts = append(parts, "  "+
		KeycapColor("credmap renew --all", i18n.T("触发全部滑动续签", "renew sliding OAuth sessions"), ColorMint)+"   "+
		KeycapColor("credmap renew --all --json", i18n.T("Routine 定时保活接口", "machine-readable PA routine"), ColorPink))
	return strings.Join(parts, "\n")
}

// RenderAuditTable renders the aligned cross-host audit table with summary header.
func RenderAuditTable(events []audit.Event, width int) string {
	if width < 72 {
		width = 108
	}
	sp := CurrentSpec()
	hosts := make(map[string]struct{})
	okCount := 0
	for _, ev := range events {
		if ev.Host != "" {
			hosts[ev.Host] = struct{}{}
		}
		if ev.OK {
			okCount++
		}
	}
	pct := 100
	if len(events) > 0 {
		pct = okCount * 100 / len(events)
	}

	titleLeft := SectionTitle(sp.LogoGlyph + " " + i18n.T("跨端读取与变更审计", "Cross-Host Read & Mutation Audit"))
	countCol, hostCol := ColorCyan, ColorViolet
	if sp.MonoMode {
		countCol, hostCol = ColorSubtle, ColorSubtle
	}
	rightMeta := strings.Join([]string{
		lipgloss.NewStyle().Bold(!sp.MonoMode).Foreground(countCol).Render(i18n.T(fmt.Sprintf("共 %d 条", len(events)), fmt.Sprintf("%d events", len(events)))),
		lipgloss.NewStyle().Foreground(hostCol).Render(i18n.T(fmt.Sprintf("%d 台主机", len(hosts)), fmt.Sprintf("%d hosts", len(hosts)))),
		semanticPill("ok", i18n.T(fmt.Sprintf("✓ 成功率 %d%%", pct), fmt.Sprintf("✓ %d%% OK", pct))),
	}, MutedStyle.Render(" · "))
	if len(events) == 0 {
		gap := maxInt(2, width-lipgloss.Width(titleLeft)-lipgloss.Width(rightMeta))
		return strings.Join([]string{
			titleLeft + strings.Repeat(" ", gap) + rightMeta,
			GradientRule(width),
			"",
			MutedStyle.Render("  " + i18n.T("暂无匹配的审计记录。", "No matching audit records.")),
		}, "\n")
	}

	headers := []string{
		i18n.T("状态", "OK"),
		i18n.T("时间", "TIME"),
		i18n.T("动作", "ACTION"),
		i18n.T("凭证", "ENTRY"),
		i18n.T("调用方", "ACTOR"),
		i18n.T("主机", "HOST"),
		i18n.T("命令", "CMD"),
	}

	rows := make([][]string, 0, len(events))
	for _, ev := range events {
		state := SuccessStyle.Render("●") + " " + SubtitleStyle.Render(i18n.T("成功", "OK"))
		if !sp.MonoMode {
			state = SuccessStyle.Render("●") + " " + lipgloss.NewStyle().Foreground(ColorMint).Render(i18n.T("成功", "OK"))
		}
		if !ev.OK {
			state = ErrorStyle.Render("●") + " " + ErrorStyle.Render(i18n.T("失败", "ERR"))
		}
		ent := ev.Entry
		if ent == "" {
			ent = "—"
		}
		actorStyled := SubtitleStyle.Render(ev.Actor)
		if !sp.MonoMode {
			if strings.HasPrefix(ev.Actor, "agent:") {
				actorStyled = lipgloss.NewStyle().Bold(sp.BadgeStyle == BadgeSolidCandy).Foreground(ColorViolet).Render(ev.Actor)
			} else if sp.BadgeStyle == BadgeSolidCandy || sp.IsLight {
				actorStyled = lipgloss.NewStyle().Foreground(ColorSky).Render(ev.Actor)
			}
		}
		hostStyled := MutedStyle.Render(ev.Host)
		if sp.BadgeStyle == BadgeSolidCandy || sp.IsLight {
			hostStyled = SubtitleStyle.Render(ev.Host)
		}
		cmdStyled := CodeStyle.Render(ev.Cmd)
		if sp.BadgeStyle == BadgeSolidCandy {
			cmdStyled = lipgloss.NewStyle().Foreground(ColorAmber).Render(ev.Cmd)
		} else if sp.IsLight {
			cmdStyled = lipgloss.NewStyle().Foreground(ColorOrange).Render(ev.Cmd)
		}
		rows = append(rows, []string{
			state,
			MutedStyle.Render(FormatCompactTime(ev.Timestamp)),
			ActionBadge(ev.Action),
			lipgloss.NewStyle().Bold(true).Foreground(ColorText).Render(ent),
			actorStyled,
			hostStyled,
			cmdStyled,
		})
	}

	renderedTbl := baseTableStyle().Headers(headers...).Rows(rows...).Render()
	finalW := maxInt(width, lipgloss.Width(renderedTbl))
	gap := maxInt(2, finalW-lipgloss.Width(titleLeft)-lipgloss.Width(rightMeta))

	var parts []string
	parts = append(parts, titleLeft+strings.Repeat(" ", gap)+rightMeta)
	parts = append(parts, GradientRule(finalW))
	parts = append(parts, "")
	parts = append(parts, renderedTbl)
	return strings.Join(parts, "\n")
}

// RenderMCPSyncResult renders a clean summary table for `credmap mcp sync`.
func RenderMCPSyncResult(res *vault.MCPSyncResult, width int) string {
	if width < 72 {
		width = 96
	}
	verb := i18n.T("已同步 MCP 配置", "Synced MCP config")
	if res.DryRun {
		verb = i18n.T("预演 MCP 同步（未写盘）", "Dry-run MCP sync (no write)")
	}
	var parts []string
	parts = append(parts, SuccessStyle.Render("✓ "+verb)+"  "+MutedStyle.Render(string(res.Client)+" → "+res.ConfigPath))
	parts = append(parts, "")

	headers := []string{
		i18n.T("MCP 凭证", "MCP ENTRY"),
		i18n.T("传输协议", "TRANSPORT"),
		i18n.T("接入模式", "INJECTION MODE"),
	}
	rows := make([][]string, 0, len(res.Synced))
	for _, item := range res.Synced {
		modeStr := lipgloss.NewStyle().Foreground(ColorMint).Render(i18n.T("零明文 credmap run 包装", "zero-plaintext credmap run wrapper"))
		if item.Mode == "http_merge" {
			modeStr = lipgloss.NewStyle().Foreground(ColorSky).Render(i18n.T("非破坏性安全合并 (0600)", "non-destructive merge (0600)"))
		}
		rows = append(rows, []string{
			lipgloss.NewStyle().Bold(true).Foreground(ColorText).Render(item.EntryID),
			CodeStyle.Render(strings.ToUpper(item.Transport)),
			modeStr,
		})
	}
	parts = append(parts, baseTableStyle().Headers(headers...).Rows(rows...).Render())
	if len(res.PreservedKeys) > 0 {
		parts = append(parts, MutedStyle.Render("  "+i18n.T("已完整保留原有服务：", "Preserved existing servers: ")+strings.Join(res.PreservedKeys, ", ")))
	}
	return strings.Join(parts, "\n")
}

// RenderApplyResults renders a clean table for `credmap apply --all`.
func RenderApplyResults(results []vault.ApplyResult, width int) string {
	if width < 72 {
		width = 96
	}
	if len(results) == 0 {
		return MutedStyle.Render("  " + i18n.T("没有带 target_path 的文件型凭证可落盘。", "No file entries with target_path configured."))
	}
	headers := []string{
		i18n.T("状态", "STATUS"),
		i18n.T("凭证 ID", "ENTRY"),
		i18n.T("目标路径", "TARGET PATH"),
		i18n.T("权限", "MODE"),
	}
	rows := make([][]string, 0, len(results))
	for _, r := range results {
		st := SuccessStyle.Render(i18n.T("● 已落盘", "● applied"))
		if r.Status == "planned" {
			st = KeyStyle.Render(i18n.T("● 待落盘", "● planned"))
		} else if r.Status == "error" {
			st = ErrorStyle.Render(i18n.T("● 失败", "● error"))
		}
		rows = append(rows, []string{
			st,
			lipgloss.NewStyle().Bold(true).Foreground(ColorText).Render(r.EntryID),
			CodeStyle.Render(r.TargetPath),
			MutedStyle.Render(r.FileMode),
		})
	}
	return baseTableStyle().Headers(headers...).Rows(rows...).Render()
}

// RenderRenewSummary renders a clean table for `credmap renew`.
func RenderRenewSummary(sum *vault.RenewSummary, width int) string {
	if width < 72 {
		width = 104
	}
	sp := CurrentSpec()
	title := SectionTitle(sp.LogoGlyph + " " + i18n.T("OAuth 滑动保活续签结果", "OAuth Sliding Renewal"))
	meta := SubtitleStyle.Render(i18n.T(
		fmt.Sprintf("主机 %s · 续签/正常 %d · 跳过 %d · 临期 %d · 失败 %d", sum.Host, sum.Renewed, sum.Skipped, sum.Warnings, sum.Failed),
		fmt.Sprintf("host %s · ok %d · skipped %d · warn %d · failed %d", sum.Host, sum.Renewed, sum.Skipped, sum.Warnings, sum.Failed),
	))
	var parts []string
	parts = append(parts, title+"   "+meta)
	parts = append(parts, "")
	if len(sum.Results) == 0 {
		parts = append(parts, MutedStyle.Render("  "+i18n.T("无 OAuth 条目需要保活。", "No OAuth entries to renew.")))
		return strings.Join(parts, "\n")
	}

	headers := []string{
		i18n.T("结果", "RESULT"),
		i18n.T("凭证", "ENTRY"),
		i18n.T("续签前到期", "BEFORE"),
		i18n.T("续签后到期", "AFTER"),
		i18n.T("说明", "DETAIL"),
	}
	rows := make([][]string, 0, len(sum.Results))
	for _, r := range sum.Results {
		var badge string
		switch r.Status {
		case "renewed":
			badge = semanticPill("ok", i18n.T("已顺延", "EXTENDED"))
		case "ok":
			badge = semanticPill("ok", i18n.T("正常", "OK"))
		case "skipped":
			badge = lipgloss.NewStyle().Foreground(ColorSubtle).Background(ColorSurface).Padding(0, 1).Render(i18n.T("跳过", "SKIPPED"))
		case "warning":
			badge = semanticPill("warn", i18n.T("临期", "WARNING"))
		default:
			badge = semanticPill("bad", i18n.T("失败", "FAILED"))
		}
		before := MutedStyle.Render("—")
		if r.BeforeExpiry != nil {
			before = MutedStyle.Render(r.BeforeExpiry.Local().Format("01-02 15:04"))
		}
		after := MutedStyle.Render("—")
		if r.AfterExpiry != nil {
			after = SubtitleStyle.Render(r.AfterExpiry.Local().Format("01-02 15:04"))
			if r.Extended {
				after = SuccessStyle.Render(r.AfterExpiry.Local().Format("01-02 15:04") + " ↑")
			}
		}
		detail := r.Reason
		if r.Error != "" {
			detail = r.Error
		}
		if detail == "" && r.Extended {
			detail = i18n.T("滑动窗口已自动延长", "sliding window extended")
		} else if detail == "" {
			detail = i18n.T("状态健康", "healthy")
		}
		rows = append(rows, []string{
			badge,
			lipgloss.NewStyle().Bold(true).Foreground(ColorText).Render(r.EntryID),
			before,
			after,
			SubtitleStyle.Render(TruncateVisual(detail, 34)),
		})
	}
	parts = append(parts, baseTableStyle().Headers(headers...).Rows(rows...).Render())
	return strings.Join(parts, "\n")
}

func summarizeOAuthHeader(metas []model.Meta, healthMap map[string]*vault.HealthReport) string {
	total := 0
	healthy := 0
	warn := 0
	bad := 0
	for _, m := range metas {
		if !m.HasOAuthKeepAlive() {
			continue
		}
		total++
		if rep := healthMap[m.ID]; rep != nil {
			switch rep.Status {
			case vault.HealthHealthy:
				healthy++
			case vault.HealthWarning:
				warn++
			case vault.HealthExpired, vault.HealthError:
				bad++
			}
		}
	}
	if total == 0 {
		return ""
	}
	sp := CurrentSpec()
	if bad > 0 {
		if sp.BadgeStyle == BadgeSolidCandy || sp.BadgeStyle == BadgePaperStamp || sp.MonoMode {
			return semanticPill("bad", i18n.T(fmt.Sprintf("● OAuth %d 异常", bad), fmt.Sprintf("● OAuth %d err", bad)))
		}
		return lipgloss.NewStyle().Bold(true).Foreground(ColorCoral).Render(i18n.T(fmt.Sprintf("OAuth %d 异常", bad), fmt.Sprintf("OAuth %d err", bad)))
	}
	if warn > 0 {
		if sp.BadgeStyle == BadgeSolidCandy || sp.BadgeStyle == BadgePaperStamp || sp.MonoMode {
			return semanticPill("warn", i18n.T(fmt.Sprintf("● OAuth %d 临期", warn), fmt.Sprintf("● OAuth %d warn", warn)))
		}
		return lipgloss.NewStyle().Bold(true).Foreground(ColorAmber).Render(i18n.T(fmt.Sprintf("OAuth %d 临期", warn), fmt.Sprintf("OAuth %d warn", warn)))
	}
	if healthy > 0 {
		return lipgloss.NewStyle().Bold(!sp.MonoMode).Foreground(ColorMint).Render(i18n.T(fmt.Sprintf("OAuth %d/%d 正常", healthy, total), fmt.Sprintf("OAuth %d/%d ok", healthy, total)))
	}
	return SubtitleStyle.Render(fmt.Sprintf("OAuth %d", total))
}

func summarizeInterfaceForTable(m model.Meta, rep *vault.HealthReport) string {
	if rep != nil {
		return HealthPill(rep)
	}
	sp := CurrentSpec()
	switch m.Kind {
	case model.KindEnv:
		col := ColorMint
		if sp.MonoMode {
			col = ColorSubtle
		}
		return lipgloss.NewStyle().Foreground(col).Render(TruncateVisual(strings.Join(m.EnvKeys, ", "), 28))
	case model.KindFile:
		if m.TargetPath != "" {
			return CodeStyle.Render(TruncateVisual(m.TargetPath, 28))
		}
		return lipgloss.NewStyle().Foreground(ColorOrange).Render("$" + m.FileEnvVar)
	case model.KindMCP:
		s := strings.ToUpper(m.MCPTransport)
		if m.MCPURL != "" {
			u := strings.TrimPrefix(strings.TrimPrefix(m.MCPURL, "https://"), "http://")
			s += " " + u
		} else if len(m.EnvKeys) > 0 {
			s += " " + strings.Join(m.EnvKeys, ",")
		}
		return lipgloss.NewStyle().Foreground(ColorViolet).Render(TruncateVisual(s, 28))
	case model.KindOAuth:
		if m.KeepAlive != nil && m.KeepAlive.LeaderHost != "" {
			return lipgloss.NewStyle().Foreground(ColorAmber).Render("◆ " + m.KeepAlive.LeaderHost)
		}
		return lipgloss.NewStyle().Foreground(ColorAmber).Render(i18n.T("滑动保活", "keep-alive"))
	case model.KindPassword:
		col := ColorPink
		if sp.MonoMode {
			col = ColorDim
		}
		return lipgloss.NewStyle().Foreground(col).Render(i18n.T("账号 / 密码", "user / pass"))
	default:
		return MutedStyle.Render("—")
	}
}

func doctorStatusBadge(st vault.HealthStatus) string {
	switch st {
	case vault.HealthHealthy:
		return semanticPill("ok", i18n.T("● 正常", "● OK"))
	case vault.HealthWarning:
		return semanticPill("warn", i18n.T("● 临期", "● WARN"))
	case vault.HealthExpired:
		return semanticPill("bad", i18n.T("● 过期", "● EXPIRED"))
	case vault.HealthError:
		return semanticPill("bad", i18n.T("● 异常", "● ERROR"))
	default:
		return lipgloss.NewStyle().Foreground(ColorSubtle).Background(ColorSurface).Padding(0, 1).Render(i18n.T("● 未知", "● UNKNOWN"))
	}
}

func renderHealthBar(r vault.HealthReport) string {
	if r.RemainingSec == nil {
		if r.Error != "" {
			return ErrorStyle.Render(i18n.T("解析失败", "parse error"))
		}
		return MutedStyle.Render("—")
	}
	sp := CurrentSpec()
	rem := time.Duration(*r.RemainingSec) * time.Second
	label := i18n.FormatRemaining(rem)
	const barWidth = 8
	if rem <= 0 {
		bar := ErrorStyle.Render(strings.Repeat("░", barWidth))
		return bar + " " + ErrorStyle.Render(label)
	}
	ratio := float64(rem) / float64(7*24*time.Hour)
	if ratio > 1 {
		ratio = 1
	}
	filled := int(ratio*float64(barWidth) + 0.5)
	if filled < 1 {
		filled = 1
	}
	if filled > barWidth {
		filled = barWidth
	}

	if sp.GradientEnabled {
		stops := sp.CoolStops
		lblFg := ColorMint
		if r.Status == vault.HealthWarning {
			stops = sp.WarmStops
			lblFg = ColorAmber
		}
		bar := GradientBar(filled, barWidth, stops, ColorBorder)
		return bar + " " + lipgloss.NewStyle().Bold(true).Foreground(lblFg).Render(label)
	}

	fg := ColorMint
	if r.Status == vault.HealthWarning {
		fg = ColorAmber
	}
	bar := lipgloss.NewStyle().Foreground(fg).Render(strings.Repeat("█", filled)) +
		lipgloss.NewStyle().Foreground(ColorBorder).Render(strings.Repeat("░", barWidth-filled))
	return bar + " " + lipgloss.NewStyle().Foreground(fg).Render(label)
}

func doctorAdviceCell(r vault.HealthReport) string {
	if r.Error != "" {
		return ErrorStyle.Render(TruncateVisual(r.Error, 26))
	}
	sp := CurrentSpec()
	switch r.Status {
	case vault.HealthHealthy:
		if r.PingConfigured {
			if sp.MonoMode {
				return MutedStyle.Render(r.Source + " · " + i18n.T("自动保活已就绪", "auto-ping ready"))
			}
			return lipgloss.NewStyle().Foreground(ColorCyan).Render(r.Source) + MutedStyle.Render(" · ") + lipgloss.NewStyle().Foreground(ColorMint).Render(i18n.T("自动保活已就绪", "auto-ping ready"))
		}
		return MutedStyle.Render(r.Source + " · " + i18n.T("仅监控到期", "monitor only"))
	case vault.HealthWarning:
		if r.PingConfigured {
			return WarnStyle.Render(i18n.T("建议执行 credmap renew", "run credmap renew"))
		}
		return WarnStyle.Render(i18n.T("临近过期，需重新登录", "re-login soon"))
	case vault.HealthExpired:
		return ErrorStyle.Render(i18n.T("已过期，请重新扫码/登录", "expired — re-auth needed"))
	default:
		return MutedStyle.Render(TruncateVisual(r.Message, 26))
	}
}
