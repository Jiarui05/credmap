package ui

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Jiarui05/credmap/internal/audit"
	"github.com/Jiarui05/credmap/internal/i18n"
	"github.com/Jiarui05/credmap/internal/model"
	"github.com/Jiarui05/credmap/internal/vault"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type viewMode int

const (
	modeBrowse viewMode = iota
	modeDoctor
	modeAudit
)

// TUIAction communicates a post-exit action requested by the user inside the TUI.
type TUIAction string

const (
	ActionNone TUIAction = ""
	ActionAdd  TUIAction = "add"
)

type kindTab struct {
	kind    model.Kind // empty means "all"
	labelZH string
	labelEN string
}

var browseTabs = []kindTab{
	{"", "全部", "ALL"},
	{model.KindEnv, "ENV", "ENV"},
	{model.KindFile, "FILE", "FILE"},
	{model.KindMCP, "MCP", "MCP"},
	{model.KindOAuth, "AUTH", "AUTH"},
	{model.KindPassword, "PASS", "PASS"},
}

type tuiModel struct {
	svc        *vault.Service
	version    string
	status     vault.Status
	allMetas   []model.Meta
	filtered   []model.Meta
	tabIdx     int
	cursor     int
	width      int
	height     int
	mode       viewMode
	filtering  bool
	filterIn   textinput.Model
	revealed   bool
	revealedID string
	revealedEn *model.Entry
	confirmDel bool
	auditRows  []audit.Event
	allAudit   []audit.Event
	doctorRows []vault.HealthReport
	healthMap  map[string]*vault.HealthReport
	toast      string
	toastErr   bool
	nextAction TUIAction
}

type syncDoneMsg struct {
	msg string
	err error
}

type doctorDoneMsg struct {
	reports []vault.HealthReport
}

// RunTUI starts the interactive flagship Bubble Tea credential dashboard.
func RunTUI(svc *vault.Service, version string) (TUIAction, error) {
	ti := textinput.New()
	ti.Placeholder = i18n.T("搜索 ID、用途、标签、变量名...", "search id, summary, tag, env...")
	ti.Prompt = ""
	ti.CharLimit = 80

	m := tuiModel{
		svc:       svc,
		version:   version,
		filterIn:  ti,
		width:     116,
		height:    32,
		healthMap: make(map[string]*vault.HealthReport),
	}
	m.reload()

	p := tea.NewProgram(m, tea.WithAltScreen())
	finalModel, err := p.Run()
	if err != nil {
		return ActionNone, err
	}
	if fm, ok := finalModel.(tuiModel); ok {
		return fm.nextAction, nil
	}
	return ActionNone, nil
}

// RenderTUISnapshot renders one full Bubble Tea TUI frame non-interactively
// (used by tests and terminal screenshot generators so zero lines are dropped by PTY diffs).
func RenderTUISnapshot(svc *vault.Service, version string, width, height, selectIdx int) string {
	ti := textinput.New()
	ti.Placeholder = i18n.T("搜索 ID、用途、标签、变量名...", "search id, summary, tag, env...")
	ti.Prompt = ""
	ti.CharLimit = 80

	m := tuiModel{
		svc:       svc,
		version:   version,
		filterIn:  ti,
		width:     width,
		height:    height,
		healthMap: make(map[string]*vault.HealthReport),
	}
	m.reload()
	m.refreshDoctorSync()
	if selectIdx >= 0 && selectIdx < len(m.filtered) {
		m.cursor = selectIdx
		m.reloadAuditForSelection()
	}
	return m.View()
}

func (m *tuiModel) reload() {
	m.status = m.svc.Status()
	metas, _ := m.svc.ListMetas()
	m.allMetas = metas
	m.applyFilter()
	m.reloadAuditForSelection()
}

func (m *tuiModel) refreshDoctorSync() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reports, _ := vault.Doctor(ctx, m.svc)
	m.doctorRows = reports
	m.healthMap = make(map[string]*vault.HealthReport, len(reports))
	for i := range reports {
		r := reports[i]
		m.healthMap[r.EntryID] = &r
	}
}

func (m *tuiModel) applyFilter() {
	q := strings.ToLower(strings.TrimSpace(m.filterIn.Value()))
	activeKind := browseTabs[m.tabIdx].kind
	m.filtered = m.filtered[:0]
	for _, meta := range m.allMetas {
		if activeKind != "" && meta.Kind != activeKind {
			continue
		}
		if q != "" {
			hay := strings.ToLower(strings.Join([]string{
				meta.ID, meta.Name, string(meta.Kind), string(meta.Scope),
				meta.Summary, meta.Description,
				strings.Join(meta.Tags, " "),
				strings.Join(meta.EnvKeys, " "),
			}, " "))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		m.filtered = append(m.filtered, meta)
	}
	if m.cursor >= len(m.filtered) {
		m.cursor = maxInt(0, len(m.filtered)-1)
	}
	if sel := m.selectedMeta(); sel == nil || sel.ID != m.revealedID {
		m.revealed = false
		m.revealedID = ""
		m.revealedEn = nil
	}
}

func (m *tuiModel) selectedMeta() *model.Meta {
	if len(m.filtered) == 0 || m.cursor < 0 || m.cursor >= len(m.filtered) {
		return nil
	}
	return &m.filtered[m.cursor]
}

func (m *tuiModel) reloadAuditForSelection() {
	if sel := m.selectedMeta(); sel != nil {
		rows, _ := m.svc.ReadAudit(audit.Filter{Entry: sel.ID, Limit: 4})
		m.auditRows = rows
	} else {
		m.auditRows = nil
	}
}

func (m tuiModel) Init() tea.Cmd {
	svc := m.svc
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		reports, _ := vault.Doctor(ctx, svc)
		return doctorDoneMsg{reports: reports}
	}
}

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case doctorDoneMsg:
		m.doctorRows = msg.reports
		m.healthMap = make(map[string]*vault.HealthReport, len(msg.reports))
		for i := range msg.reports {
			r := msg.reports[i]
			m.healthMap[r.EntryID] = &r
		}
		return m, nil

	case syncDoneMsg:
		if msg.err != nil {
			m.toast = i18n.T("同步失败: ", "Sync failed: ") + msg.err.Error()
			m.toastErr = true
		} else {
			m.toast = msg.msg
			m.toastErr = false
			m.reload()
		}
		return m, nil

	case tea.KeyMsg:
		if m.filtering {
			switch msg.String() {
			case "esc", "enter":
				m.filtering = false
				m.filterIn.Blur()
				return m, nil
			default:
				var cmd tea.Cmd
				m.filterIn, cmd = m.filterIn.Update(msg)
				m.applyFilter()
				m.reloadAuditForSelection()
				return m, cmd
			}
		}

		if m.confirmDel {
			switch msg.String() {
			case "y", "Y":
				if sel := m.selectedMeta(); sel != nil {
					res, err := m.svc.DeleteEntry(sel.ID)
					if err != nil {
						m.toast = i18n.T("删除失败: ", "Delete failed: ") + err.Error()
						m.toastErr = true
					} else {
						m.toast = i18n.T("已删除 ", "Deleted ") + sel.ID
						if res.Pushed {
							m.toast += i18n.T("（已同步 GitHub）", " (synced to GitHub)")
						} else if res.Warning != "" {
							m.toast += " (" + res.Warning + ")"
						}
						m.toastErr = false
						m.reload()
					}
				}
				m.confirmDel = false
				return m, nil
			default:
				m.confirmDel = false
				m.toast = i18n.T("已取消删除", "Delete cancelled")
				m.toastErr = false
				return m, nil
			}
		}

		switch msg.String() {
		case "ctrl+c", "q":
			return m, tea.Quit

		case "esc":
			if m.mode != modeBrowse {
				m.mode = modeBrowse
				return m, nil
			}
			if m.revealed {
				m.revealed = false
				m.revealedEn = nil
				return m, nil
			}
			if m.filterIn.Value() != "" || m.tabIdx != 0 {
				m.filterIn.SetValue("")
				m.tabIdx = 0
				m.applyFilter()
				m.reloadAuditForSelection()
				return m, nil
			}
			return m, tea.Quit

		case "/":
			if m.mode == modeBrowse {
				m.filtering = true
				m.filterIn.Focus()
				return m, textinput.Blink
			}

		case "tab", "right":
			if m.mode == modeBrowse {
				m.tabIdx = (m.tabIdx + 1) % len(browseTabs)
				m.cursor = 0
				m.applyFilter()
				m.reloadAuditForSelection()
			}

		case "shift+tab", "left":
			if m.mode == modeBrowse {
				m.tabIdx = (m.tabIdx - 1 + len(browseTabs)) % len(browseTabs)
				m.cursor = 0
				m.applyFilter()
				m.reloadAuditForSelection()
			}

		case "up", "k":
			if m.mode == modeBrowse && m.cursor > 0 {
				m.cursor--
				m.revealed = false
				m.revealedEn = nil
				m.reloadAuditForSelection()
			}

		case "down", "j":
			if m.mode == modeBrowse && m.cursor < len(m.filtered)-1 {
				m.cursor++
				m.revealed = false
				m.revealedEn = nil
				m.reloadAuditForSelection()
			}

		case "r", "enter":
			if m.mode == modeBrowse {
				if sel := m.selectedMeta(); sel != nil {
					if m.revealed && m.revealedID == sel.ID {
						m.revealed = false
						m.revealedEn = nil
						m.toast = i18n.T("已隐藏密钥明文", "Secret hidden")
						m.toastErr = false
					} else {
						entry, err := m.svc.GetEntry(sel.ID, "reveal")
						if err != nil {
							m.toast = err.Error()
							m.toastErr = true
						} else {
							m.revealed = true
							m.revealedID = sel.ID
							m.revealedEn = entry
							m.toast = i18n.T("已解密预览 "+sel.ID+"（已写入读取审计）", "Revealed "+sel.ID+" (logged to audit)")
							m.toastErr = false
							m.reloadAuditForSelection()
						}
					}
				}
			}

		case "a":
			m.nextAction = ActionAdd
			return m, tea.Quit

		case "d":
			if m.mode == modeBrowse && m.selectedMeta() != nil {
				m.confirmDel = true
				m.toast = i18n.T(
					fmt.Sprintf("确认删除 %q？按 y 确认，其他键取消", m.selectedMeta().ID),
					fmt.Sprintf("Delete %q? Press y to confirm, any other key to cancel.", m.selectedMeta().ID),
				)
				m.toastErr = true
			}

		case "o":
			if m.mode == modeDoctor {
				m.mode = modeBrowse
			} else {
				m.mode = modeDoctor
				m.refreshDoctorSync()
			}

		case "l":
			if m.mode == modeAudit {
				m.mode = modeBrowse
			} else {
				m.mode = modeAudit
				rows, _ := m.svc.ReadAudit(audit.Filter{Limit: 18})
				m.allAudit = rows
			}

		case "s":
			m.toast = i18n.T("正在与 GitHub 远端同步...", "Syncing with remote...")
			m.toastErr = false
			svc := m.svc
			return m, func() tea.Msg {
				res, err := svc.Sync()
				if err != nil {
					return syncDoneMsg{err: err}
				}
				if res.Remote == "" {
					return syncDoneMsg{msg: i18n.T("本地 INDEX.md 已刷新（未绑定远端）", "Local index refreshed (no remote)")}
				}
				return syncDoneMsg{msg: i18n.T("已同步至 ", "Synced with ") + ShortRemote(res.Remote)}
			}
		}
	}
	return m, nil
}

func (m tuiModel) View() string {
	frameW := maxInt(84, m.width-2)
	oauthSummary := summarizeOAuthHeader(m.allMetas, m.healthMap)
	header := HeaderBar(m.version, m.status.Unlocked, m.status.EntryCount, m.status.Remote, oauthSummary, frameW)

	bodyH := maxInt(20, m.height-6)

	var body string
	switch m.mode {
	case modeDoctor:
		body = RenderDoctorTable(m.doctorRows, frameW)
	case modeAudit:
		body = RenderAuditTable(m.allAudit, frameW)
	default:
		body = m.renderBrowseDashboard(frameW, bodyH)
	}

	var footerLine string
	if m.toast != "" {
		if m.toastErr {
			footerLine = ErrorStyle.Render("▎ " + m.toast)
		} else {
			footerLine = SuccessStyle.Render("▎ " + m.toast)
		}
	} else {
		footerLine = m.renderKeycapBar()
	}

	return lipgloss.JoinVertical(lipgloss.Left, header, "", body, "", footerLine)
}

func (m tuiModel) renderBrowseDashboard(frameW, bodyH int) string {
	sp := CurrentSpec()
	leftOuterW := maxInt(36, minInt(44, frameW*36/100))
	rightOuterW := maxInt(48, frameW-leftOuterW-2)

	leftInnerW := leftOuterW - 4
	rightInnerW := rightOuterW - 6

	// ── Left Pane: Seamless Search Well + Themed Category Tabs + Aligned List + Counter ──
	promptCol := ColorPink
	if sp.Name == ThemeGruvbox {
		promptCol = ColorOrange
	} else if sp.Name == ThemeFlexoki {
		promptCol = ColorCoral
	} else if sp.MonoMode {
		promptCol = ColorText
	} else if sp.Name == ThemeMocha {
		promptCol = ColorViolet
	}
	renderSearchWell := func(bg lipgloss.Color, content string) string {
		edge := lipgloss.NewStyle().Background(bg).Render(" ")
		prompt := lipgloss.NewStyle().Bold(true).Foreground(promptCol).Background(bg).Render("❯ ")
		body := TruncateVisual(content, leftInnerW-4)
		padW := maxInt(0, leftInnerW-2-lipgloss.Width(prompt)-lipgloss.Width(body))
		pad := lipgloss.NewStyle().Background(bg).Render(strings.Repeat(" ", padW))
		return edge + prompt + body + pad + edge
	}
	var searchBar string
	if m.filtering {
		searchBar = renderSearchWell(ColorSurfaceHi, lipgloss.NewStyle().Foreground(ColorText).Background(ColorSurfaceHi).Render(m.filterIn.View()))
	} else if m.filterIn.Value() != "" {
		searchBar = renderSearchWell(ColorSurface, lipgloss.NewStyle().Foreground(ColorText).Background(ColorSurface).Render(m.filterIn.Value()))
	} else {
		searchBar = renderSearchWell(ColorSurfaceWell, lipgloss.NewStyle().Foreground(ColorDim).Background(ColorSurfaceWell).Render(i18n.T("按 / 搜索凭证、标签或变量名", "Press / to search entries...")))
	}

	var tabChips []string
	for idx, tb := range browseTabs {
		lbl := i18n.T(tb.labelZH, tb.labelEN)
		if idx == m.tabIdx {
			tabChips = append(tabChips, lipgloss.NewStyle().Bold(true).Foreground(sp.ActiveTabFG).Background(sp.ActiveTabBG).Padding(0, 1).Render(lbl))
		} else {
			if (sp.BadgeStyle == BadgeSolidCandy || sp.IsLight) && !sp.MonoMode && tb.kind != "" {
				tabChips = append(tabChips, lipgloss.NewStyle().Foreground(KindColor(tb.kind)).Render(lbl))
			} else {
				tabChips = append(tabChips, lipgloss.NewStyle().Foreground(ColorDim).Render(lbl))
			}
		}
	}
	tabsLine := TruncateVisual(strings.Join(tabChips, " "), leftInnerW)
	sepLine := lipgloss.NewStyle().Foreground(ColorBorder).Render(strings.Repeat("─", leftInnerW))

	listLines := []string{searchBar, tabsLine, sepLine}

	innerContentH := maxInt(14, bodyH-2)
	maxRows := maxInt(4, innerContentH-5)

	selBarCol := ColorPink
	if sp.Name == ThemeGruvbox {
		selBarCol = ColorOrange
	} else if sp.Name == ThemeFlexoki {
		selBarCol = ColorSky
	} else if sp.MonoMode {
		selBarCol = ColorText
	} else if sp.Name == ThemeMocha {
		selBarCol = ColorViolet
	}

	if len(m.filtered) == 0 {
		listLines = append(listLines, "")
		listLines = append(listLines, MutedStyle.Render("  "+i18n.T("无匹配凭证，按 a 新增", "No matching entries. Press 'a'.")))
	} else {
		start := 0
		if m.cursor >= maxRows {
			start = m.cursor - maxRows + 1
		}
		end := minInt(len(m.filtered), start+maxRows)
		for i := start; i < end; i++ {
			item := m.filtered[i]
			badge := KindBadge(item.Kind) // always 6 cols exact!
			scopeStr := ScopeTagCompact(item.Scope)
			scopeW := lipgloss.Width(scopeStr)

			idMaxW := maxInt(8, leftInnerW-2-6-1-scopeW-2)
			idText := TruncateVisual(item.ID, idMaxW)

			if i == m.cursor {
				bar := lipgloss.NewStyle().Bold(true).Foreground(selBarCol).Background(ColorSurfaceHi).Render("┃ ")
				idFG := ColorText
				if sp.Name == ThemeCyberpunk {
					idFG = ColorCyan
				}
				idStyled := lipgloss.NewStyle().Bold(true).Foreground(idFG).Background(ColorSurfaceHi).Render(idText)
				spCell := lipgloss.NewStyle().Background(ColorSurfaceHi).Render(" ")
				leftPart := bar + badge + spCell + idStyled
				padW := maxInt(1, leftInnerW-lipgloss.Width(leftPart)-scopeW-1)
				scFG := scopeColorFor(item.Scope)
				if sp.MonoMode {
					scFG = ColorSubtle
				}
				scopeHi := lipgloss.NewStyle().Bold(!sp.MonoMode).Foreground(scFG).Background(ColorSurfaceHi).Render(i18n.ScopeLabel(string(item.Scope)))
				rightPart := lipgloss.NewStyle().Background(ColorSurfaceHi).Render(strings.Repeat(" ", padW)) +
					scopeHi +
					lipgloss.NewStyle().Background(ColorSurfaceHi).Render(" ")
				listLines = append(listLines, leftPart+rightPart)
			} else {
				idStyled := lipgloss.NewStyle().Foreground(ColorSubtle).Render(idText)
				leftPart := "  " + badge + " " + idStyled
				padW := maxInt(1, leftInnerW-lipgloss.Width(leftPart)-scopeW-1)
				listLines = append(listLines, leftPart+strings.Repeat(" ", padW)+scopeStr+" ")
			}
		}
	}

	// Pad list to pin counter cleanly at the bottom of the equal-height left pane.
	for len(listLines) < innerContentH-2 {
		listLines = append(listLines, "")
	}
	counterText := i18n.T(
		fmt.Sprintf("%s 第 %d / %d 项  ·  Tab 切分类", sp.LogoGlyph, minInt(m.cursor+1, len(m.filtered)), len(m.filtered)),
		fmt.Sprintf("%s %d / %d entries  ·  Tab filter", sp.LogoGlyph, minInt(m.cursor+1, len(m.filtered)), len(m.filtered)),
	)
	listLines = append(listLines, sepLine)
	if sp.BadgeStyle == BadgeSolidCandy {
		cntCol := ColorOrchid
		if sp.Name == ThemeGruvbox {
			cntCol = ColorAmber
		} else if sp.Name == ThemeCyberpunk {
			cntCol = ColorCyan
		}
		listLines = append(listLines, lipgloss.NewStyle().Foreground(cntCol).Render(" "+TruncateVisual(counterText, leftInnerW-1)))
	} else {
		listLines = append(listLines, MutedStyle.Render(" "+TruncateVisual(counterText, leftInnerW-1)))
	}

	leftBox := lipgloss.NewStyle().
		Border(sp.Border).
		BorderForeground(ColorBorder).
		Padding(0, 1).
		Width(leftOuterW - 2).
		Height(innerContentH).
		Render(strings.Join(listLines[:innerContentH], "\n"))

	// ── Right Pane: Single Unified Card (EXACT same height as Left Pane) ──
	var rightLines []string
	if sel := m.selectedMeta(); sel != nil {
		if m.revealed && m.revealedEn != nil {
			rightLines = BuildSkillDetailLines(*sel, m.healthMap[sel.ID], nil, rightInnerW)
			rightLines = append(rightLines, "")
			rightLines = append(rightLines, buildRevealedSection(m.revealedEn, rightInnerW)...)
		} else {
			rightLines = BuildSkillDetailLines(*sel, m.healthMap[sel.ID], m.auditRows, rightInnerW)
		}
	} else {
		rightLines = []string{
			SectionTitle(sp.LogoGlyph + " " + i18n.T("Vault 已就绪", "Vault Ready")),
			"",
			SubtitleStyle.Render(i18n.T(
				"按 [a] 打开彩色表单存入第一条凭证，\n或在终端运行 `credmap set` 快速录入。",
				"Press [a] to add your first credential with a Charm form,\nor run `credmap set` from your shell.",
			)),
		}
	}

	rightContentH := maxInt(14, innerContentH-2)
	if len(rightLines) > rightContentH-2 {
		rightLines = rightLines[:rightContentH-2]
	}
	for len(rightLines) < rightContentH-2 {
		rightLines = append(rightLines, "")
	}
	rightLines = append(rightLines, lipgloss.NewStyle().Foreground(ColorBorder).Render(strings.Repeat("─", rightInnerW)))
	if sp.GradientEnabled && len(sp.CoolStops) > 0 {
		encLeft := GradientText(sp.LogoGlyph+" age X25519 + ChaCha20-Poly1305", sp.CoolStops, false)
		encRight := MutedStyle.Render("  ·  ") + lipgloss.NewStyle().Foreground(ColorPink).Render(i18n.T("按 [r] 解密并记入审计", "Press [r] to reveal & audit"))
		rightLines = append(rightLines, TruncateVisual(encLeft+encRight, rightInnerW))
	} else if sp.IsLight {
		encLeft := lipgloss.NewStyle().Foreground(ColorCyan).Render(sp.LogoGlyph + " age X25519 + ChaCha20-Poly1305")
		encRight := MutedStyle.Render("  ·  ") + lipgloss.NewStyle().Foreground(ColorSubtle).Render(i18n.T("按 [r] 解密并记入审计", "Press [r] to reveal & audit"))
		rightLines = append(rightLines, TruncateVisual(encLeft+encRight, rightInnerW))
	} else {
		encFooter := i18n.T(
			sp.LogoGlyph+" age X25519 + ChaCha20-Poly1305  ·  按 [r] 解密并记入审计",
			sp.LogoGlyph+" age X25519 + ChaCha20-Poly1305  ·  Press [r] to reveal & audit",
		)
		rightLines = append(rightLines, MutedStyle.Render(TruncateVisual(encFooter, rightInnerW)))
	}

	rightBox := lipgloss.NewStyle().
		Border(sp.ActiveBorder).
		BorderForeground(ColorActiveBorder).
		Padding(1, 2).
		Width(rightOuterW - 2).
		Height(innerContentH).
		Render(strings.Join(rightLines, "\n"))

	return lipgloss.JoinHorizontal(lipgloss.Top, leftBox, "  ", rightBox)
}

func scopeColorFor(s model.Scope) lipgloss.Color {
	switch s {
	case model.ScopePersonal:
		return ColorMint
	case model.ScopeWork:
		return ColorCoral
	case model.ScopeShared:
		return ColorAmber
	default:
		return ColorSubtle
	}
}

func (m tuiModel) renderKeycapBar() string {
	switch m.mode {
	case modeDoctor:
		return strings.Join([]string{
			KeycapColor("o / esc", i18n.T("返回凭证库", "back"), ColorCyan),
			KeycapColor("s", i18n.T("同步", "sync"), ColorMint),
			KeycapColor("q", i18n.T("退出", "quit"), ColorSubtle),
		}, "   ")
	case modeAudit:
		return strings.Join([]string{
			KeycapColor("l / esc", i18n.T("返回凭证库", "back"), ColorCyan),
			KeycapColor("s", i18n.T("同步", "sync"), ColorMint),
			KeycapColor("q", i18n.T("退出", "quit"), ColorSubtle),
		}, "   ")
	default:
		return strings.Join([]string{
			KeycapColor("↑↓", i18n.T("移动", "move"), ColorCyan),
			KeycapColor("Tab", i18n.T("分类", "tab"), ColorSky),
			KeycapColor("/", i18n.T("搜索", "find"), ColorAmber),
			KeycapColor("r", i18n.T("解密", "reveal"), ColorPink),
			KeycapColor("a", i18n.T("新增", "add"), ColorMint),
			KeycapColor("o", i18n.T("体检", "doctor"), ColorOrange),
			KeycapColor("l", i18n.T("审计", "audit"), ColorViolet),
			KeycapColor("s", i18n.T("同步", "sync"), ColorBlue),
			KeycapColor("q", i18n.T("退出", "quit"), ColorSubtle),
		}, "  ")
	}
}

func buildRevealedSection(entry *model.Entry, innerW int) []string {
	sp := CurrentSpec()
	title := i18n.T(" "+sp.LogoGlyph+" 已解密载荷（已写入审计） ", " "+sp.LogoGlyph+" Decrypted Payload (Audited) ")
	remDash := maxInt(4, innerW-lipgloss.Width(title)-2)
	divider := lipgloss.NewStyle().Foreground(ColorAmber).Render("──") +
		WarnStyle.Render(title) +
		lipgloss.NewStyle().Foreground(ColorAmber).Render(strings.Repeat("─", remDash))

	lines := []string{divider}
	p := entry.Payload
	switch entry.Meta.Kind {
	case model.KindEnv:
		keys := make([]string, 0, len(p.Env))
		for k := range p.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			lines = append(lines, TruncateVisual(KeyStyle.Render(k)+"="+p.Env[k], innerW))
		}
	case model.KindPassword:
		if p.Username != "" {
			lines = append(lines, KeyStyle.Render("username: ")+p.Username)
		}
		if p.Password != "" {
			lines = append(lines, KeyStyle.Render("password: ")+p.Password)
		}
		if p.URL != "" {
			lines = append(lines, KeyStyle.Render("url:      ")+p.URL)
		}
	case model.KindFile, model.KindOAuth:
		if p.FileContent != "" {
			for i, ln := range strings.Split(p.FileContent, "\n") {
				if i >= 5 {
					lines = append(lines, MutedStyle.Render("…"))
					break
				}
				lines = append(lines, TruncateVisual(ln, innerW))
			}
		} else if len(p.Env) > 0 {
			for k, v := range p.Env {
				lines = append(lines, TruncateVisual(KeyStyle.Render(k)+"="+v, innerW))
			}
		}
	case model.KindMCP:
		if p.MCP != nil {
			lines = append(lines, KeyStyle.Render("transport: ")+p.MCP.Transport)
			if p.MCP.URL != "" {
				lines = append(lines, KeyStyle.Render("url:       ")+p.MCP.URL)
			}
			for k, v := range p.MCP.Headers {
				lines = append(lines, TruncateVisual(KeyStyle.Render("header."+k+": ")+v, innerW))
			}
		}
	}
	return lines
}
