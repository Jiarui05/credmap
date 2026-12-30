package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/Jiarui05/credmap/internal/audit"
	"github.com/Jiarui05/credmap/internal/i18n"
	"github.com/Jiarui05/credmap/internal/model"
	"github.com/Jiarui05/credmap/internal/vault"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func TestUniformBadgesAcrossAllSixThemes(t *testing.T) {
	defer SetTheme(ThemeBubblegum)
	if len(AllThemes) != 6 {
		t.Fatalf("expected 6 built-in themes, got %d", len(AllThemes))
	}
	for _, th := range AllThemes {
		SetTheme(th)
		sp := CurrentSpec()
		if sp.WindowBG == "" || sp.LogoGlyph == "" {
			t.Fatalf("theme=%s missing required spec fields", th)
		}
		if w := lipgloss.Width(sp.LogoGlyph); w != 1 {
			t.Fatalf("theme=%s LogoGlyph %q visual width = %d, want exact 1 to avoid terminal border drift", th, sp.LogoGlyph, w)
		}
		for _, k := range model.AllKinds {
			got := lipgloss.Width(KindBadge(k))
			if got != 6 {
				t.Fatalf("theme=%s KindBadge(%q) visual width = %d, want exact 6", th, k, got)
			}
		}
		for _, act := range []string{"renew", "apply", "run", "mcp-sync", "inject", "get", "set", "unlock", "delete"} {
			got := lipgloss.Width(ActionBadge(act))
			if got != 10 {
				t.Fatalf("theme=%s ActionBadge(%q) visual width = %d, want exact 10", th, act, got)
			}
		}
		if ruleW := lipgloss.Width(GradientRule(90)); ruleW != 90 {
			t.Fatalf("theme=%s GradientRule(90) width = %d, want 90", th, ruleW)
		}
	}
}

func TestGradientPrimitivesPreserveWidth(t *testing.T) {
	defer SetTheme(ThemeBubblegum)
	SetTheme(ThemeBubblegum)

	txt := GradientText("✦ 泡泡糖 credmap", BubblegumStops, true)
	if got, want := lipgloss.Width(txt), lipgloss.Width("✦ 泡泡糖 credmap"); got != want {
		t.Fatalf("GradientText CJK width = %d, want %d", got, want)
	}
	if bar := GradientBar(5, 8, BubblegumCoolStop, ColorBorder); lipgloss.Width(bar) != 8 {
		t.Fatalf("GradientBar(5,8) width = %d, want 8", lipgloss.Width(bar))
	}

	hl := HighlightCommand("credmap run --use tavily -- python3 fetch.py")
	if !strings.Contains(ansi.Strip(hl), "$ credmap run --use tavily -- python3 fetch.py") {
		t.Fatalf("unexpected HighlightCommand plain text: %q", ansi.Strip(hl))
	}
	chip := TagChip("cloudflare")
	if !strings.Contains(ansi.Strip(chip), "#cloudflare") {
		t.Fatalf("unexpected TagChip text: %q", ansi.Strip(chip))
	}
}

func TestThemeResolutionAllSixSchools(t *testing.T) {
	defer SetTheme(ThemeBubblegum)
	cases := []struct {
		flag, cfg string
		want      Theme
	}{
		{"", "", ThemeBubblegum},
		{"mocha", "", ThemeMocha},
		{"cyberpunk", "", ThemeCyberpunk},
		{"gruvbox", "", ThemeGruvbox},
		{"swiss", "", ThemeSwiss},
		{"flexoki", "", ThemeFlexoki},
		{"", "flexoki", ThemeFlexoki},
		{"paper", "", ThemeFlexoki},
		{"minimal", "", ThemeSwiss},
	}
	for _, tc := range cases {
		if got := ResolveTheme(tc.flag, tc.cfg); got != tc.want {
			t.Fatalf("ResolveTheme(%q, %q) = %q, want %q", tc.flag, tc.cfg, got, tc.want)
		}
	}
	if !SpecFor(ThemeFlexoki).IsLight {
		t.Fatal("expected flexoki theme to be marked IsLight")
	}
	if !SpecFor(ThemeSwiss).MonoMode {
		t.Fatal("expected swiss theme to be marked MonoMode")
	}
}

func TestBilingualRenderingAndCJKAlignmentAllSixThemes(t *testing.T) {
	defer SetTheme(ThemeBubblegum)
	if got := lipgloss.Width(PadRightVisual("环境变量", 12)); got != 12 {
		t.Fatalf("PadRightVisual CJK width = %d, want 12", got)
	}
	if got := lipgloss.Width(TruncateVisual("这是一个非常非常长的中文标题测试字符串", 14)); got > 14 {
		t.Fatalf("TruncateVisual CJK width = %d, want <= 14", got)
	}

	st := vault.Status{Initialized: true, Unlocked: true, EntryCount: 2, Remote: "https://github.com/Jiarui05/credmap-vault.git"}
	metas := []model.Meta{
		{ID: "tavily", Name: "Tavily 搜索", Kind: model.KindEnv, Scope: model.ScopePersonal, Summary: "AI 搜索接口密钥", EnvKeys: []string{"TAVILY_API_KEY"}, Tags: []string{"api", "search"}, UsageHint: "credmap run --use tavily -- python3 search.py"},
		{ID: "lark-oauth", Name: "飞书 OAuth", Kind: model.KindOAuth, Scope: model.ScopeWork, Summary: "飞书 CLI 7 天滑动会话", Warnings: []string{"请勿混用个人与工作账号"}},
	}
	rem := int64((6*24 + 23) * 3600)
	exp := time.Now().Add(time.Duration(rem) * time.Second)
	reports := []vault.HealthReport{
		{EntryID: "lark-oauth", Name: "飞书 OAuth", Status: vault.HealthHealthy, ExpiresAt: &exp, RemainingSec: &rem, LeaderHost: "prod-vps", IsLeader: true, Source: "status_cmd", PingConfigured: true},
	}
	events := []audit.Event{
		{Timestamp: time.Now().Format(time.RFC3339), Action: "run", Entry: "tavily", Actor: "agent:agy", Host: "prod-vps", Cmd: "python3", OK: true},
	}

	for _, th := range AllThemes {
		SetTheme(th)

		i18n.Set(i18n.LangZH)
		idxZH := ansi.Strip(RenderIndexTable("v0.2.0", st, metas, map[string]*vault.HealthReport{"lark-oauth": &reports[0]}, 112))
		if !strings.Contains(idxZH, "已解锁") || !strings.Contains(idxZH, "用途说明") {
			t.Fatalf("theme=%s expected Chinese labels in index table:\n%s", th, idxZH)
		}
		cardZH := ansi.Strip(RenderSkillCard(metas[0], nil, events, 96))
		if !strings.Contains(cardZH, "Tavily 搜索") || !strings.Contains(cardZH, "#search") {
			t.Fatalf("theme=%s expected Chinese Skill card:\n%s", th, cardZH)
		}
		docZH := ansi.Strip(RenderDoctorTable(reports, 108))
		if !strings.Contains(docZH, "OAuth 生命周期体检") || !strings.Contains(docZH, "6天23小时") {
			t.Fatalf("theme=%s expected Chinese OAuth doctor output:\n%s", th, docZH)
		}
		audZH := ansi.Strip(RenderAuditTable(events, 108))
		if !strings.Contains(audZH, "跨端读取与变更审计") || !strings.Contains(audZH, "调用方") {
			t.Fatalf("theme=%s expected Chinese audit output:\n%s", th, audZH)
		}

		i18n.Set(i18n.LangEN)
		idxEN := ansi.Strip(RenderIndexTable("v0.2.0", st, metas, nil, 112))
		if !strings.Contains(idxEN, "UNLOCKED") || !strings.Contains(idxEN, "SUMMARY") {
			t.Fatalf("theme=%s expected English labels in index table:\n%s", th, idxEN)
		}
	}
}
