package ui

import (
	"fmt"
	"hash/fnv"
	"math"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Jiarui05/credmap/internal/audit"
	"github.com/Jiarui05/credmap/internal/i18n"
	"github.com/Jiarui05/credmap/internal/model"
	"github.com/Jiarui05/credmap/internal/vault"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"
)

// Theme identifies one of credmap's 6 built-in CLI/TUI aesthetic schools.
type Theme string

const (
	ThemeBubblegum Theme = "bubblegum" // Charmbracelet Pop-Candy neon pastel gradient (default)
	ThemeMocha     Theme = "mocha"     // Catppuccin Mocha soft dark comfort
	ThemeCyberpunk Theme = "cyberpunk" // btop++ / Synthwave hard-edged neon HUD
	ThemeGruvbox   Theme = "gruvbox"   // Gruvbox Dark retro warm analog workbench
	ThemeSwiss     Theme = "swiss"     // Vercel / Linear / Claude Code 90% monochrome minimalism
	ThemeFlexoki   Theme = "flexoki"   // Flexoki Light warm paper & letterpress ink
)

// AllThemes lists all 6 built-in aesthetic schools in showcase order.
var AllThemes = []Theme{
	ThemeBubblegum,
	ThemeMocha,
	ThemeCyberpunk,
	ThemeGruvbox,
	ThemeSwiss,
	ThemeFlexoki,
}

// BadgeMode controls how kind, action, and status pills are drawn for each aesthetic school.
type BadgeMode int

const (
	BadgeSolidCandy BadgeMode = iota // Solid luminous fill + deep ink bold text
	BadgeSoftTint                    // Dark muted tint fill + pastel colored text
	BadgeMonoSwiss                   // Monochrome slate fill + crisp white/silver text
	BadgePaperStamp                  // Warm light paper wash + rich dark printing-ink text
)

// ThemeSpec captures the full visual grammar (geometry, color discipline, gradient behavior) of a theme.
type ThemeSpec struct {
	Name            Theme
	WindowBG        string
	WindowBorder    string
	IsLight         bool
	MonoMode        bool
	Border          lipgloss.Border
	ActiveBorder    lipgloss.Border
	RuleChar        string
	LogoGlyph       string
	GradientEnabled bool
	GradientStops   []string
	TitleStops      []string
	WarmStops       []string
	CoolStops       []string
	BadgeStyle      BadgeMode
	ColorfulTags    bool
	ColorfulKeycaps bool
	ActiveTabFG     lipgloss.Color
	ActiveTabBG     lipgloss.Color

	// Core palette tokens
	Pink, Orchid, Violet, ActiveBorderCol, Indigo  lipgloss.Color
	Cyan, Sky, Blue, Mint, Lime                    lipgloss.Color
	Amber, Orange, Coral, Ink                      lipgloss.Color
	Text, Subtle, Dim, BorderCol                   lipgloss.Color
	Surface, SurfaceHi, SurfaceWell                lipgloss.Color
	TintMint, TintSky, TintViolet                  lipgloss.Color
	TintAmber, TintCoral, TintPink                 lipgloss.Color
	// High-contrast ink foregrounds for light paper stamps (BadgePaperStamp)
	StampMintFG, StampSkyFG, StampVioletFG         lipgloss.Color
	StampAmberFG, StampCoralFG, StampPinkFG        lipgloss.Color
	StampOrangeFG, StampBlueFG, StampLimeFG        lipgloss.Color
}

var themeCatalog = map[Theme]ThemeSpec{
	ThemeBubblegum: {
		Name:            ThemeBubblegum,
		WindowBG:        "#141022",
		WindowBorder:    "#8C5CD6",
		Border:          lipgloss.RoundedBorder(),
		ActiveBorder:    lipgloss.RoundedBorder(),
		RuleChar:        "━",
		LogoGlyph:       "✦",
		GradientEnabled: true,
		GradientStops:   []string{"#FF6AC1", "#D875FF", "#64B5FF", "#4CE8FF", "#4DFFAD"},
		TitleStops:      []string{"#FF74CE", "#D88CFF", "#7CE8FF"},
		WarmStops:       []string{"#FFD166", "#FF9F68", "#FF6B9D"},
		CoolStops:       []string{"#4DFFAD", "#4CE8FF", "#C77DFF"},
		BadgeStyle:      BadgeSolidCandy,
		ColorfulTags:    true,
		ColorfulKeycaps: true,
		ActiveTabFG:     lipgloss.Color("#141022"),
		ActiveTabBG:     lipgloss.Color("#FF6AC1"),

		Pink:            lipgloss.Color("#FF6AC1"),
		Orchid:          lipgloss.Color("#D875FF"),
		Violet:          lipgloss.Color("#C77DFF"),
		ActiveBorderCol: lipgloss.Color("#E07BFF"),
		Indigo:          lipgloss.Color("#9E8CFF"),
		Cyan:            lipgloss.Color("#4CE8FF"),
		Sky:             lipgloss.Color("#5CE1FF"),
		Blue:            lipgloss.Color("#64B5FF"),
		Mint:            lipgloss.Color("#4DFFAD"),
		Lime:            lipgloss.Color("#A3FF70"),
		Amber:           lipgloss.Color("#FFD166"),
		Orange:          lipgloss.Color("#FF9F68"),
		Coral:           lipgloss.Color("#FF6B9D"),
		Ink:             lipgloss.Color("#141022"),

		Text:        lipgloss.Color("#FAF5FF"),
		Subtle:      lipgloss.Color("#C7BBE0"),
		Dim:         lipgloss.Color("#8577A8"),
		BorderCol:   lipgloss.Color("#5D4A8C"),
		Surface:     lipgloss.Color("#231C3A"),
		SurfaceHi:   lipgloss.Color("#312352"),
		SurfaceWell: lipgloss.Color("#1C1632"),

		TintMint:   lipgloss.Color("#15352C"),
		TintSky:    lipgloss.Color("#162F42"),
		TintViolet: lipgloss.Color("#2B1E4A"),
		TintAmber:  lipgloss.Color("#382A16"),
		TintCoral:  lipgloss.Color("#3C1B2E"),
		TintPink:   lipgloss.Color("#3B1A3B"),
	},

	ThemeMocha: {
		Name:            ThemeMocha,
		WindowBG:        "#1E1E2E",
		WindowBorder:    "#45475A",
		Border:          lipgloss.RoundedBorder(),
		ActiveBorder:    lipgloss.RoundedBorder(),
		RuleChar:        "─",
		LogoGlyph:       "◈",
		GradientEnabled: false,
		WarmStops:       []string{"#F9E2AF", "#FAB387"},
		CoolStops:       []string{"#A6E3A1", "#89DCEB"},
		BadgeStyle:      BadgeSoftTint,
		ColorfulTags:    false,
		ColorfulKeycaps: false,
		ActiveTabFG:     lipgloss.Color("#1E1E2E"),
		ActiveTabBG:     lipgloss.Color("#B4BEFE"),

		Pink:            lipgloss.Color("#F5C2E7"),
		Orchid:          lipgloss.Color("#CBA6F7"),
		Violet:          lipgloss.Color("#B4BEFE"),
		ActiveBorderCol: lipgloss.Color("#B4BEFE"),
		Indigo:          lipgloss.Color("#89B4FA"),
		Cyan:            lipgloss.Color("#89DCEB"),
		Sky:             lipgloss.Color("#74C7EC"),
		Blue:            lipgloss.Color("#89B4FA"),
		Mint:            lipgloss.Color("#A6E3A1"),
		Lime:            lipgloss.Color("#A6E3A1"),
		Amber:           lipgloss.Color("#F9E2AF"),
		Orange:          lipgloss.Color("#FAB387"),
		Coral:           lipgloss.Color("#F38BA8"),
		Ink:             lipgloss.Color("#11111B"),

		Text:        lipgloss.Color("#CDD6F4"),
		Subtle:      lipgloss.Color("#A6ADC8"),
		Dim:         lipgloss.Color("#6C7086"),
		BorderCol:   lipgloss.Color("#45475A"),
		Surface:     lipgloss.Color("#313244"),
		SurfaceHi:   lipgloss.Color("#2D2E42"),
		SurfaceWell: lipgloss.Color("#181825"),

		TintMint:   lipgloss.Color("#1F332B"),
		TintSky:    lipgloss.Color("#1C2E3F"),
		TintViolet: lipgloss.Color("#2B2642"),
		TintAmber:  lipgloss.Color("#383123"),
		TintCoral:  lipgloss.Color("#3B232D"),
		TintPink:   lipgloss.Color("#382436"),
	},

	ThemeCyberpunk: {
		Name:            ThemeCyberpunk,
		WindowBG:        "#0B0C18",
		WindowBorder:    "#FF2A85",
		Border:          lipgloss.NormalBorder(),
		ActiveBorder:    lipgloss.NormalBorder(),
		RuleChar:        "━",
		LogoGlyph:       "»",
		GradientEnabled: true,
		GradientStops:   []string{"#FF2A85", "#B026FF", "#00F0FF"},
		TitleStops:      []string{"#00F0FF", "#70F8FF", "#FF2A85"},
		WarmStops:       []string{"#FFE600", "#FF6B00", "#FF2A85"},
		CoolStops:       []string{"#39FF14", "#00F0FF", "#B026FF"},
		BadgeStyle:      BadgeSolidCandy,
		ColorfulTags:    true,
		ColorfulKeycaps: true,
		ActiveTabFG:     lipgloss.Color("#070812"),
		ActiveTabBG:     lipgloss.Color("#00F0FF"),

		Pink:            lipgloss.Color("#FF2A85"),
		Orchid:          lipgloss.Color("#D45BFF"),
		Violet:          lipgloss.Color("#C76BFF"),
		ActiveBorderCol: lipgloss.Color("#00F0FF"),
		Indigo:          lipgloss.Color("#6D8BFF"),
		Cyan:            lipgloss.Color("#00F0FF"),
		Sky:             lipgloss.Color("#38E8FF"),
		Blue:            lipgloss.Color("#3DA9FF"),
		Mint:            lipgloss.Color("#39FF14"),
		Lime:            lipgloss.Color("#7CFF3A"),
		Amber:           lipgloss.Color("#FFE600"),
		Orange:          lipgloss.Color("#FF7A00"),
		Coral:           lipgloss.Color("#FF2A85"),
		Ink:             lipgloss.Color("#070812"),

		Text:        lipgloss.Color("#EAFBFF"),
		Subtle:      lipgloss.Color("#9AA9D6"),
		Dim:         lipgloss.Color("#576696"),
		BorderCol:   lipgloss.Color("#2D3A6E"),
		Surface:     lipgloss.Color("#131730"),
		SurfaceHi:   lipgloss.Color("#1A2145"),
		SurfaceWell: lipgloss.Color("#10142A"),

		TintMint:   lipgloss.Color("#0E2E14"),
		TintSky:    lipgloss.Color("#0C2C3B"),
		TintViolet: lipgloss.Color("#261242"),
		TintAmber:  lipgloss.Color("#332D08"),
		TintCoral:  lipgloss.Color("#3B0F26"),
		TintPink:   lipgloss.Color("#3B0F26"),
	},

	ThemeGruvbox: {
		Name:            ThemeGruvbox,
		WindowBG:        "#1D2021",
		WindowBorder:    "#665C54",
		Border:          lipgloss.NormalBorder(),
		ActiveBorder:    lipgloss.NormalBorder(),
		RuleChar:        "═",
		LogoGlyph:       "▸",
		GradientEnabled: false,
		WarmStops:       []string{"#FABD2F", "#FE8019", "#FB4934"},
		CoolStops:       []string{"#B8BB26", "#8EC07C"},
		BadgeStyle:      BadgeSolidCandy,
		ColorfulTags:    true,
		ColorfulKeycaps: true,
		ActiveTabFG:     lipgloss.Color("#1D2021"),
		ActiveTabBG:     lipgloss.Color("#FE8019"),

		Pink:            lipgloss.Color("#D3869B"),
		Orchid:          lipgloss.Color("#D3869B"),
		Violet:          lipgloss.Color("#D3869B"),
		ActiveBorderCol: lipgloss.Color("#FE8019"),
		Indigo:          lipgloss.Color("#83A598"),
		Cyan:            lipgloss.Color("#8EC07C"),
		Sky:             lipgloss.Color("#83A598"),
		Blue:            lipgloss.Color("#83A598"),
		Mint:            lipgloss.Color("#B8BB26"),
		Lime:            lipgloss.Color("#B8BB26"),
		Amber:           lipgloss.Color("#FABD2F"),
		Orange:          lipgloss.Color("#FE8019"),
		Coral:           lipgloss.Color("#FB4934"),
		Ink:             lipgloss.Color("#1D2021"),

		Text:        lipgloss.Color("#EBDBB2"),
		Subtle:      lipgloss.Color("#BDAE93"),
		Dim:         lipgloss.Color("#928374"),
		BorderCol:   lipgloss.Color("#504945"),
		Surface:     lipgloss.Color("#282828"),
		SurfaceHi:   lipgloss.Color("#3C3836"),
		SurfaceWell: lipgloss.Color("#282828"),

		TintMint:   lipgloss.Color("#30331A"),
		TintSky:    lipgloss.Color("#22302B"),
		TintViolet: lipgloss.Color("#38262E"),
		TintAmber:  lipgloss.Color("#3D3018"),
		TintCoral:  lipgloss.Color("#3E1E1B"),
		TintPink:   lipgloss.Color("#38262E"),
	},

	ThemeSwiss: {
		Name:            ThemeSwiss,
		WindowBG:        "#0A0A0A",
		WindowBorder:    "#2B2B2B",
		MonoMode:        true,
		Border:          lipgloss.NormalBorder(),
		ActiveBorder:    lipgloss.NormalBorder(),
		RuleChar:        "─",
		LogoGlyph:       "■",
		GradientEnabled: false,
		WarmStops:       []string{"#EAB308", "#EAB308"},
		CoolStops:       []string{"#22C55E", "#22C55E"},
		BadgeStyle:      BadgeMonoSwiss,
		ColorfulTags:    false,
		ColorfulKeycaps: false,
		ActiveTabFG:     lipgloss.Color("#0A0A0A"),
		ActiveTabBG:     lipgloss.Color("#FAFAFA"),

		// 90% achromatic scale; ONLY Mint(#22C55E), Amber(#EAB308), Coral(#EF4444) carry signal color.
		Pink:            lipgloss.Color("#FAFAFA"),
		Orchid:          lipgloss.Color("#D4D4D4"),
		Violet:          lipgloss.Color("#E5E5E5"),
		ActiveBorderCol: lipgloss.Color("#525252"),
		Indigo:          lipgloss.Color("#A3A3A3"),
		Cyan:            lipgloss.Color("#E5E5E5"),
		Sky:             lipgloss.Color("#D4D4D4"),
		Blue:            lipgloss.Color("#D4D4D4"),
		Mint:            lipgloss.Color("#22C55E"),
		Lime:            lipgloss.Color("#22C55E"),
		Amber:           lipgloss.Color("#EAB308"),
		Orange:          lipgloss.Color("#D4D4D4"),
		Coral:           lipgloss.Color("#EF4444"),
		Ink:             lipgloss.Color("#0A0A0A"),

		Text:        lipgloss.Color("#FAFAFA"),
		Subtle:      lipgloss.Color("#A3A3A3"),
		Dim:         lipgloss.Color("#666666"),
		BorderCol:   lipgloss.Color("#262626"),
		Surface:     lipgloss.Color("#161616"),
		SurfaceHi:   lipgloss.Color("#1C1C1C"),
		SurfaceWell: lipgloss.Color("#141414"),

		TintMint:   lipgloss.Color("#161616"),
		TintSky:    lipgloss.Color("#1A1A1A"),
		TintViolet: lipgloss.Color("#1A1A1A"),
		TintAmber:  lipgloss.Color("#241F0D"),
		TintCoral:  lipgloss.Color("#261212"),
		TintPink:   lipgloss.Color("#1A1A1A"),
	},

	ThemeFlexoki: {
		Name:            ThemeFlexoki,
		WindowBG:        "#FFFCF0",
		WindowBorder:    "#CECDC3",
		IsLight:         true,
		Border:          lipgloss.RoundedBorder(),
		ActiveBorder:    lipgloss.RoundedBorder(),
		RuleChar:        "─",
		LogoGlyph:       "❖",
		GradientEnabled: false,
		WarmStops:       []string{"#AD8301", "#BC5215", "#AF3029"},
		CoolStops:       []string{"#66800B", "#24837B", "#205EA6"},
		BadgeStyle:      BadgePaperStamp,
		ColorfulTags:    true,
		ColorfulKeycaps: true,
		ActiveTabFG:     lipgloss.Color("#FFFCF0"),
		ActiveTabBG:     lipgloss.Color("#100F0F"),

		// Rich Flexoki printing-ink accents (high contrast on #FFFCF0 warm paper)
		Pink:            lipgloss.Color("#A02F6F"), // Flexoki Magenta-600
		Orchid:          lipgloss.Color("#5E409D"), // Flexoki Purple-600
		Violet:          lipgloss.Color("#5E409D"), // Flexoki Purple-600
		ActiveBorderCol: lipgloss.Color("#205EA6"), // Flexoki Cobalt Blue-600
		Indigo:          lipgloss.Color("#205EA6"), // Flexoki Blue-600
		Cyan:            lipgloss.Color("#24837B"), // Flexoki Cyan-600
		Sky:             lipgloss.Color("#205EA6"), // Flexoki Blue-600
		Blue:            lipgloss.Color("#205EA6"),
		Mint:            lipgloss.Color("#66800B"), // Flexoki Moss Green-600
		Lime:            lipgloss.Color("#66800B"),
		Amber:           lipgloss.Color("#AD8301"), // Flexoki Ochre Yellow-600
		Orange:          lipgloss.Color("#BC5215"), // Flexoki Terracotta Orange-600
		Coral:           lipgloss.Color("#AF3029"), // Flexoki Vermilion Red-600
		Ink:             lipgloss.Color("#FFFCF0"),

		Text:        lipgloss.Color("#100F0F"), // Flexoki Black Ink
		Subtle:      lipgloss.Color("#403E3C"), // Flexoki Warm Charcoal (high contrast!)
		Dim:         lipgloss.Color("#6F6E69"), // Flexoki tx-2 (clearly legible on paper)
		BorderCol:   lipgloss.Color("#CECDC3"), // Flexoki ui-3 warm paper rule
		Surface:     lipgloss.Color("#F2F0E5"), // Flexoki bg-2 warm linen
		SurfaceHi:   lipgloss.Color("#E6E4D9"), // Flexoki ui warm sand highlight
		SurfaceWell: lipgloss.Color("#F2F0E5"), // Recessed warm linen code well

		// Soft risograph paper-wash fills
		TintMint:   lipgloss.Color("#E1ECC4"),
		TintSky:    lipgloss.Color("#D6E5F5"),
		TintViolet: lipgloss.Color("#E6DFF5"),
		TintAmber:  lipgloss.Color("#F5E7BD"),
		TintCoral:  lipgloss.Color("#F7D8D4"),
		TintPink:   lipgloss.Color("#F5D8E9"),

		// Deep dark ink foregrounds for >7:1 readability on paper stamps
		StampMintFG:   lipgloss.Color("#3A4F04"),
		StampSkyFG:    lipgloss.Color("#144278"),
		StampVioletFG: lipgloss.Color("#43297A"),
		StampAmberFG:  lipgloss.Color("#735300"),
		StampCoralFG:  lipgloss.Color("#8C1E18"),
		StampPinkFG:   lipgloss.Color("#7D1F55"),
		StampOrangeFG: lipgloss.Color("#8A3709"),
		StampBlueFG:   lipgloss.Color("#144278"),
		StampLimeFG:   lipgloss.Color("#3A4F04"),
	},
}

var activeTheme atomic.Value

func init() {
	activeTheme.Store(ThemeBubblegum)
	applyThemeStyles(ThemeBubblegum)
}

// ResolveTheme chooses the UI theme from: CLI flag > CREDMAP_THEME > config > default (bubblegum).
func ResolveTheme(flagVal, cfgVal string) Theme {
	for _, raw := range []string{flagVal, os.Getenv("CREDMAP_THEME"), cfgVal} {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "bubblegum", "pop", "candy", "charm":
			return ThemeBubblegum
		case "mocha", "catppuccin":
			return ThemeMocha
		case "cyberpunk", "cyber", "synthwave", "btop":
			return ThemeCyberpunk
		case "gruvbox", "retro", "warm":
			return ThemeGruvbox
		case "swiss", "mono", "minimal", "vercel", "linear":
			return ThemeSwiss
		case "flexoki", "light", "paper", "ink":
			return ThemeFlexoki
		}
	}
	return ThemeBubblegum
}

// SetTheme switches the active theme and refreshes exported palette variables and styles.
func SetTheme(t Theme) {
	if _, ok := themeCatalog[t]; !ok {
		t = ThemeBubblegum
	}
	activeTheme.Store(t)
	applyThemeStyles(t)
}

// CurrentTheme returns the active theme name.
func CurrentTheme() Theme {
	if v, ok := activeTheme.Load().(Theme); ok && v != "" {
		return v
	}
	return ThemeBubblegum
}

// CurrentSpec returns the full ThemeSpec for the active theme.
func CurrentSpec() ThemeSpec {
	if sp, ok := themeCatalog[CurrentTheme()]; ok {
		return sp
	}
	return themeCatalog[ThemeBubblegum]
}

// SpecFor returns the ThemeSpec for any named theme (falling back to bubblegum).
func SpecFor(t Theme) ThemeSpec {
	if sp, ok := themeCatalog[t]; ok {
		return sp
	}
	return themeCatalog[ThemeBubblegum]
}

// IsBubblegum reports whether the default Charmbracelet Bubblegum Pop theme is active.
func IsBubblegum() bool {
	return CurrentTheme() == ThemeBubblegum
}

// InitColorProfile enables 24-bit TrueColor when CLICOLOR_FORCE or COLORTERM=truecolor is set,
// preventing lipgloss from downgrading rich palettes when output is piped or captured.
func InitColorProfile() {
	if envTrue("CLICOLOR_FORCE") || strings.EqualFold(os.Getenv("COLORTERM"), "truecolor") || strings.EqualFold(os.Getenv("COLORTERM"), "24bit") {
		lipgloss.SetColorProfile(termenv.TrueColor)
	}
}

func envTrue(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	return v != "" && v != "0" && !strings.EqualFold(v, "false")
}

// Exported multi-stop presets for callers & tests.
var (
	BubblegumStops    = []string{"#FF6AC1", "#D875FF", "#64B5FF", "#4CE8FF", "#4DFFAD"}
	BubblegumWarmStop = []string{"#FFD166", "#FF9F68", "#FF6B9D"}
	BubblegumCoolStop = []string{"#4DFFAD", "#4CE8FF", "#C77DFF"}
)

// Exported palette variables & shared styles (dynamically updated by SetTheme).
var (
	ColorPink         lipgloss.Color
	ColorOrchid       lipgloss.Color
	ColorViolet       lipgloss.Color
	ColorActiveBorder lipgloss.Color
	ColorIndigo       lipgloss.Color
	ColorCyan         lipgloss.Color
	ColorSky          lipgloss.Color
	ColorBlue         lipgloss.Color
	ColorMint         lipgloss.Color
	ColorLime         lipgloss.Color
	ColorAmber        lipgloss.Color
	ColorOrange       lipgloss.Color
	ColorCoral        lipgloss.Color
	ColorInk          lipgloss.Color

	ColorText        lipgloss.Color
	ColorSubtle      lipgloss.Color
	ColorDim         lipgloss.Color
	ColorBorder      lipgloss.Color
	ColorSurface     lipgloss.Color
	ColorSurfaceHi   lipgloss.Color
	ColorSurfaceWell lipgloss.Color

	ColorTintMint   lipgloss.Color
	ColorTintSky    lipgloss.Color
	ColorTintViolet lipgloss.Color
	ColorTintAmber  lipgloss.Color
	ColorTintCoral  lipgloss.Color
	ColorTintPink   lipgloss.Color

	TitleStyle    lipgloss.Style
	AccentStyle   lipgloss.Style
	SubtitleStyle lipgloss.Style
	SuccessStyle  lipgloss.Style
	WarnStyle     lipgloss.Style
	ErrorStyle    lipgloss.Style
	MutedStyle    lipgloss.Style
	KeyStyle      lipgloss.Style
	CodeStyle     lipgloss.Style
	CardStyle     lipgloss.Style
	DimCardStyle  lipgloss.Style
)

func applyThemeStyles(t Theme) {
	sp := SpecFor(t)
	ColorPink = sp.Pink
	ColorOrchid = sp.Orchid
	ColorViolet = sp.Violet
	ColorActiveBorder = sp.ActiveBorderCol
	ColorIndigo = sp.Indigo
	ColorCyan = sp.Cyan
	ColorSky = sp.Sky
	ColorBlue = sp.Blue
	ColorMint = sp.Mint
	ColorLime = sp.Lime
	ColorAmber = sp.Amber
	ColorOrange = sp.Orange
	ColorCoral = sp.Coral
	ColorInk = sp.Ink

	ColorText = sp.Text
	ColorSubtle = sp.Subtle
	ColorDim = sp.Dim
	ColorBorder = sp.BorderCol
	ColorSurface = sp.Surface
	ColorSurfaceHi = sp.SurfaceHi
	ColorSurfaceWell = sp.SurfaceWell

	ColorTintMint = sp.TintMint
	ColorTintSky = sp.TintSky
	ColorTintViolet = sp.TintViolet
	ColorTintAmber = sp.TintAmber
	ColorTintCoral = sp.TintCoral
	ColorTintPink = sp.TintPink

	TitleStyle = lipgloss.NewStyle().Bold(true).Foreground(ColorText)
	accentFG := ColorPink
	if sp.Name == ThemeGruvbox {
		accentFG = ColorOrange
	} else if sp.Name == ThemeFlexoki {
		accentFG = ColorCoral
	} else if sp.Name == ThemeSwiss {
		accentFG = ColorText
	} else if sp.Name == ThemeMocha {
		accentFG = ColorViolet
	}
	AccentStyle = lipgloss.NewStyle().Bold(true).Foreground(accentFG)
	SubtitleStyle = lipgloss.NewStyle().Foreground(ColorSubtle)
	SuccessStyle = lipgloss.NewStyle().Bold(true).Foreground(ColorMint)
	WarnStyle = lipgloss.NewStyle().Bold(true).Foreground(ColorAmber)
	ErrorStyle = lipgloss.NewStyle().Bold(true).Foreground(ColorCoral)
	MutedStyle = lipgloss.NewStyle().Foreground(ColorDim)

	keyFG := ColorCyan
	if sp.MonoMode {
		keyFG = ColorSubtle
	} else if sp.Name == ThemeGruvbox {
		keyFG = ColorAmber
	} else if sp.Name == ThemeFlexoki {
		keyFG = ColorSky
	}
	KeyStyle = lipgloss.NewStyle().Bold(true).Foreground(keyFG)

	codeFG := ColorSky
	if sp.MonoMode {
		codeFG = ColorText
	} else if sp.Name == ThemeFlexoki {
		codeFG = ColorCyan
	}
	CodeStyle = lipgloss.NewStyle().Foreground(codeFG)

	CardStyle = lipgloss.NewStyle().
		Border(sp.ActiveBorder).
		BorderForeground(ColorActiveBorder).
		Padding(1, 2)

	DimCardStyle = lipgloss.NewStyle().
		Border(sp.Border).
		BorderForeground(ColorBorder).
		Padding(1, 2)
}

// ── TrueColor RGB Linear Gradient Engine ──────────────────────────────────────

func parseHexRGB(hex string) (int, int, int) {
	h := strings.TrimPrefix(strings.TrimSpace(hex), "#")
	if len(h) != 6 {
		return 255, 255, 255
	}
	r, _ := strconv.ParseInt(h[0:2], 16, 32)
	g, _ := strconv.ParseInt(h[2:4], 16, 32)
	b, _ := strconv.ParseInt(h[4:6], 16, 32)
	return int(r), int(g), int(b)
}

func lerpHex(stops []string, t float64) lipgloss.Color {
	if len(stops) == 0 {
		return ColorPink
	}
	if len(stops) == 1 || t <= 0 {
		return lipgloss.Color(stops[0])
	}
	if t >= 1 {
		return lipgloss.Color(stops[len(stops)-1])
	}
	scaled := t * float64(len(stops)-1)
	idx := int(math.Floor(scaled))
	if idx >= len(stops)-1 {
		return lipgloss.Color(stops[len(stops)-1])
	}
	frac := scaled - float64(idx)
	r1, g1, b1 := parseHexRGB(stops[idx])
	r2, g2, b2 := parseHexRGB(stops[idx+1])
	r := int(math.Round(float64(r1) + (float64(r2)-float64(r1))*frac))
	g := int(math.Round(float64(g1) + (float64(g2)-float64(g1))*frac))
	b := int(math.Round(float64(b1) + (float64(b2)-float64(b1))*frac))
	return lipgloss.Color(fmt.Sprintf("#%02X%02X%02X", r, g, b))
}

// GradientText renders s with smooth per-rune TrueColor RGB interpolation across color stops.
func GradientText(s string, stops []string, bold bool) string {
	runes := []rune(s)
	n := len(runes)
	if n == 0 {
		return ""
	}
	if n == 1 {
		st := lipgloss.NewStyle().Foreground(lerpHex(stops, 0))
		if bold {
			st = st.Bold(true)
		}
		return st.Render(s)
	}
	var b strings.Builder
	for i, r := range runes {
		if r == ' ' {
			b.WriteRune(' ')
			continue
		}
		t := float64(i) / float64(n-1)
		st := lipgloss.NewStyle().Foreground(lerpHex(stops, t))
		if bold {
			st = st.Bold(true)
		}
		b.WriteString(st.Render(string(r)))
	}
	return b.String()
}

// GradientRule renders a crisp full-width horizontal divider matching the active theme's aesthetic.
func GradientRule(width int) string {
	if width <= 0 {
		return ""
	}
	sp := CurrentSpec()
	ch := sp.RuleChar
	if ch == "" {
		ch = "─"
	}
	if !sp.GradientEnabled || len(sp.GradientStops) == 0 {
		ruleCol := ColorBorder
		if sp.Name == ThemeGruvbox {
			ruleCol = lipgloss.Color("#665C54")
		}
		return lipgloss.NewStyle().Foreground(ruleCol).Render(strings.Repeat(ch, width))
	}
	var b strings.Builder
	for i := 0; i < width; i++ {
		t := 0.0
		if width > 1 {
			t = float64(i) / float64(width-1)
		}
		b.WriteString(lipgloss.NewStyle().Foreground(lerpHex(sp.GradientStops, t)).Render(ch))
	}
	return b.String()
}

// GradientBar renders a multi-block TrueColor gradient energy bar (e.g. for OAuth remaining life).
func GradientBar(filled, total int, stops []string, emptyColor lipgloss.Color) string {
	if total <= 0 {
		return ""
	}
	var b strings.Builder
	for i := 0; i < total; i++ {
		if i < filled {
			t := 0.0
			if total > 1 {
				t = float64(i) / float64(total-1)
			}
			b.WriteString(lipgloss.NewStyle().Foreground(lerpHex(stops, t)).Render("█"))
		} else {
			b.WriteString(lipgloss.NewStyle().Foreground(emptyColor).Render("░"))
		}
	}
	return b.String()
}

// SectionTitle renders a top-level view heading tailored to the active aesthetic school.
func SectionTitle(text string) string {
	sp := CurrentSpec()
	if sp.GradientEnabled && len(sp.GradientStops) > 0 {
		return GradientText(text, sp.GradientStops, true)
	}
	if sp.MonoMode {
		return lipgloss.NewStyle().Bold(true).Foreground(ColorText).Render(text)
	}
	if sp.Name == ThemeGruvbox {
		return lipgloss.NewStyle().Bold(true).Foreground(ColorOrange).Render(text)
	}
	if sp.Name == ThemeFlexoki {
		return lipgloss.NewStyle().Bold(true).Foreground(ColorText).Render(text)
	}
	return lipgloss.NewStyle().Bold(true).Foreground(ColorViolet).Render(text)
}

// BrandLogo renders the themed credmap header mark.
func BrandLogo() string {
	sp := CurrentSpec()
	switch sp.Name {
	case ThemeBubblegum, ThemeCyberpunk:
		return GradientText(sp.LogoGlyph+" credmap", sp.GradientStops, true)
	case ThemeGruvbox:
		return lipgloss.NewStyle().Bold(true).Foreground(ColorOrange).Render(sp.LogoGlyph+" ") +
			lipgloss.NewStyle().Bold(true).Foreground(ColorText).Render("cred") +
			lipgloss.NewStyle().Bold(true).Foreground(ColorAmber).Render("map")
	case ThemeSwiss:
		return lipgloss.NewStyle().Bold(true).Foreground(ColorText).Render(sp.LogoGlyph + " credmap")
	case ThemeFlexoki:
		return lipgloss.NewStyle().Bold(true).Foreground(ColorCoral).Render(sp.LogoGlyph+" ") +
			lipgloss.NewStyle().Bold(true).Foreground(ColorText).Render("credmap")
	default: // Mocha
		segs := []struct {
			text  string
			color lipgloss.Color
		}{
			{"◈ ", ColorPink},
			{"cr", ColorOrchid},
			{"ed", ColorViolet},
			{"ma", ColorIndigo},
			{"p", ColorCyan},
		}
		var b strings.Builder
		for _, s := range segs {
			b.WriteString(lipgloss.NewStyle().Bold(true).Foreground(s.color).Render(s.text))
		}
		return b.String()
	}
}

// KindColor returns the signature accent color for each credential kind.
func KindColor(k model.Kind) lipgloss.Color {
	if CurrentSpec().MonoMode {
		return ColorSubtle
	}
	switch k {
	case model.KindEnv:
		return ColorMint
	case model.KindFile:
		return ColorSky
	case model.KindMCP:
		return ColorViolet
	case model.KindOAuth:
		return ColorAmber
	case model.KindPassword:
		return ColorPink
	default:
		return ColorSubtle
	}
}

// KindBadge renders an exact 6-column-wide pill badge tailored to the active theme's BadgeMode.
func KindBadge(k model.Kind) string {
	sp := CurrentSpec()
	var label string
	switch k {
	case model.KindEnv:
		label = " ENV  "
	case model.KindFile:
		label = " FILE "
	case model.KindMCP:
		label = " MCP  "
	case model.KindOAuth:
		label = " AUTH "
	case model.KindPassword:
		label = " PASS "
	default:
		label = " ITEM "
	}

	switch sp.BadgeStyle {
	case BadgeSolidCandy:
		fg := ColorInk
		var bg lipgloss.Color
		switch k {
		case model.KindEnv:
			bg = ColorMint
		case model.KindFile:
			bg = ColorCyan
		case model.KindMCP:
			bg = ColorViolet
		case model.KindOAuth:
			bg = ColorAmber
		case model.KindPassword:
			bg = ColorPink
			if sp.Name == ThemeCyberpunk {
				fg = lipgloss.Color("#FFFFFF")
			} else if sp.Name == ThemeGruvbox {
				bg = ColorCoral
			}
		default:
			fg, bg = ColorText, ColorSurface
		}
		return lipgloss.NewStyle().Bold(true).Foreground(fg).Background(bg).Render(label)

	case BadgeMonoSwiss:
		return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#E5E5E5")).Background(lipgloss.Color("#202020")).Render(label)

	case BadgePaperStamp:
		var fg, bg lipgloss.Color
		switch k {
		case model.KindEnv:
			fg, bg = sp.StampMintFG, sp.TintMint
		case model.KindFile:
			fg, bg = sp.StampSkyFG, sp.TintSky
		case model.KindMCP:
			fg, bg = sp.StampVioletFG, sp.TintViolet
		case model.KindOAuth:
			fg, bg = sp.StampAmberFG, sp.TintAmber
		case model.KindPassword:
			fg, bg = sp.StampCoralFG, sp.TintCoral
		default:
			fg, bg = ColorText, ColorSurface
		}
		return lipgloss.NewStyle().Bold(true).Foreground(fg).Background(bg).Render(label)

	default: // BadgeSoftTint (Mocha)
		var fg, bg lipgloss.Color
		switch k {
		case model.KindEnv:
			fg, bg = ColorMint, ColorTintMint
		case model.KindFile:
			fg, bg = ColorSky, ColorTintSky
		case model.KindMCP:
			fg, bg = ColorViolet, ColorTintViolet
		case model.KindOAuth:
			fg, bg = ColorAmber, ColorTintAmber
		case model.KindPassword:
			fg, bg = ColorCoral, ColorTintCoral
		default:
			fg, bg = ColorSubtle, ColorSurface
		}
		return lipgloss.NewStyle().Bold(true).Foreground(fg).Background(bg).Render(label)
	}
}

// ScopeBadge renders a crisp dot + localized scope label.
func ScopeBadge(s model.Scope) string {
	sp := CurrentSpec()
	if sp.MonoMode {
		dotCol := ColorDim
		if s == model.ScopeWork {
			dotCol = ColorSubtle
		}
		return lipgloss.NewStyle().Foreground(dotCol).Render("● ") + SubtitleStyle.Render(i18n.ScopeLabel(string(s)))
	}
	fg := scopeColorFor(s)
	return lipgloss.NewStyle().Bold(sp.BadgeStyle == BadgeSolidCandy || sp.IsLight).Foreground(fg).Render("● " + i18n.ScopeLabel(string(s)))
}

// ScopeTagCompact renders a compact scope chip for right-aligned list items.
func ScopeTagCompact(s model.Scope) string {
	if CurrentSpec().MonoMode {
		return MutedStyle.Render(i18n.ScopeLabel(string(s)))
	}
	return lipgloss.NewStyle().Foreground(scopeColorFor(s)).Render(i18n.ScopeLabel(string(s)))
}

// ActionBadge renders a uniform 10-column centered audit action pill matching the active theme.
func ActionBadge(action string) string {
	sp := CurrentSpec()
	lbl := strings.ToUpper(strings.TrimSpace(action))
	if lbl == "" {
		lbl = "EVENT"
	}

	switch sp.BadgeStyle {
	case BadgeSolidCandy:
		fg := ColorInk
		var bg lipgloss.Color
		switch action {
		case "renew":
			bg = ColorMint
		case "apply":
			bg = ColorCyan
		case "run":
			bg = ColorBlue
		case "mcp-sync":
			bg = ColorViolet
		case "inject":
			bg = ColorOrange
		case "set", "init":
			bg = ColorLime
		case "unlock", "sync", "doctor":
			bg = ColorPink
			if sp.Name == ThemeCyberpunk {
				fg = lipgloss.Color("#FFFFFF")
			}
		case "get", "reveal", "copy":
			bg = ColorAmber
		case "delete", "lock":
			bg = ColorCoral
		default:
			bg = ColorSubtle
		}
		return lipgloss.NewStyle().Bold(true).Foreground(fg).Background(bg).Width(10).Align(lipgloss.Center).Render(lbl)

	case BadgeMonoSwiss:
		return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#E5E5E5")).Background(lipgloss.Color("#1F1F1F")).Width(10).Align(lipgloss.Center).Render(lbl)

	case BadgePaperStamp:
		var fg, bg lipgloss.Color
		switch action {
		case "renew", "set", "init":
			fg, bg = sp.StampMintFG, sp.TintMint
		case "apply", "run":
			fg, bg = sp.StampSkyFG, sp.TintSky
		case "mcp-sync":
			fg, bg = sp.StampVioletFG, sp.TintViolet
		case "inject", "get", "reveal", "copy":
			fg, bg = sp.StampAmberFG, sp.TintAmber
		case "unlock", "sync", "doctor":
			fg, bg = sp.StampPinkFG, sp.TintPink
		case "delete", "lock":
			fg, bg = sp.StampCoralFG, sp.TintCoral
		default:
			fg, bg = ColorText, ColorSurface
		}
		return lipgloss.NewStyle().Bold(true).Foreground(fg).Background(bg).Width(10).Align(lipgloss.Center).Render(lbl)

	default: // BadgeSoftTint
		var fg, bg lipgloss.Color
		switch action {
		case "get", "reveal", "copy":
			fg, bg = ColorAmber, ColorTintAmber
		case "run", "apply", "inject", "mcp-sync":
			fg, bg = ColorSky, ColorTintSky
		case "set", "init", "renew":
			fg, bg = ColorMint, ColorTintMint
		case "delete", "lock":
			fg, bg = ColorCoral, ColorTintCoral
		case "unlock", "sync", "doctor":
			fg, bg = ColorViolet, ColorTintViolet
		default:
			fg, bg = ColorSubtle, ColorSurface
		}
		return lipgloss.NewStyle().Bold(true).Foreground(fg).Background(bg).Width(10).Align(lipgloss.Center).Render(lbl)
	}
}

// semanticPill renders a status pill (`ok` / `warn` / `bad`) respecting the active theme's discipline.
func semanticPill(level string, text string) string {
	sp := CurrentSpec()
	switch sp.BadgeStyle {
	case BadgeSolidCandy:
		fg := ColorInk
		var bg lipgloss.Color
		switch level {
		case "ok":
			bg = ColorMint
		case "warn":
			bg = ColorAmber
		case "bad":
			bg = ColorCoral
			if sp.Name == ThemeCyberpunk {
				fg = lipgloss.Color("#FFFFFF")
			}
		default:
			return lipgloss.NewStyle().Foreground(ColorSubtle).Background(ColorSurface).Padding(0, 1).Render(text)
		}
		return lipgloss.NewStyle().Bold(true).Foreground(fg).Background(bg).Padding(0, 1).Render(text)

	case BadgeMonoSwiss:
		// Swiss: dark monochrome pill with ONLY a surgical signal dot in green/amber/red!
		dotCol := ColorSubtle
		switch level {
		case "ok":
			dotCol = ColorMint
		case "warn":
			dotCol = ColorAmber
		case "bad":
			dotCol = ColorCoral
		}
		bg := lipgloss.Color("#181818")
		clean := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(text, "●"), "✓"))
		spBg := lipgloss.NewStyle().Background(bg).Render(" ")
		dot := lipgloss.NewStyle().Bold(true).Foreground(dotCol).Background(bg).Render("●")
		lbl := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#E5E5E5")).Background(bg).Render(clean)
		return spBg + dot + spBg + lbl + spBg

	case BadgePaperStamp:
		var fg, bg lipgloss.Color
		switch level {
		case "ok":
			fg, bg = sp.StampMintFG, sp.TintMint
		case "warn":
			fg, bg = sp.StampAmberFG, sp.TintAmber
		case "bad":
			fg, bg = sp.StampCoralFG, sp.TintCoral
		default:
			fg, bg = ColorText, ColorSurface
		}
		return lipgloss.NewStyle().Bold(true).Foreground(fg).Background(bg).Padding(0, 1).Render(text)

	default: // BadgeSoftTint (Mocha)
		var fg, bg lipgloss.Color
		switch level {
		case "ok":
			fg, bg = ColorMint, ColorTintMint
		case "warn":
			fg, bg = ColorAmber, ColorTintAmber
		case "bad":
			fg, bg = ColorCoral, ColorTintCoral
		default:
			fg, bg = ColorSubtle, ColorSurface
		}
		return lipgloss.NewStyle().Bold(true).Foreground(fg).Background(bg).Padding(0, 1).Render(text)
	}
}

// HealthPill renders a glowing/stamped pill for OAuth lifecycle status.
func HealthPill(rep *vault.HealthReport) string {
	if rep == nil {
		return ""
	}
	var level, text string
	switch rep.Status {
	case vault.HealthHealthy:
		level = "ok"
		if rep.RemainingSec != nil {
			rem := i18n.FormatRemaining(time.Duration(*rep.RemainingSec) * time.Second)
			text = i18n.T("● 剩余 "+rem, "● "+rem+" left")
		} else {
			text = i18n.T("● 正常", "● healthy")
		}
	case vault.HealthWarning:
		level = "warn"
		if rep.RemainingSec != nil {
			rem := i18n.FormatRemaining(time.Duration(*rep.RemainingSec) * time.Second)
			text = i18n.T("● 临期 "+rem, "● "+rem+" left")
		} else {
			text = i18n.T("● 临期", "● warning")
		}
	case vault.HealthExpired:
		level = "bad"
		text = i18n.T("● 已过期", "● expired")
	case vault.HealthError:
		level = "bad"
		text = i18n.T("● 异常", "● error")
	default:
		level = "neutral"
		text = i18n.T("● 未知", "● unknown")
	}
	return semanticPill(level, text)
}

// TagChip renders a #tag micro-pill respecting the active theme.
func TagChip(tag string) string {
	sp := CurrentSpec()
	if sp.MonoMode {
		return lipgloss.NewStyle().Foreground(ColorSubtle).Background(ColorSurface).Padding(0, 1).Render("#" + tag)
	}
	if !sp.ColorfulTags {
		return lipgloss.NewStyle().Foreground(ColorIndigo).Render("#" + tag)
	}
	if sp.BadgeStyle == BadgePaperStamp {
		palette := []struct{ fg, bg lipgloss.Color }{
			{sp.StampSkyFG, sp.TintSky},
			{sp.StampPinkFG, sp.TintPink},
			{sp.StampMintFG, sp.TintMint},
			{sp.StampAmberFG, sp.TintAmber},
			{sp.StampVioletFG, sp.TintViolet},
		}
		h := fnv.New32a()
		_, _ = h.Write([]byte(tag))
		slot := palette[int(h.Sum32())%len(palette)]
		return lipgloss.NewStyle().Bold(true).Foreground(slot.fg).Background(slot.bg).Padding(0, 1).Render("#" + tag)
	}
	palette := []struct{ fg, bg lipgloss.Color }{
		{ColorCyan, ColorTintSky},
		{ColorPink, ColorTintPink},
		{ColorMint, ColorTintMint},
		{ColorAmber, ColorTintAmber},
		{ColorViolet, ColorTintViolet},
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(tag))
	slot := palette[int(h.Sum32())%len(palette)]
	return lipgloss.NewStyle().Bold(true).Foreground(slot.fg).Background(slot.bg).Padding(0, 1).Render("#" + tag)
}

// HighlightCommand applies themed syntax highlighting to a credmap shell usage snippet.
func HighlightCommand(cmd string) string {
	return highlightCommandOnBg(cmd, "")
}

// highlightCommandOnBg preserves a seamless solid background across every highlighted token.
func highlightCommandOnBg(cmd string, bg lipgloss.Color) string {
	sp := CurrentSpec()
	withBg := func(st lipgloss.Style) lipgloss.Style {
		if bg != "" {
			return st.Background(bg)
		}
		return st
	}
	spStr := withBg(lipgloss.NewStyle()).Render(" ")

	trimmed := strings.TrimSpace(cmd)
	if sp.MonoMode {
		return withBg(lipgloss.NewStyle().Bold(true).Foreground(ColorText)).Render("$") + spStr +
			withBg(lipgloss.NewStyle().Foreground(lipgloss.Color("#E5E5E5"))).Render(trimmed)
	}
	if sp.Name == ThemeMocha {
		return withBg(lipgloss.NewStyle().Bold(true).Foreground(ColorMint)).Render("$") + spStr +
			withBg(lipgloss.NewStyle().Foreground(ColorCyan)).Render(trimmed)
	}

	mainPart := trimmed
	commentPart := ""
	if idx := strings.Index(trimmed, " #"); idx >= 0 {
		mainPart = trimmed[:idx]
		commentPart = trimmed[idx:]
	}

	tokens := strings.Fields(mainPart)
	out := make([]string, 0, len(tokens))
	afterDash := false
	promptCol := ColorPink
	if sp.Name == ThemeGruvbox {
		promptCol = ColorOrange
	} else if sp.Name == ThemeFlexoki {
		promptCol = ColorCoral
	}

	for i, tok := range tokens {
		switch {
		case tok == "--":
			afterDash = true
			out = append(out, withBg(lipgloss.NewStyle().Bold(true).Foreground(promptCol)).Render(tok))
		case i == 0 && tok == "credmap":
			out = append(out, withBg(lipgloss.NewStyle().Bold(true).Foreground(ColorMint)).Render(tok))
		case i == 1 && !afterDash:
			out = append(out, withBg(lipgloss.NewStyle().Bold(true).Foreground(ColorViolet)).Render(tok))
		case strings.HasPrefix(tok, "-"):
			out = append(out, withBg(lipgloss.NewStyle().Foreground(ColorAmber)).Render(tok))
		case afterDash && i > 0 && (tokens[i-1] == "--"):
			out = append(out, withBg(lipgloss.NewStyle().Bold(true).Foreground(ColorCyan)).Render(tok))
		case strings.HasPrefix(tok, "$"):
			out = append(out, withBg(lipgloss.NewStyle().Bold(true).Foreground(ColorOrange)).Render(tok))
		default:
			if afterDash {
				out = append(out, withBg(lipgloss.NewStyle().Foreground(ColorText)).Render(tok))
			} else {
				out = append(out, withBg(lipgloss.NewStyle().Foreground(ColorSky)).Render(tok))
			}
		}
	}
	rendered := withBg(lipgloss.NewStyle().Bold(true).Foreground(promptCol)).Render("$") + spStr + strings.Join(out, spStr)
	if commentPart != "" {
		rendered += withBg(lipgloss.NewStyle().Foreground(ColorDim)).Render(commentPart)
	}
	return rendered
}

// ShortRemote turns a full GitHub URL into a sleek `owner/repo` slug.
func ShortRemote(remote string) string {
	r := strings.TrimSpace(remote)
	if r == "" {
		return ""
	}
	r = strings.TrimSuffix(r, ".git")
	for _, prefix := range []string{"https://github.com/", "http://github.com/", "git@github.com:"} {
		if strings.HasPrefix(r, prefix) {
			return strings.TrimPrefix(r, prefix)
		}
	}
	if len(r) > 36 {
		return "…" + r[len(r)-35:]
	}
	return r
}

// HeaderBar renders a sleek full-width top bar matching the active aesthetic school.
func HeaderBar(version string, unlocked bool, entryCount int, remote string, oauthSummary string, width int) string {
	if width < 60 {
		width = 96
	}
	sp := CurrentSpec()

	var verPill string
	switch sp.Name {
	case ThemeBubblegum, ThemeCyberpunk:
		verPill = lipgloss.NewStyle().Bold(true).Foreground(ColorViolet).Background(ColorTintViolet).Padding(0, 1).Render(version)
	case ThemeFlexoki:
		verPill = lipgloss.NewStyle().Bold(true).Foreground(ColorSubtle).Background(ColorSurface).Padding(0, 1).Render(version)
	default:
		verPill = lipgloss.NewStyle().Foreground(ColorSubtle).Background(ColorSurface).Padding(0, 1).Render(version)
	}
	left := BrandLogo() + " " + verPill

	var lockPill string
	if unlocked {
		lockPill = semanticPill("ok", i18n.T("● 已解锁", "● UNLOCKED"))
	} else {
		lockPill = semanticPill("bad", i18n.T("● 已锁定", "● LOCKED"))
	}

	var rightParts []string
	rightParts = append(rightParts, lockPill)
	if sp.MonoMode {
		rightParts = append(rightParts, SubtitleStyle.Render(i18n.T(fmt.Sprintf("%d 项凭证", entryCount), fmt.Sprintf("%d entries", entryCount))))
	} else if sp.IsLight {
		rightParts = append(rightParts, lipgloss.NewStyle().Bold(true).Foreground(ColorSky).Render(i18n.T(fmt.Sprintf("%d 项凭证", entryCount), fmt.Sprintf("%d entries", entryCount))))
	} else if sp.BadgeStyle == BadgeSolidCandy {
		rightParts = append(rightParts, lipgloss.NewStyle().Bold(true).Foreground(ColorCyan).Render(i18n.T(fmt.Sprintf("%d 项凭证", entryCount), fmt.Sprintf("%d entries", entryCount))))
	} else {
		rightParts = append(rightParts, SubtitleStyle.Render(i18n.T(fmt.Sprintf("%d 项凭证", entryCount), fmt.Sprintf("%d entries", entryCount))))
	}
	if oauthSummary != "" {
		rightParts = append(rightParts, oauthSummary)
	}
	if sr := ShortRemote(remote); sr != "" {
		if sp.MonoMode {
			rightParts = append(rightParts, MutedStyle.Render(sr))
		} else if sp.Name == ThemeFlexoki {
			rightParts = append(rightParts, lipgloss.NewStyle().Foreground(ColorCoral).Render("❖ ")+lipgloss.NewStyle().Foreground(ColorSubtle).Render(sr))
		} else if sp.BadgeStyle == BadgeSolidCandy {
			rightParts = append(rightParts, AccentStyle.Render(sp.LogoGlyph+" ")+lipgloss.NewStyle().Foreground(ColorSubtle).Render(sr))
		} else {
			rightParts = append(rightParts, MutedStyle.Render("◆ "+sr))
		}
	}
	right := strings.Join(rightParts, MutedStyle.Render("  ·  "))

	gap := width - lipgloss.Width(left) - lipgloss.Width(right)
	if gap < 2 {
		gap = 2
	}
	topLine := left + strings.Repeat(" ", gap) + right
	divider := GradientRule(width)
	return topLine + "\n" + divider
}

// Banner keeps a convenient compact header helper for CLI subcommands.
func Banner(version string, unlocked bool, entryCount int, remote string) string {
	return HeaderBar(version, unlocked, entryCount, remote, "", 96)
}

// Keycap renders a subtle tactile keycap + action label for bottom hint bars.
func Keycap(key, label string) string {
	return KeycapColor(key, label, ColorViolet)
}

// KeycapColor renders a themed tactile keycap + label for bottom shortcut docks.
func KeycapColor(key, label string, fg lipgloss.Color) string {
	sp := CurrentSpec()
	bg := ColorSurfaceHi
	if sp.MonoMode {
		fg = ColorText
		bg = lipgloss.Color("#1A1A1A")
	} else if !sp.ColorfulKeycaps {
		fg = ColorViolet
	}
	capStr := lipgloss.NewStyle().
		Bold(true).
		Foreground(fg).
		Background(bg).
		Padding(0, 1).
		Render(key)
	lblStyle := MutedStyle
	if sp.ColorfulKeycaps || sp.IsLight {
		lblStyle = SubtitleStyle
	}
	return capStr + " " + lblStyle.Render(label)
}

// PadRightVisual pads a string (which may contain CJK runes or ANSI codes) to exact visual width w.
func PadRightVisual(s string, w int) string {
	cur := lipgloss.Width(s)
	if cur >= w {
		return s
	}
	return s + strings.Repeat(" ", w-cur)
}

// TruncateVisual truncates a string cleanly by visual width without breaking CJK runes or ANSI codes.
func TruncateVisual(s string, maxW int) string {
	if maxW <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= maxW {
		return s
	}
	return ansi.Truncate(s, maxW, "…")
}

// RenderSkillCard renders a single entry's unified flagship Skill detail card.
func RenderSkillCard(m model.Meta, health *vault.HealthReport, recentAudit []audit.Event, width int) string {
	if width < 52 {
		width = 88
	}
	innerW := width - 6 // border(2) + padding(4)
	lines := BuildSkillDetailLines(m, health, recentAudit, innerW)
	return CardStyle.Width(width - 2).Render(strings.Join(lines, "\n"))
}

// BuildSkillDetailLines builds the inner content lines of an entry's Skill card
// (shared between `credmap info` and the TUI right-hand equal-height pane).
func BuildSkillDetailLines(m model.Meta, health *vault.HealthReport, recentAudit []audit.Event, innerW int) []string {
	if innerW < 36 {
		innerW = 56
	}
	sp := CurrentSpec()
	var lines []string

	// Row 1: Display Name + Kind pill + Scope + optional OAuth status pill
	nameRendered := lipgloss.NewStyle().Bold(true).Foreground(ColorText).Render(m.Name)
	if sp.GradientEnabled && len(sp.TitleStops) > 0 {
		nameRendered = GradientText(m.Name, sp.TitleStops, true)
	}
	headerParts := []string{
		nameRendered,
		KindBadge(m.Kind),
		ScopeBadge(m.Scope),
	}
	if hp := HealthPill(health); hp != "" {
		headerParts = append(headerParts, hp)
	}
	lines = append(lines, strings.Join(headerParts, "  "))

	// Row 2: ID + themed tag chips
	idMeta := MutedStyle.Render("ID: ") + lipgloss.NewStyle().Foreground(ColorSubtle).Render(m.ID)
	if len(m.Tags) > 0 {
		var tagChips []string
		for _, t := range m.Tags {
			tagChips = append(tagChips, TagChip(t))
		}
		idMeta += MutedStyle.Render("  ·  ") + strings.Join(tagChips, " ")
	}
	lines = append(lines, TruncateVisual(idMeta, innerW))
	lines = append(lines, "")

	// Summary & Description
	lines = append(lines, lipgloss.NewStyle().Bold(true).Foreground(ColorText).Width(innerW).Render(m.Summary))
	if m.Description != "" {
		lines = append(lines, SubtitleStyle.Width(innerW).Render(m.Description))
	}

	// Aligned Key-Value specification block
	labelW := 12
	if !i18n.IsZH() {
		labelW = 13
	}
	addSpec := func(labelZH, labelEN, val string) {
		lbl := i18n.T(labelZH, labelEN)
		prefix := KeyStyle.Render(PadRightVisual(lbl, labelW))
		lines = append(lines, prefix+" "+TruncateVisual(val, innerW-labelW-1))
	}

	var specAdded bool
	ensureSpecGap := func() {
		if !specAdded {
			lines = append(lines, "")
			specAdded = true
		}
	}

	if len(m.EnvKeys) > 0 {
		ensureSpecGap()
		envCol := ColorMint
		if sp.MonoMode {
			envCol = ColorText
		}
		addSpec("环境变量", "Env Keys", lipgloss.NewStyle().Foreground(envCol).Render(strings.Join(m.EnvKeys, ", ")))
	}
	if len(m.HeaderKeys) > 0 {
		ensureSpecGap()
		addSpec("认证请求头", "Headers", lipgloss.NewStyle().Foreground(ColorViolet).Render(strings.Join(m.HeaderKeys, ", ")))
	}
	if m.TargetPath != "" {
		ensureSpecGap()
		modeStr := m.FileMode
		if modeStr == "" {
			modeStr = "0600"
		}
		addSpec("落盘路径", "Target Path", CodeStyle.Render(m.TargetPath)+" "+MutedStyle.Render("("+modeStr+")"))
	}
	if m.FileEnvVar != "" {
		ensureSpecGap()
		varCol := ColorOrange
		if sp.MonoMode {
			varCol = ColorText
		}
		addSpec("注入变量", "Run Env Var", lipgloss.NewStyle().Bold(true).Foreground(varCol).Render("$"+m.FileEnvVar))
	}
	if m.MCPTransport != "" {
		ensureSpecGap()
		mcpLine := strings.ToUpper(m.MCPTransport)
		if m.MCPURL != "" {
			mcpLine += "  " + m.MCPURL
		}
		addSpec("MCP 接入", "MCP Server", lipgloss.NewStyle().Foreground(ColorViolet).Render(mcpLine))
	}
	if m.KeepAlive != nil {
		ensureSpecGap()
		var kaParts []string
		if m.KeepAlive.LeaderHost != "" {
			kaParts = append(kaParts, i18n.T("主节点 ", "leader ")+m.KeepAlive.LeaderHost)
		}
		if m.KeepAlive.WarnBefore != "" {
			kaParts = append(kaParts, i18n.T("临期阈值 ", "warn ")+m.KeepAlive.WarnBefore)
		}
		if m.KeepAlive.PingCmd != "" {
			kaParts = append(kaParts, i18n.T("支持滑动保活", "sliding ping"))
		}
		if len(kaParts) > 0 {
			addSpec("OAuth 保活", "Keep-Alive", lipgloss.NewStyle().Foreground(ColorAmber).Render(strings.Join(kaParts, " · ")))
		}
		if health != nil && health.ExpiresAt != nil {
			expStr := health.ExpiresAt.Local().Format("2006-01-02 15:04")
			if health.RemainingSec != nil {
				expStr += "  (" + i18n.FormatRemaining(time.Duration(*health.RemainingSec)*time.Second) + ")"
			}
			addSpec("到期时间", "Expires At", SubtitleStyle.Render(expStr))
		}
	}

	// Syntax-highlighted elevated command well for UsageHint (seamless solid background)
	if m.UsageHint != "" {
		lines = append(lines, "")
		cmdText := strings.TrimSpace(m.UsageHint)
		highlighted := highlightCommandOnBg(cmdText, ColorSurfaceWell)
		accentCol := ColorPink
		if sp.Name == ThemeGruvbox {
			accentCol = ColorOrange
		} else if sp.Name == ThemeFlexoki {
			accentCol = ColorCoral
		} else if sp.MonoMode {
			accentCol = ColorText
		} else if sp.Name == ThemeMocha {
			accentCol = ColorViolet
		}
		bar := lipgloss.NewStyle().Bold(true).Foreground(accentCol).Render("▎")
		wellW := innerW - 1
		padW := maxInt(0, wellW-lipgloss.Width(highlighted)-2)
		padStr := lipgloss.NewStyle().Background(ColorSurfaceWell).Render(strings.Repeat(" ", padW))
		edgeSp := lipgloss.NewStyle().Background(ColorSurfaceWell).Render(" ")
		lines = append(lines, bar+edgeSp+highlighted+padStr+edgeSp)
	}

	// Safety Warning callout with left accent bar
	if len(m.Warnings) > 0 {
		lines = append(lines, "")
		warnFG := ColorAmber
		if sp.IsLight {
			warnFG = sp.StampAmberFG
		}
		for _, w := range m.Warnings {
			bar := lipgloss.NewStyle().Foreground(ColorAmber).Bold(true).Render("▎ ")
			msg := lipgloss.NewStyle().Bold(true).Foreground(warnFG).Background(ColorTintAmber).Padding(0, 1).Width(innerW - 2).Render("⚠ " + w)
			lines = append(lines, bar+msg)
		}
	}

	// Seamless embedded Recent Audit section inside the same panel (no floating boxes)
	if len(recentAudit) > 0 {
		lines = append(lines, "")
		title := i18n.T(" "+sp.LogoGlyph+" 最近读取记录 ", " "+sp.LogoGlyph+" Recent Audit Trail ")
		if sp.MonoMode || sp.Name == ThemeMocha {
			title = i18n.T(" 最近读取记录 ", " Recent Audit Trail ")
		}
		remDash := maxInt(4, innerW-lipgloss.Width(title)-2)
		titleStyled := lipgloss.NewStyle().Bold(true).Foreground(ColorSubtle).Render(title)
		if sp.GradientEnabled && len(sp.CoolStops) > 0 {
			titleStyled = GradientText(title, sp.CoolStops, true)
		} else if sp.Name == ThemeGruvbox {
			titleStyled = lipgloss.NewStyle().Bold(true).Foreground(ColorAmber).Render(title)
		} else if sp.IsLight {
			titleStyled = lipgloss.NewStyle().Bold(true).Foreground(ColorText).Render(title)
		}
		divider := lipgloss.NewStyle().Foreground(ColorBorder).Render("──") +
			titleStyled +
			lipgloss.NewStyle().Foreground(ColorBorder).Render(strings.Repeat("─", remDash))
		lines = append(lines, divider)

		for _, ev := range recentAudit {
			dot := SuccessStyle.Render("●")
			if !ev.OK {
				dot = ErrorStyle.Render("●")
			}
			ts := FormatCompactTime(ev.Timestamp)
			act := PadRightVisual(ActionBadge(ev.Action), 10)
			actorStyle := SubtitleStyle
			if !sp.MonoMode {
				if strings.HasPrefix(ev.Actor, "agent:") {
					actorStyle = lipgloss.NewStyle().Foreground(ColorViolet)
				} else if sp.BadgeStyle == BadgeSolidCandy || sp.IsLight {
					actorStyle = lipgloss.NewStyle().Foreground(ColorSky)
				}
			}
			actor := PadRightVisual(actorStyle.Render(TruncateVisual(ev.Actor, 18)), 19)
			host := MutedStyle.Render("@" + TruncateVisual(ev.Host, 18))
			row := fmt.Sprintf("%s %s %s %s %s", dot, MutedStyle.Render(ts), act, actor, host)
			lines = append(lines, TruncateVisual(row, innerW))
		}
	}

	return lines
}

// FormatCompactTime formats an RFC3339 timestamp cleanly as `MM-DD HH:MM:SS` in local time.
func FormatCompactTime(raw string) string {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.Local().Format("01-02 15:04:05")
	}
	if len(raw) >= 19 {
		return raw[5:10] + " " + raw[11:19]
	}
	return raw
}

// MaskSecret obscures most characters of a secret string for safe previewing.
func MaskSecret(s string) string {
	n := len(s)
	if n == 0 {
		return i18n.T("(空)", "(empty)")
	}
	if n <= 6 {
		return strings.Repeat("•", n)
	}
	return s[:3] + strings.Repeat("•", minInt(10, n-5)) + s[n-2:]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
