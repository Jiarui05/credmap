package i18n

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// Lang represents a supported UI language ("zh" or "en").
type Lang string

const (
	LangEN Lang = "en"
	LangZH Lang = "zh"
)

var activeLang atomic.Value

func init() {
	activeLang.Store(DetectFromEnv())
}

// Normalize parses user/locale strings into LangZH or LangEN.
func Normalize(raw string) Lang {
	s := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(s, "zh") || s == "cn" || s == "chinese" {
		return LangZH
	}
	return LangEN
}

// DetectFromEnv inspects CREDMAP_LANG, LC_ALL, LC_MESSAGES, and LANG.
func DetectFromEnv() Lang {
	for _, key := range []string{"CREDMAP_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return Normalize(v)
		}
	}
	return LangEN
}

// Resolve applies precedence: CLI flag > CREDMAP_LANG > config.yaml > locale env.
func Resolve(flagVal, cfgVal string) Lang {
	if strings.TrimSpace(flagVal) != "" {
		return Normalize(flagVal)
	}
	if v := strings.TrimSpace(os.Getenv("CREDMAP_LANG")); v != "" {
		return Normalize(v)
	}
	if strings.TrimSpace(cfgVal) != "" {
		return Normalize(cfgVal)
	}
	return DetectFromEnv()
}

// Set updates the active UI language globally.
func Set(l Lang) {
	if l != LangZH && l != LangEN {
		l = LangEN
	}
	activeLang.Store(l)
}

// Current returns the currently active UI language.
func Current() Lang {
	if v, ok := activeLang.Load().(Lang); ok {
		return v
	}
	return LangEN
}

// IsZH reports whether Simplified Chinese is active.
func IsZH() bool {
	return Current() == LangZH
}

// T returns zh when Chinese is active, otherwise en.
func T(zh, en string) string {
	if IsZH() {
		return zh
	}
	return en
}

// ScopeLabel returns a localized display label for personal/work/shared scopes.
func ScopeLabel(scope string) string {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "personal":
		return T("个人", "personal")
	case "work":
		return T("工作", "work")
	case "shared":
		return T("共享", "shared")
	default:
		return scope
	}
}

// FormatRemaining formats a time duration until expiry concisely in the active language.
func FormatRemaining(d time.Duration) string {
	if d <= 0 {
		abs := -d
		if abs < time.Minute {
			return T("刚刚过期", "just expired")
		}
		return T("已过期 "+formatPositiveDuration(abs), "expired "+formatPositiveDuration(abs)+" ago")
	}
	return formatPositiveDuration(d)
}

func formatPositiveDuration(d time.Duration) string {
	if d < time.Minute {
		return T("<1分钟", "<1m")
	}
	days := int(d / (24 * time.Hour))
	hours := int((d % (24 * time.Hour)) / time.Hour)
	mins := int((d % time.Hour) / time.Minute)
	if days > 0 {
		if hours > 0 {
			return T(fmt.Sprintf("%d天%d小时", days, hours), fmt.Sprintf("%dd %dh", days, hours))
		}
		return T(fmt.Sprintf("%d天", days), fmt.Sprintf("%dd", days))
	}
	if hours > 0 {
		if mins > 0 {
			return T(fmt.Sprintf("%d小时%d分", hours, mins), fmt.Sprintf("%dh %dm", hours, mins))
		}
		return T(fmt.Sprintf("%d小时", hours), fmt.Sprintf("%dh", hours))
	}
	return T(fmt.Sprintf("%d分钟", mins), fmt.Sprintf("%dm", mins))
}
