package model

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	validIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

	reservedIDs = map[string]bool{
		"index": true,
		"vault": true,
		"meta":  true,
		"audit": true,
		"key":   true,
	}

	// Patterns that strongly suggest an accidental plaintext secret in metadata.
	secretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`AGE-SECRET-KEY-1[0-9A-Z]{20,}`),
		regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}\b`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
		regexp.MustCompile(`\btvly-[A-Za-z0-9_-]{16,}\b`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{16,}\b`),
		regexp.MustCompile(`\bAIzaSy[0-9A-Za-z_-]{20,}\b`),
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	}
)

// NormalizeID converts a user-supplied name or slug into a clean entry ID.
func NormalizeID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	prevSep := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevSep = false
		case r == '-' || r == '_' || r == ' ' || r == '.' || r == '/':
			if b.Len() > 0 && !prevSep {
				if r == '_' {
					b.WriteByte('_')
				} else {
					b.WriteByte('-')
				}
				prevSep = true
			}
		}
	}
	res := strings.Trim(b.String(), "-_")
	if len(res) > 64 {
		res = strings.TrimRight(res[:64], "-_")
	}
	return res
}

// ValidateID checks that an entry ID is safe for filenames and slugs.
func ValidateID(id string) error {
	if id == "" {
		return errors.New("entry id cannot be empty")
	}
	if !validIDRe.MatchString(id) {
		return fmt.Errorf("invalid entry id %q: must match ^[a-z0-9][a-z0-9_-]{0,63}$", id)
	}
	if reservedIDs[id] {
		return fmt.Errorf("entry id %q is reserved", id)
	}
	return nil
}

// ValidateKind checks that a Kind value is recognized.
func ValidateKind(k Kind) error {
	switch k {
	case KindEnv, KindPassword, KindFile, KindMCP, KindOAuth:
		return nil
	default:
		return fmt.Errorf("invalid kind %q: must be one of env, password, file, mcp, oauth", k)
	}
}

// ValidateScope checks that a Scope value is recognized (defaults to personal if empty).
func ValidateScope(s Scope) error {
	switch s {
	case ScopePersonal, ScopeWork, ScopeShared:
		return nil
	default:
		return fmt.Errorf("invalid scope %q: must be one of personal, work, shared", s)
	}
}

// ParseFlexibleDuration parses standard Go durations plus day suffix (e.g. "7d", "48h", "30m").
func ParseFlexibleDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("duration cannot be empty")
	}
	if strings.HasSuffix(s, "d") {
		daysStr := strings.TrimSuffix(s, "d")
		days, err := strconv.Atoi(daysStr)
		if err != nil || days < 0 {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	return d, nil
}

// ValidateMeta validates plaintext Skill metadata and blocks accidental secret leaks.
func ValidateMeta(m *Meta) error {
	if m == nil {
		return errors.New("metadata cannot be nil")
	}
	if err := ValidateID(m.ID); err != nil {
		return err
	}
	if err := ValidateKind(m.Kind); err != nil {
		return err
	}
	if m.Scope == "" {
		m.Scope = ScopePersonal
	}
	if err := ValidateScope(m.Scope); err != nil {
		return err
	}
	if strings.TrimSpace(m.Name) == "" {
		m.Name = m.ID
	}
	if strings.TrimSpace(m.Summary) == "" {
		return errors.New("summary is required so agents and humans know what this credential is for")
	}

	// Secret-leak guard across all plaintext fields.
	fields := map[string]string{
		"name":        m.Name,
		"summary":     m.Summary,
		"description": m.Description,
		"usage_hint":  m.UsageHint,
		"target_path": m.TargetPath,
	}
	if m.KeepAlive != nil {
		fields["keepalive.status_cmd"] = m.KeepAlive.StatusCmd
		fields["keepalive.ping_cmd"] = m.KeepAlive.PingCmd
		fields["keepalive.leader_host"] = m.KeepAlive.LeaderHost
		fields["keepalive.expiry_json_path"] = m.KeepAlive.ExpiryJSONPath
		if strings.TrimSpace(m.KeepAlive.WarnBefore) != "" {
			if _, err := ParseFlexibleDuration(m.KeepAlive.WarnBefore); err != nil {
				return fmt.Errorf("invalid keepalive.warn_before: %w", err)
			}
		}
	}
	for field, val := range fields {
		if LooksLikeSecret(val) {
			return fmt.Errorf("metadata field %q appears to contain a raw secret; keep secrets in the encrypted payload only", field)
		}
	}
	for i, w := range m.Warnings {
		if LooksLikeSecret(w) {
			return fmt.Errorf("metadata warnings[%d] appears to contain a raw secret", i)
		}
	}
	for i, t := range m.Tags {
		if LooksLikeSecret(t) {
			return fmt.Errorf("metadata tags[%d] appears to contain a raw secret", i)
		}
	}
	return nil
}

// LooksLikeSecret returns true if s matches a known high-confidence secret token format.
func LooksLikeSecret(s string) bool {
	if s == "" {
		return false
	}
	for _, re := range secretPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// RedactSecrets replaces any recognized secret patterns in a free-form string.
func RedactSecrets(s string) string {
	out := s
	for _, re := range secretPatterns {
		out = re.ReplaceAllString(out, "[REDACTED]")
	}
	return out
}
