package vault

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Jiarui05/credmap/internal/model"
)

// HealthStatus classifies the lifecycle state of an OAuth / keepalive credential.
type HealthStatus string

const (
	HealthHealthy HealthStatus = "healthy"
	HealthWarning HealthStatus = "warning"
	HealthExpired HealthStatus = "expired"
	HealthError   HealthStatus = "error"
	HealthUnknown HealthStatus = "unknown"
)

// HealthReport summarizes expiry inspection for one credential entry.
type HealthReport struct {
	EntryID         string        `json:"entry_id"`
	Name            string        `json:"name"`
	Kind            model.Kind    `json:"kind"`
	Scope           model.Scope   `json:"scope"`
	Status          HealthStatus  `json:"status"`
	ExpiresAt       *time.Time    `json:"expires_at,omitempty"`
	AccessExpiresAt *time.Time    `json:"access_expires_at,omitempty"`
	RemainingSec    *int64        `json:"remaining_seconds,omitempty"`
	WarnBefore      string        `json:"warn_before"`
	LeaderHost      string        `json:"leader_host,omitempty"`
	CurrentHost     string        `json:"current_host"`
	IsLeader        bool          `json:"is_leader"`
	Source          string        `json:"source,omitempty"` // status_cmd, payload_json, payload_jwt
	PingConfigured  bool          `json:"ping_configured"`
	Message         string        `json:"message,omitempty"`
	Error           string        `json:"error,omitempty"`
}

// RenewOptions controls `credmap renew`.
type RenewOptions struct {
	EntryID string // empty when All is true
	All     bool
	Force   bool // bypass leader_host check
}

// RenewReport captures the outcome of renewing one OAuth / sliding-session entry.
type RenewReport struct {
	EntryID      string       `json:"entry_id"`
	Name         string       `json:"name"`
	Status       string       `json:"status"` // renewed, ok, skipped, warning, expired, error
	Reason       string       `json:"reason,omitempty"`
	BeforeExpiry *time.Time   `json:"before_expiry,omitempty"`
	AfterExpiry  *time.Time   `json:"after_expiry,omitempty"`
	Extended     bool         `json:"extended"`
	Health       HealthStatus `json:"health"`
	LeaderHost   string       `json:"leader_host,omitempty"`
	CurrentHost  string       `json:"current_host"`
	Error        string       `json:"error,omitempty"`
}

// RenewSummary aggregates all outcomes from a `credmap renew` run (friendly for PA routines).
type RenewSummary struct {
	OK       bool          `json:"ok"`
	Host     string        `json:"host"`
	Checked  int           `json:"checked"`
	Renewed  int           `json:"renewed"`
	Skipped  int           `json:"skipped"`
	Warnings int           `json:"warnings"`
	Failed   int           `json:"failed"`
	Results  []RenewReport `json:"results"`
}

const defaultWarnBefore = 48 * time.Hour

// Doctor inspects all OAuth / keepalive entries and returns their current health reports.
func Doctor(ctx context.Context, svc *Service) ([]HealthReport, error) {
	metas, err := svc.ListMetas()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var reports []HealthReport
	for _, m := range metas {
		if !m.HasOAuthKeepAlive() {
			continue
		}
		reports = append(reports, InspectEntryHealth(ctx, svc, m, now))
	}
	return reports, nil
}

// InspectEntryHealth checks expiry via status_cmd JSON path or decrypted JWT/OAuth payload.
func InspectEntryHealth(ctx context.Context, svc *Service, m model.Meta, now time.Time) HealthReport {
	host, _ := os.Hostname()
	if strings.TrimSpace(host) == "" {
		host = "unknown-host"
	}

	ka := m.KeepAlive
	warnStr := "48h"
	warnDur := defaultWarnBefore
	var leaderHost string
	var pingConfigured bool
	if ka != nil {
		if strings.TrimSpace(ka.WarnBefore) != "" {
			warnStr = ka.WarnBefore
			if parsed, err := model.ParseFlexibleDuration(ka.WarnBefore); err == nil {
				warnDur = parsed
			}
		}
		leaderHost = strings.TrimSpace(ka.LeaderHost)
		pingConfigured = strings.TrimSpace(ka.PingCmd) != ""
	}

	isLeader := leaderHost == "" || strings.EqualFold(leaderHost, host)
	rep := HealthReport{
		EntryID:        m.ID,
		Name:           m.Name,
		Kind:           m.Kind,
		Scope:          m.Scope,
		Status:         HealthUnknown,
		WarnBefore:     warnStr,
		LeaderHost:     leaderHost,
		CurrentHost:    host,
		IsLeader:       isLeader,
		PingConfigured: pingConfigured,
	}

	// Strategy 1: run status_cmd and extract expiry from its JSON output.
	if ka != nil && strings.TrimSpace(ka.StatusCmd) != "" {
		cmdCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()

		outBytes, err := runShellCommandWithOptionalEntry(cmdCtx, svc, m, ka.StatusCmd, "doctor")
		if err != nil {
			rep.Status = HealthError
			rep.Source = "status_cmd"
			rep.Error = model.RedactSecrets(err.Error())
			return rep
		}
		exp, accExp, parseErr := ParseExpiryFromJSON(outBytes, ka.ExpiryJSONPath, ka.AccessExpiryJSONPath)
		if parseErr != nil {
			rep.Status = HealthError
			rep.Source = "status_cmd"
			rep.Error = parseErr.Error()
			return rep
		}
		rep.Source = "status_cmd"
		rep.ExpiresAt = exp
		rep.AccessExpiresAt = accExp
		classifyHealth(&rep, now, warnDur)
		return rep
	}

	// Strategy 2: auto-parse decrypted payload (OAuth JSON / JWT exp) when unlocked.
	if ka == nil || ka.AutoParsePayload || m.Kind == model.KindOAuth {
		entry, err := svc.GetEntryWithCmd(m.ID, "doctor", "credmap")
		if err != nil {
			rep.Status = HealthError
			rep.Source = "payload"
			rep.Error = model.RedactSecrets(err.Error())
			return rep
		}
		exp, accExp, src, parseErr := parseExpiryFromPayload(entry.Payload, ka)
		if parseErr != nil {
			rep.Status = HealthUnknown
			rep.Message = parseErr.Error()
			return rep
		}
		rep.Source = src
		rep.ExpiresAt = exp
		rep.AccessExpiresAt = accExp
		classifyHealth(&rep, now, warnDur)
		return rep
	}

	rep.Message = "no status_cmd or payload expiry parser configured"
	return rep
}

// Renew triggers sliding-session keep-alive renewal across matching OAuth entries,
// guarded by an exclusive local file lock and leader_host check.
func Renew(ctx context.Context, svc *Service, opts RenewOptions) (*RenewSummary, error) {
	host, _ := os.Hostname()
	if strings.TrimSpace(host) == "" {
		host = "unknown-host"
	}

	unlock, err := acquireRenewLock(filepath.Join(svc.Paths.DataDir, "renew.lock"))
	if err != nil {
		return nil, fmt.Errorf("acquire renew lock: %w", err)
	}
	defer unlock()

	var targets []model.Meta
	if opts.All || strings.TrimSpace(opts.EntryID) == "" {
		metas, err := svc.ListMetas()
		if err != nil {
			return nil, err
		}
		for _, m := range metas {
			if m.HasOAuthKeepAlive() {
				targets = append(targets, m)
			}
		}
	} else {
		m, err := svc.GetMeta(opts.EntryID)
		if err != nil {
			return nil, err
		}
		targets = append(targets, *m)
	}

	summary := &RenewSummary{
		OK:      true,
		Host:    host,
		Checked: len(targets),
		Results: make([]RenewReport, 0, len(targets)),
	}

	for _, m := range targets {
		rep := renewSingle(ctx, svc, m, host, opts.Force)
		summary.Results = append(summary.Results, rep)
		switch rep.Status {
		case "renewed", "ok":
			summary.Renewed++
		case "skipped":
			summary.Skipped++
		case "warning":
			summary.Warnings++
		case "expired", "error":
			summary.Failed++
			summary.OK = false
		}
	}
	return summary, nil
}

func renewSingle(ctx context.Context, svc *Service, m model.Meta, host string, force bool) RenewReport {
	ka := m.KeepAlive
	rep := RenewReport{
		EntryID:     m.ID,
		Name:        m.Name,
		CurrentHost: host,
	}
	if ka != nil {
		rep.LeaderHost = strings.TrimSpace(ka.LeaderHost)
	}

	if ka == nil || strings.TrimSpace(ka.PingCmd) == "" {
		rep.Status = "skipped"
		rep.Reason = "no ping_cmd configured"
		health := InspectEntryHealth(ctx, svc, m, time.Now())
		rep.BeforeExpiry = health.ExpiresAt
		rep.AfterExpiry = health.ExpiresAt
		rep.Health = health.Status
		if health.Status == HealthWarning {
			rep.Status = "warning"
		} else if health.Status == HealthExpired {
			rep.Status = "expired"
		}
		return rep
	}

	if rep.LeaderHost != "" && !strings.EqualFold(rep.LeaderHost, host) && !force {
		rep.Status = "skipped"
		rep.Reason = fmt.Sprintf("non-leader (leader_host=%s)", rep.LeaderHost)
		rep.Health = HealthUnknown
		return rep
	}

	before := InspectEntryHealth(ctx, svc, m, time.Now())
	rep.BeforeExpiry = before.ExpiresAt

	pingCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	pingExec := firstExecToken(ka.PingCmd)
	_, pingErr := runShellCommandWithOptionalEntry(pingCtx, svc, m, ka.PingCmd, "renew")
	if pingErr != nil {
		rep.Status = "error"
		rep.Health = HealthError
		rep.Error = model.RedactSecrets(pingErr.Error())
		_ = svc.Audit.Record("renew", m.ID, string(m.Kind), pingExec, pingErr)
		return rep
	}

	after := InspectEntryHealth(ctx, svc, m, time.Now())
	rep.AfterExpiry = after.ExpiresAt
	rep.Health = after.Status
	if rep.BeforeExpiry != nil && rep.AfterExpiry != nil && rep.AfterExpiry.After(*rep.BeforeExpiry) {
		rep.Extended = true
	}

	switch after.Status {
	case HealthHealthy:
		if rep.Extended {
			rep.Status = "renewed"
		} else {
			rep.Status = "ok"
		}
	case HealthWarning:
		rep.Status = "warning"
		rep.Reason = "expiry still within warn_before threshold"
	case HealthExpired:
		rep.Status = "expired"
		rep.Reason = "token remains expired after ping_cmd"
	case HealthError:
		rep.Status = "error"
		rep.Error = after.Error
	default:
		rep.Status = "ok"
	}

	var auditErr error
	if rep.Status == "error" || rep.Status == "expired" {
		if rep.Error != "" {
			auditErr = errors.New(rep.Error)
		} else {
			auditErr = errors.New(rep.Reason)
		}
	}
	_ = svc.Audit.Record("renew", m.ID, string(m.Kind), pingExec, auditErr)
	return rep
}

func runShellCommandWithOptionalEntry(ctx context.Context, svc *Service, m model.Meta, shellCmd string, auditAction string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	// If the entry carries env or file payload (and vault is unlocked), inject it safely.
	hasPayloadToInject := len(m.EnvKeys) > 0 || m.FileEnvVar != "" || m.Kind == model.KindEnv || m.Kind == model.KindFile
	if hasPayloadToInject && svc.Status().Unlocked {
		code, err := RunWithEntries(ctx, svc, []string{m.ID}, []string{"sh", "-c", shellCmd}, nil, &stdout, &stderr)
		if err != nil {
			return nil, err
		}
		if code != 0 {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = fmt.Sprintf("command exited with code %d", code)
			}
			return nil, errors.New(msg)
		}
		return stdout.Bytes(), nil
	}

	cmd := exec.CommandContext(ctx, "sh", "-c", shellCmd)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%s: %w", msg, err)
		}
		return nil, err
	}
	_ = auditAction
	return stdout.Bytes(), nil
}

func classifyHealth(rep *HealthReport, now time.Time, warnDur time.Duration) {
	if rep.ExpiresAt == nil {
		rep.Status = HealthUnknown
		return
	}
	rem := rep.ExpiresAt.Sub(now)
	sec := int64(rem.Seconds())
	rep.RemainingSec = &sec
	switch {
	case rem <= 0:
		rep.Status = HealthExpired
	case rem <= warnDur:
		rep.Status = HealthWarning
	default:
		rep.Status = HealthHealthy
	}
}

// ParseExpiryFromJSON extracts primary and optional access expiry timestamps from JSON bytes.
func ParseExpiryFromJSON(raw []byte, primaryPath, accessPath string) (*time.Time, *time.Time, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil, errors.New("empty JSON output")
	}
	var doc any
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, nil, fmt.Errorf("invalid JSON output: %w", err)
	}

	var primary *time.Time
	var access *time.Time

	if strings.TrimSpace(primaryPath) != "" {
		v, ok := lookupJSONPath(doc, primaryPath)
		if !ok {
			return nil, nil, fmt.Errorf("expiry_json_path %q not found in JSON output", primaryPath)
		}
		t, err := ParseTimestampValue(v)
		if err != nil {
			return nil, nil, fmt.Errorf("parse %q: %w", primaryPath, err)
		}
		primary = &t
	}

	if strings.TrimSpace(accessPath) != "" {
		if v, ok := lookupJSONPath(doc, accessPath); ok {
			if t, err := ParseTimestampValue(v); err == nil {
				access = &t
			}
		}
	}

	if primary == nil {
		// Fallback auto-discovery of standard OAuth expiry keys in top-level or nested JSON.
		for _, candidate := range []string{
			"refreshExpiresAt", "refresh_expires_at", "refresh_token_expires_at",
			"expiresAt", "expires_at", "expiry", "exp",
		} {
			if v, ok := lookupFirstKey(doc, candidate); ok {
				if t, err := ParseTimestampValue(v); err == nil {
					primary = &t
					break
				}
			}
		}
	}
	if access == nil {
		for _, candidate := range []string{"expiresAt", "expires_at", "access_expires_at"} {
			if v, ok := lookupFirstKey(doc, candidate); ok {
				if t, err := ParseTimestampValue(v); err == nil {
					if primary == nil || !t.Equal(*primary) {
						access = &t
					}
					break
				}
			}
		}
	}

	if primary == nil {
		return nil, nil, errors.New("no recognizable expiry timestamp found in JSON")
	}
	return primary, access, nil
}

func parseExpiryFromPayload(p *model.Payload, ka *model.KeepAlive) (*time.Time, *time.Time, string, error) {
	if p == nil {
		return nil, nil, "", errors.New("empty payload")
	}
	var primaryPath, accessPath string
	if ka != nil {
		primaryPath = ka.ExpiryJSONPath
		accessPath = ka.AccessExpiryJSONPath
	}

	// 1. Try FileContent as JSON first, then as raw JWT.
	if strings.TrimSpace(p.FileContent) != "" {
		if exp, acc, err := ParseExpiryFromJSON([]byte(p.FileContent), primaryPath, accessPath); err == nil {
			return exp, acc, "payload_json", nil
		}
		if t, ok := ParseJWTExp(strings.TrimSpace(p.FileContent)); ok {
			return &t, nil, "payload_jwt", nil
		}
	}

	// 2. Try Env values for explicit timestamp keys or JWT tokens.
	if len(p.Env) > 0 {
		for _, k := range []string{"REFRESH_EXPIRES_AT", "OAUTH_REFRESH_EXPIRES_AT", "EXPIRES_AT", "OAUTH_EXPIRES_AT", "TOKEN_EXPIRES_AT"} {
			if v, ok := p.Env[k]; ok && strings.TrimSpace(v) != "" {
				if t, err := ParseTimestampValue(v); err == nil {
					return &t, nil, "payload_env", nil
				}
			}
		}
		for _, v := range p.Env {
			if t, ok := ParseJWTExp(strings.TrimSpace(v)); ok {
				return &t, nil, "payload_jwt", nil
			}
		}
	}

	// 3. Try Extra / Notes for JWTs.
	for _, v := range p.Extra {
		if t, ok := ParseJWTExp(strings.TrimSpace(v)); ok {
			return &t, nil, "payload_jwt", nil
		}
	}

	return nil, nil, "", errors.New("no OAuth expiry or JWT exp claim found in payload")
}

// ParseJWTExp extracts the standard `exp` Unix timestamp from a 3-segment JWT string without verifying signature.
func ParseJWTExp(token string) (time.Time, bool) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return time.Time{}, false
	}
	rawExp, ok := claims["exp"]
	if !ok {
		return time.Time{}, false
	}
	t, err := ParseTimestampValue(rawExp)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// ParseTimestampValue parses RFC3339/ISO8601 strings or Unix seconds/milliseconds numbers into time.Time.
func ParseTimestampValue(v any) (time.Time, error) {
	switch val := v.(type) {
	case float64:
		return unixNumberToTime(int64(val)), nil
	case int64:
		return unixNumberToTime(val), nil
	case int:
		return unixNumberToTime(int64(val)), nil
	case json.Number:
		n, err := val.Int64()
		if err != nil {
			return time.Time{}, err
		}
		return unixNumberToTime(n), nil
	case string:
		s := strings.TrimSpace(val)
		if s == "" {
			return time.Time{}, errors.New("empty timestamp")
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return unixNumberToTime(n), nil
		}
		layouts := []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02 15:04:05Z07:00",
			"2006-01-02 15:04:05",
			"2006-01-02T15:04:05",
			"2006-01-02",
		}
		for _, layout := range layouts {
			if t, err := time.Parse(layout, s); err == nil {
				return t, nil
			}
		}
		return time.Time{}, fmt.Errorf("unrecognized timestamp format %q", s)
	default:
		return time.Time{}, fmt.Errorf("unsupported timestamp type %T", v)
	}
}

func unixNumberToTime(n int64) time.Time {
	// Treat >= 1e12 as Unix milliseconds, otherwise Unix seconds.
	if n >= 1_000_000_000_000 {
		return time.UnixMilli(n).UTC()
	}
	return time.Unix(n, 0).UTC()
}

func lookupJSONPath(doc any, dotPath string) (any, bool) {
	cur := doc
	for _, part := range strings.Split(strings.TrimSpace(dotPath), ".") {
		if part == "" {
			continue
		}
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[part]
			if !ok {
				return nil, false
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			cur = node[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func lookupFirstKey(doc any, target string) (any, bool) {
	switch node := doc.(type) {
	case map[string]any:
		if v, ok := node[target]; ok {
			return v, true
		}
		for _, v := range node {
			if found, ok := lookupFirstKey(v, target); ok {
				return found, true
			}
		}
	case []any:
		for _, elem := range node {
			if found, ok := lookupFirstKey(elem, target); ok {
				return found, true
			}
		}
	}
	return nil, false
}

func firstExecToken(shellCmd string) string {
	fields := strings.Fields(shellCmd)
	if len(fields) == 0 {
		return "renew"
	}
	return filepath.Base(fields[0])
}

func acquireRenewLock(lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("another credmap renew is already running (%w)", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
