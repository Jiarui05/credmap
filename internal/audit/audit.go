package audit

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Jiarui05/credmap/internal/model"
	"golang.org/x/term"
)

var hostSanitizeRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// Event records one audited credential read or mutation.
// It MUST NEVER store plaintext secrets or raw command arguments.
type Event struct {
	ID        string `json:"id,omitempty"`
	Timestamp string `json:"ts"`
	Action    string `json:"action"` // get, run, apply, set, delete, unlock, lock, sync, reveal, copy
	Entry     string `json:"entry,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Actor     string `json:"actor"`
	Host      string `json:"host"`
	User      string `json:"user"`
	PID       int    `json:"pid"`
	Cmd       string `json:"cmd,omitempty"` // sanitized executable basename only
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
}

// Filter controls querying and filtering of audit events.
type Filter struct {
	Entry  string
	Action string
	Actor  string
	Host   string
	Since  time.Time
	Limit  int
}

// Logger writes append-only JSONL audit records locally and mirrors them into a
// per-host vault file (audit/<hostname>.jsonl) to prevent Git merge conflicts.
type Logger struct {
	localPath     string
	vaultAuditDir string
	host          string
	user          string
	actor         string
}

// NewLogger constructs an audit Logger. Either localPath or vaultAuditDir may be empty.
func NewLogger(localPath, vaultAuditDir string) *Logger {
	host, _ := os.Hostname()
	if strings.TrimSpace(host) == "" {
		host = "unknown-host"
	}
	username := currentUsername()
	return &Logger{
		localPath:     localPath,
		vaultAuditDir: vaultAuditDir,
		host:          host,
		user:          username,
		actor:         DetectActor(username),
	}
}

// HostFileName returns the conflict-free per-host filename inside vault/audit/.
func HostFileName(host string) string {
	clean := hostSanitizeRe.ReplaceAllString(strings.TrimSpace(host), "-")
	clean = strings.Trim(clean, "-.")
	if clean == "" {
		clean = "unknown-host"
	}
	return clean + ".jsonl"
}

// Record appends an audit event to the local log and the per-host vault mirror.
func (l *Logger) Record(action, entry, kind, cmd string, err error) error {
	ev := Event{
		ID:        newEventID(),
		Timestamp: time.Now().Format(time.RFC3339Nano),
		Action:    strings.TrimSpace(action),
		Entry:     strings.TrimSpace(entry),
		Kind:      strings.TrimSpace(kind),
		Actor:     l.actor,
		Host:      l.host,
		User:      l.user,
		PID:       os.Getpid(),
		Cmd:       SanitizeCmd(cmd),
		OK:        err == nil,
	}
	if err != nil {
		ev.Error = SanitizeError(err)
	}
	return l.WriteEvent(ev)
}

// WriteEvent writes a pre-constructed Event (sanitizing Cmd and Error) to configured sinks.
func (l *Logger) WriteEvent(ev Event) error {
	if ev.ID == "" {
		ev.ID = newEventID()
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().Format(time.RFC3339Nano)
	}
	if ev.Host == "" {
		ev.Host = l.host
	}
	if ev.User == "" {
		ev.User = l.user
	}
	if ev.Actor == "" {
		ev.Actor = l.actor
	}
	if ev.PID == 0 {
		ev.PID = os.Getpid()
	}
	ev.Cmd = SanitizeCmd(ev.Cmd)
	if ev.Error != "" {
		ev.Error = model.RedactSecrets(ev.Error)
		if len(ev.Error) > 240 {
			ev.Error = ev.Error[:240] + "..."
		}
	}

	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	var firstErr error
	if l.localPath != "" {
		if err := appendJSONL(l.localPath, line); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if l.vaultAuditDir != "" {
		mirrorPath := filepath.Join(l.vaultAuditDir, HostFileName(ev.Host))
		if err := appendJSONL(mirrorPath, line); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// ReadAll aggregates and deduplicates audit events across the local file and all
// per-host audit/<hostname>.jsonl files inside the vault, returning newest first.
func ReadAll(localPath, vaultAuditDir string, filter Filter) ([]Event, error) {
	paths := make([]string, 0, 4)
	if localPath != "" {
		if _, err := os.Stat(localPath); err == nil {
			paths = append(paths, localPath)
		}
	}
	if vaultAuditDir != "" {
		entries, err := os.ReadDir(vaultAuditDir)
		if err == nil {
			for _, ent := range entries {
				if !ent.IsDir() && strings.HasSuffix(ent.Name(), ".jsonl") {
					paths = append(paths, filepath.Join(vaultAuditDir, ent.Name()))
				}
			}
		}
	}

	seen := make(map[string]struct{})
	events := make([]Event, 0, 64)
	for _, p := range paths {
		evs, err := readJSONLFile(p)
		if err != nil {
			continue
		}
		for _, ev := range evs {
			dedupKey := ev.ID
			if dedupKey == "" {
				dedupKey = fmt.Sprintf("%s|%s|%s|%s|%s|%d|%s|%t",
					ev.Timestamp, ev.Action, ev.Entry, ev.Actor, ev.Host, ev.PID, ev.Cmd, ev.OK)
			}
			if _, ok := seen[dedupKey]; ok {
				continue
			}
			seen[dedupKey] = struct{}{}
			if !matchesFilter(ev, filter) {
				continue
			}
			events = append(events, ev)
		}
	}

	sort.SliceStable(events, func(i, j int) bool {
		ti, errI := time.Parse(time.RFC3339Nano, events[i].Timestamp)
		tj, errJ := time.Parse(time.RFC3339Nano, events[j].Timestamp)
		if errI == nil && errJ == nil && !ti.Equal(tj) {
			return ti.After(tj)
		}
		return events[i].Timestamp > events[j].Timestamp
	})

	if filter.Limit > 0 && len(events) > filter.Limit {
		events = events[:filter.Limit]
	}
	return events, nil
}

// SanitizeCmd strips arguments and directory paths, keeping only the executable basename.
func SanitizeCmd(cmd string) string {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return ""
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return ""
	}
	base := filepath.Base(fields[0])
	return model.RedactSecrets(base)
}

// SanitizeError redacts secret-looking substrings and truncates error text.
func SanitizeError(err error) string {
	if err == nil {
		return ""
	}
	msg := model.RedactSecrets(err.Error())
	if len(msg) > 240 {
		return msg[:240] + "..."
	}
	return msg
}

// DetectActor identifies whether the caller is an explicit actor, an AI agent, an interactive human, or a script.
func DetectActor(username string) string {
	if custom := strings.TrimSpace(os.Getenv("CREDMAP_ACTOR")); custom != "" {
		return custom
	}
	agentHints := []struct {
		env  string
		name string
	}{
		{"ANTIGRAVITY_CONVERSATION_ID", "antigravity"},
		{"CODYNC_BOT_ID", "codync"},
		{"CLAUDECODE", "claude-code"},
		{"CODEX_THREAD_ID", "codex"},
		{"CURSOR_AGENT", "cursor"},
	}
	for _, h := range agentHints {
		if os.Getenv(h.env) != "" {
			return "agent:" + h.name
		}
	}
	if term.IsTerminal(int(os.Stdin.Fd())) || term.IsTerminal(int(os.Stdout.Fd())) {
		return "human:" + username
	}
	return "cli:" + username
}

func currentUsername() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if env := os.Getenv("USER"); env != "" {
		return env
	}
	return "unknown"
}

func appendJSONL(path string, line []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(line); err != nil {
		return err
	}
	return nil
}

func readJSONLFile(path string) ([]Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var events []Event
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		events = append(events, ev)
	}
	return events, scanner.Err()
}

func matchesFilter(ev Event, f Filter) bool {
	if f.Entry != "" && !strings.EqualFold(ev.Entry, f.Entry) {
		return false
	}
	if f.Action != "" && !strings.EqualFold(ev.Action, f.Action) {
		return false
	}
	if f.Actor != "" && !strings.Contains(strings.ToLower(ev.Actor), strings.ToLower(f.Actor)) {
		return false
	}
	if f.Host != "" && !strings.Contains(strings.ToLower(ev.Host), strings.ToLower(f.Host)) {
		return false
	}
	if !f.Since.IsZero() {
		ts, err := time.Parse(time.RFC3339Nano, ev.Timestamp)
		if err != nil || ts.Before(f.Since) {
			return false
		}
	}
	return true
}

func newEventID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
