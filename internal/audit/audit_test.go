package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditSanitizationAndMultiHostAggregation(t *testing.T) {
	tmp := t.TempDir()
	localAudit := filepath.Join(tmp, "local", "audit.jsonl")
	vaultAuditDir := filepath.Join(tmp, "vault", "audit")

	logger := NewLogger(localAudit, vaultAuditDir)
	logger.host = "vps-ubuntu"
	logger.actor = "agent:agy"

	// Record a success event with sensitive-looking args in cmd -> only executable basename should remain.
	if err := logger.Record("run", "monid", "env", "/usr/bin/python3 fetch.py --token sk-1234567890abcdef1234567890", nil); err != nil {
		t.Fatalf("Record run: %v", err)
	}

	// Record a failure event containing a secret in the error message -> must be redacted.
	secretErr := errors.New("upstream failed with tvly-secret1234567890abcdef1234 and ghp_abcdefghijklmnopqrstuvwxyz1234")
	if err := logger.Record("get", "tavily", "env", "credmap", secretErr); err != nil {
		t.Fatalf("Record get err: %v", err)
	}

	// Simulate a second machine writing its own per-host audit file inside vault/audit/.
	otherHost := NewLogger("", vaultAuditDir)
	otherHost.host = "macbook-pro"
	otherHost.actor = "human:jerry"
	if err := otherHost.WriteEvent(Event{
		Timestamp: time.Now().Add(-2 * time.Hour).Format(time.RFC3339),
		Action:    "set",
		Entry:     "monid",
		Kind:      "env",
		Actor:     "human:jerry",
		Host:      "macbook-pro",
		User:      "jerry",
		PID:       4242,
		Cmd:       "credmap",
		OK:        true,
	}); err != nil {
		t.Fatalf("WriteEvent macbook: %v", err)
	}

	// Verify per-host files were split cleanly.
	if _, err := os.Stat(filepath.Join(vaultAuditDir, "vps-ubuntu.jsonl")); err != nil {
		t.Fatalf("expected vps-ubuntu.jsonl: %v", err)
	}
	if _, err := os.Stat(filepath.Join(vaultAuditDir, "macbook-pro.jsonl")); err != nil {
		t.Fatalf("expected macbook-pro.jsonl: %v", err)
	}

	// Verify raw audit files contain ZERO secret values.
	rawLocal, _ := os.ReadFile(localAudit)
	rawStr := string(rawLocal)
	for _, leak := range []string{"sk-1234567890abcdef1234567890", "tvly-secret1234567890abcdef1234", "ghp_abcdefghijklmnopqrstuvwxyz1234", "fetch.py"} {
		if strings.Contains(rawStr, leak) {
			t.Fatalf("audit log leaked %q:\n%s", leak, rawStr)
		}
	}

	// Aggregate across local + both vault host files -> deduplicated 3 events.
	all, err := ReadAll(localAudit, vaultAuditDir, Filter{})
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("expected 3 deduplicated events, got %d: %+v", len(all), all)
	}

	// Filter by entry=monid -> 2 events across 2 hosts.
	monidEvents, err := ReadAll(localAudit, vaultAuditDir, Filter{Entry: "monid"})
	if err != nil {
		t.Fatalf("ReadAll filter entry: %v", err)
	}
	if len(monidEvents) != 2 {
		t.Fatalf("expected 2 monid events, got %d", len(monidEvents))
	}
	if monidEvents[0].Cmd != "python3" {
		t.Fatalf("expected sanitized cmd 'python3', got %q", monidEvents[0].Cmd)
	}

	// Filter by host=macbook -> 1 event.
	macEvents, err := ReadAll(localAudit, vaultAuditDir, Filter{Host: "macbook"})
	if err != nil {
		t.Fatalf("ReadAll filter host: %v", err)
	}
	if len(macEvents) != 1 || macEvents[0].Actor != "human:jerry" {
		t.Fatalf("unexpected macbook events: %+v", macEvents)
	}

	// Filter by since (last 1h) -> excludes the 2h-old macbook event.
	recent, err := ReadAll(localAudit, vaultAuditDir, Filter{Since: time.Now().Add(-1 * time.Hour)})
	if err != nil {
		t.Fatalf("ReadAll filter since: %v", err)
	}
	if len(recent) != 2 {
		t.Fatalf("expected 2 recent events, got %d", len(recent))
	}
}
