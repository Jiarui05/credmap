package vault

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jiarui05/credmap/internal/audit"
	"github.com/Jiarui05/credmap/internal/crypto"
	"github.com/Jiarui05/credmap/internal/model"
)

func testArgon() *crypto.Argon2Params {
	return &crypto.Argon2Params{
		Time:      1,
		MemoryKiB: 8 * 1024,
		Threads:   1,
		KeyLen:    crypto.DefaultKeyLen,
	}
}

func newTestService(t *testing.T, root string) *Service {
	t.Helper()
	paths := Paths{
		ConfigDir:      filepath.Join(root, "config"),
		ConfigPath:     filepath.Join(root, "config", "config.yaml"),
		KeyPath:        filepath.Join(root, "config", "identity.key"),
		DataDir:        filepath.Join(root, "data"),
		LocalAuditPath: filepath.Join(root, "data", "audit.jsonl"),
		VaultDir:       filepath.Join(root, "vault"),
	}
	cfg := Config{
		VaultDir:  paths.VaultDir,
		AutoSync:  true,
		AuditSync: "on_write",
	}
	return NewService(paths, cfg)
}

func TestVaultUnlockOnceAndAllFourEntryKinds(t *testing.T) {
	tmp := t.TempDir()
	bare := filepath.Join(tmp, "remote.git")
	if out, err := exec.Command("git", "init", "--bare", "-b", "main", bare).CombinedOutput(); err != nil {
		t.Fatalf("init bare: %v %s", err, string(out))
	}

	svc := newTestService(t, tmp)
	initRes, err := svc.Init(InitOptions{
		Passphrase:  "master-pass-123!",
		Repo:        bare,
		AutoSync:    true,
		ArgonParams: testArgon(),
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !initRes.Sync.Pushed {
		t.Fatalf("expected initial commit pushed to bare remote")
	}

	// Simulate a brand new process opening the vault without re-entering the passphrase.
	svc2 := newTestService(t, tmp)
	if !svc2.Status().Unlocked {
		t.Fatalf("expected vault to stay unlocked via local 0600 key")
	}

	// 1. ENV entry
	if _, err := svc2.SetEntry(model.Meta{
		ID:       "monid",
		Name:     "Monid API",
		Kind:     model.KindEnv,
		Scope:    model.ScopePersonal,
		Summary:  "Monid cross-platform data API key",
		Tags:     []string{"api", "scraper"},
		Warnings: []string{"Personal account only"},
	}, model.Payload{
		Env: map[string]string{
			"MONID_API_KEY": "monid-secret-value-999",
		},
	}); err != nil {
		t.Fatalf("SetEntry env: %v", err)
	}

	// 2. PASSWORD entry
	if _, err := svc2.SetEntry(model.Meta{
		ID:      "vps-root",
		Name:    "VPS Panel",
		Kind:    model.KindPassword,
		Scope:   model.ScopePersonal,
		Summary: "Admin panel login on personal VPS",
	}, model.Payload{
		Username: "admin",
		Password: "ultra-secret-password",
		URL:      "https://panel.example.dev",
	}); err != nil {
		t.Fatalf("SetEntry password: %v", err)
	}

	// 3. FILE entry
	applyTarget := filepath.Join(tmp, "applied", "rclone.conf")
	if _, err := svc2.SetEntry(model.Meta{
		ID:         "rclone-r2",
		Name:       "Rclone R2 Config",
		Kind:       model.KindFile,
		Scope:      model.ScopePersonal,
		Summary:    "Cloudflare R2 S3 credentials for personal backups",
		FileEnvVar: "RCLONE_CONFIG",
	}, model.Payload{
		FileContent: "[r2]\ntype = s3\nsecret_access_key = r2-super-secret\n",
		FileFormat:  "raw",
		TargetPath:  applyTarget,
		FileMode:    "0600",
	}); err != nil {
		t.Fatalf("SetEntry file: %v", err)
	}

	// 4. MCP entry
	if _, err := svc2.SetEntry(model.Meta{
		ID:      "brain-mcp",
		Name:    "Brain Memory MCP",
		Kind:    model.KindMCP,
		Scope:   model.ScopePersonal,
		Summary: "Personal cross-session memory MCP at memory.example.dev",
	}, model.Payload{
		MCP: &model.MCPPayload{
			Transport: "http",
			URL:       "https://memory.example.dev/mcp?secret=stripme",
			Headers:   map[string]string{"Authorization": "Bearer brain-bearer-xyz"},
			Env:       map[string]string{"BRAIN_MCP_TOKEN": "brain-bearer-xyz"},
		},
	}); err != nil {
		t.Fatalf("SetEntry mcp: %v", err)
	}

	// Reject secret leaked into plaintext metadata
	if _, err := svc2.SetEntry(model.Meta{
		ID:      "bad-leak",
		Kind:    model.KindEnv,
		Summary: "My key is tvly-secret1234567890abcdef1234",
	}, model.Payload{Env: map[string]string{"K": "V"}}); err == nil {
		t.Fatalf("expected secret-leak guard to reject raw token in summary")
	}

	// Verify INDEX.md exists, lists all 4 entries, and contains ZERO secret values.
	indexBytes, err := os.ReadFile(filepath.Join(svc2.Paths.VaultDir, IndexFile))
	if err != nil {
		t.Fatalf("read INDEX.md: %v", err)
	}
	indexStr := string(indexBytes)
	for _, want := range []string{"monid", "vps-root", "rclone-r2", "brain-mcp", "MONID_API_KEY", "$RCLONE_CONFIG", "https://memory.example.dev/mcp"} {
		if !strings.Contains(indexStr, want) {
			t.Fatalf("INDEX.md missing %q:\n%s", want, indexStr)
		}
	}
	for _, secret := range []string{"monid-secret-value-999", "ultra-secret-password", "r2-super-secret", "brain-bearer-xyz", "stripme"} {
		if strings.Contains(indexStr, secret) {
			t.Fatalf("INDEX.md leaked secret %q!", secret)
		}
	}

	// Verify decrypting all 4 entries works without passphrase.
	en, err := svc2.GetEntry("monid", "get")
	if err != nil || en.Payload.Env["MONID_API_KEY"] != "monid-secret-value-999" {
		t.Fatalf("GetEntry monid failed: %+v err=%v", en, err)
	}
	applied, err := svc2.ApplyFile("rclone-r2", "")
	if err != nil || applied != applyTarget {
		t.Fatalf("ApplyFile failed: path=%q err=%v", applied, err)
	}
	appliedInfo, err := os.Stat(applyTarget)
	if err != nil || appliedInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on applied file, err=%v mode=%v", err, appliedInfo)
	}

	// Lock machine -> reads must fail until unlocked again with correct passphrase.
	if err := svc2.Lock(); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if _, err := svc2.GetEntry("monid", "get"); err == nil {
		t.Fatalf("expected GetEntry to fail while locked")
	}
	if err := svc2.Unlock("wrong-pass"); err == nil {
		t.Fatalf("expected Unlock to reject wrong passphrase")
	}
	if err := svc2.Unlock("master-pass-123!"); err != nil {
		t.Fatalf("Unlock valid: %v", err)
	}
	if _, err := svc2.GetEntry("brain-mcp", "get"); err != nil {
		t.Fatalf("GetEntry after re-unlock failed: %v", err)
	}
}

func TestRunWithEntriesEnvAndEphemeralFileCleanup(t *testing.T) {
	tmp := t.TempDir()
	svc := newTestService(t, tmp)
	if _, err := svc.Init(InitOptions{
		Passphrase:  "run-pass-123!",
		AutoSync:    false,
		ArgonParams: testArgon(),
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}

	if _, err := svc.SetEntry(model.Meta{
		ID:      "tavily",
		Kind:    model.KindEnv,
		Summary: "Tavily search API key",
	}, model.Payload{
		Env: map[string]string{"TAVILY_API_KEY": "tvly-live-test-token"},
	}); err != nil {
		t.Fatalf("SetEntry env: %v", err)
	}

	if _, err := svc.SetEntry(model.Meta{
		ID:         "appcfg",
		Kind:       model.KindFile,
		Summary:    "YAML config file",
		FileEnvVar: "MY_APP_YAML",
	}, model.Payload{
		FileContent: "api_key: yaml-secret-value\n",
		FileFormat:  "yaml",
	}); err != nil {
		t.Fatalf("SetEntry file: %v", err)
	}

	// Run child command that verifies env var, reads ephemeral temp file, and prints its path.
	var stdout, stderr bytes.Buffer
	script := `printf "ENV=%s\nPATH=%s\nBODY=%s\n" "$TAVILY_API_KEY" "$MY_APP_YAML" "$(cat "$MY_APP_YAML")"`
	code, err := RunWithEntries(
		context.Background(),
		svc,
		[]string{"tavily", "appcfg"},
		[]string{"sh", "-c", script},
		nil,
		&stdout,
		&stderr,
	)
	if err != nil || code != 0 {
		t.Fatalf("RunWithEntries failed: code=%d err=%v stderr=%s", code, err, stderr.String())
	}

	outStr := stdout.String()
	if !strings.Contains(outStr, "ENV=tvly-live-test-token") {
		t.Fatalf("child did not receive injected env var: %s", outStr)
	}
	if !strings.Contains(outStr, "BODY=api_key: yaml-secret-value") {
		t.Fatalf("child did not read ephemeral file content: %s", outStr)
	}

	// Extract ephemeral path and verify it was wiped and removed after exit.
	var ephPath string
	for _, line := range strings.Split(outStr, "\n") {
		if strings.HasPrefix(line, "PATH=") {
			ephPath = strings.TrimPrefix(line, "PATH=")
		}
	}
	if ephPath == "" {
		t.Fatalf("could not parse ephemeral file path from output: %s", outStr)
	}
	if _, err := os.Stat(ephPath); !os.IsNotExist(err) {
		t.Fatalf("expected ephemeral file %s to be deleted after exit", ephPath)
	}
	if _, err := os.Stat(filepath.Dir(ephPath)); !os.IsNotExist(err) {
		t.Fatalf("expected ephemeral temp dir %s to be removed after exit", filepath.Dir(ephPath))
	}

	// Verify non-zero exit code passes through cleanly.
	var out2, err2 bytes.Buffer
	exitCode, err := RunWithEntries(
		context.Background(),
		svc,
		[]string{"tavily"},
		[]string{"sh", "-c", "exit 42"},
		nil,
		&out2,
		&err2,
	)
	if err != nil || exitCode != 42 {
		t.Fatalf("expected exit code 42, got code=%d err=%v", exitCode, err)
	}

	// Verify read audit records were created for both entries with sanitized command "sh".
	runEvents, err := svc.ReadAudit(audit.Filter{Action: "run"})
	if err != nil {
		t.Fatalf("ReadAudit: %v", err)
	}
	if len(runEvents) != 3 {
		t.Fatalf("expected 3 run audit events, got %d: %+v", len(runEvents), runEvents)
	}
	for _, ev := range runEvents {
		if ev.Cmd != "sh" {
			t.Fatalf("expected sanitized cmd 'sh', got %q", ev.Cmd)
		}
	}
}
