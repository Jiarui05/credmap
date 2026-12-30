package vault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Jiarui05/credmap/internal/audit"
	"github.com/Jiarui05/credmap/internal/crypto"
	"github.com/Jiarui05/credmap/internal/model"
)

func newV2TestService(t *testing.T) *Service {
	t.Helper()
	tmp := t.TempDir()
	paths := Paths{
		ConfigDir:      filepath.Join(tmp, "config"),
		ConfigPath:     filepath.Join(tmp, "config", "config.yaml"),
		KeyPath:        filepath.Join(tmp, "config", "identity.key"),
		DataDir:        filepath.Join(tmp, "data"),
		LocalAuditPath: filepath.Join(tmp, "data", "audit.jsonl"),
		VaultDir:       filepath.Join(tmp, "vault"),
	}
	cfg := Config{VaultDir: paths.VaultDir, AutoSync: false, AuditSync: "on_write"}
	svc := NewService(paths, cfg)
	_, err := svc.Init(InitOptions{
		Passphrase:  "test-pass-v2",
		AutoSync:    false,
		ArgonParams: &crypto.Argon2Params{Time: 1, MemoryKiB: 16 * 1024, Threads: 1, KeyLen: 32},
	})
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	return svc
}

func TestApplyAllAndDryRun(t *testing.T) {
	svc := newV2TestService(t)
	outDir := t.TempDir()
	f1 := filepath.Join(outDir, "sub", "rclone.conf")
	f2 := filepath.Join(outDir, "cf.yaml")

	if _, err := svc.SetEntry(model.Meta{
		ID: "rclone-personal", Kind: model.KindFile, Scope: model.ScopePersonal,
		Summary: "R2 rclone config",
	}, model.Payload{
		FileContent: "[r2]\ntype = s3\n", FileFormat: "raw", TargetPath: f1, FileMode: "0600",
	}); err != nil {
		t.Fatalf("set rclone: %v", err)
	}
	if _, err := svc.SetEntry(model.Meta{
		ID: "cf-personal", Kind: model.KindFile, Scope: model.ScopePersonal,
		Summary: "Cloudflare config",
	}, model.Payload{
		FileContent: "account_id: demo\n", FileFormat: "yaml", TargetPath: f2, FileMode: "0600",
	}); err != nil {
		t.Fatalf("set cf: %v", err)
	}

	// Dry run should NOT write files.
	planned, err := svc.ApplyAll(true)
	if err != nil || len(planned) != 2 {
		t.Fatalf("ApplyAll dry-run: res=%+v err=%v", planned, err)
	}
	if _, err := os.Stat(f1); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create %s", f1)
	}

	// Real apply should materialize both with 0600 permissions.
	applied, err := svc.ApplyAll(false)
	if err != nil || len(applied) != 2 {
		t.Fatalf("ApplyAll: res=%+v err=%v", applied, err)
	}
	for _, p := range []string{f1, f2} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("expected materialized file %s: %v", p, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on %s, got %o", p, info.Mode().Perm())
		}
	}
}

func TestSyncMCPZeroPlaintextStdioAndNonDestructiveHTTPMerge(t *testing.T) {
	svc := newV2TestService(t)
	cfgDir := t.TempDir()
	agyPath := filepath.Join(cfgDir, "mcp_config.json")

	// Pre-populate an unrelated existing server that MUST be preserved.
	existing := `{"mcpServers":{"health-bridge":{"command":"/usr/local/bin/health-bridge","args":["mcp","start"],"disabled":false}},"customTopKey":"keep-me"}`
	if err := os.WriteFile(agyPath, []byte(existing), 0o600); err != nil {
		t.Fatalf("write existing config: %v", err)
	}

	// Add one stdio MCP (with secret env) and one http MCP (with Bearer header).
	if _, err := svc.SetEntry(model.Meta{
		ID: "tavily-mcp", Kind: model.KindMCP, Scope: model.ScopePersonal,
		Summary: "Tavily search stdio MCP",
	}, model.Payload{
		MCP: &model.MCPPayload{
			Transport: "stdio",
			Command:   "npx",
			Args:      []string{"-y", "tavily-mcp@latest"},
			Env:       map[string]string{"TAVILY_API_KEY": "tvly-super-secret-value-12345"},
		},
	}); err != nil {
		t.Fatalf("set tavily-mcp: %v", err)
	}
	if _, err := svc.SetEntry(model.Meta{
		ID: "brain-mcp", Kind: model.KindMCP, Scope: model.ScopePersonal,
		Summary: "Personal long-term memory MCP",
	}, model.Payload{
		MCP: &model.MCPPayload{
			Transport: "http",
			URL:       "https://memory.example.dev/mcp",
			Headers:   map[string]string{"Authorization": "Bearer brain-secret-xyz"},
		},
	}); err != nil {
		t.Fatalf("set brain-mcp: %v", err)
	}

	res, err := SyncMCP(svc, MCPSyncOptions{
		Client:     MCPClientAgy,
		ConfigPath: agyPath,
		CredmapBin: "/usr/local/bin/credmap",
	})
	if err != nil {
		t.Fatalf("SyncMCP failed: %v", err)
	}
	if len(res.Synced) != 2 {
		t.Fatalf("expected 2 synced servers, got %d", len(res.Synced))
	}
	if len(res.PreservedKeys) != 1 || res.PreservedKeys[0] != "health-bridge" {
		t.Fatalf("expected health-bridge preserved, got %+v", res.PreservedKeys)
	}

	raw, err := os.ReadFile(agyPath)
	if err != nil {
		t.Fatalf("read synced config: %v", err)
	}
	info, _ := os.Stat(agyPath)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on synced mcp config, got %o", info.Mode().Perm())
	}

	// CRITICAL SECURITY CHECK: stdio secret MUST NEVER appear in mcp_config.json!
	if strings.Contains(string(raw), "tvly-super-secret-value-12345") {
		t.Fatalf("stdio secret leaked into mcp_config.json!\n%s", string(raw))
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse synced json: %v", err)
	}
	if parsed["customTopKey"] != "keep-me" {
		t.Fatalf("unrelated top-level key was lost")
	}
	servers := parsed["mcpServers"].(map[string]any)
	if _, ok := servers["health-bridge"]; !ok {
		t.Fatalf("existing health-bridge server was clobbered")
	}
	tav := servers["tavily-mcp"].(map[string]any)
	if tav["command"] != "/usr/local/bin/credmap" {
		t.Fatalf("expected credmap stdio wrapper command, got %v", tav["command"])
	}
	brain := servers["brain-mcp"].(map[string]any)
	if brain["serverUrl"] != "https://memory.example.dev/mcp" {
		t.Fatalf("expected agy serverUrl key, got %+v", brain)
	}
}

func TestInjectTemplateAndAudit(t *testing.T) {
	svc := newV2TestService(t)
	if _, err := svc.SetEntry(model.Meta{
		ID: "monid", Kind: model.KindEnv, Scope: model.ScopePersonal,
		Summary: "Monid API",
	}, model.Payload{
		Env: map[string]string{"MONID_API_KEY": "mnd_secret_999", "MONID_URL": "https://api.monid.ai"},
	}); err != nil {
		t.Fatalf("set monid: %v", err)
	}

	tmpl := []byte("api_key: {{ credmap \"monid\" \"MONID_API_KEY\" }}\nurl: {{ credmap 'monid' 'MONID_URL' }}\nother: {{ keep_untouched }}\n")
	outPath := filepath.Join(t.TempDir(), "rendered.yaml")
	res, err := InjectTemplate(svc, tmpl, outPath)
	if err != nil {
		t.Fatalf("InjectTemplate failed: %v", err)
	}
	if res.Substituted != 2 {
		t.Fatalf("expected 2 substitutions, got %d", res.Substituted)
	}
	got, _ := os.ReadFile(outPath)
	if !strings.Contains(string(got), "api_key: mnd_secret_999") || !strings.Contains(string(got), "{{ keep_untouched }}") {
		t.Fatalf("unexpected rendered content:\n%s", string(got))
	}
	info, _ := os.Stat(outPath)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on injected file, got %o", info.Mode().Perm())
	}

	// Only 1 audited inject read for monid despite 2 placeholders (cached decryption).
	evs, _ := svc.ReadAudit(audit.Filter{Entry: "monid", Action: "inject"})
	if len(evs) != 1 {
		t.Fatalf("expected 1 cached inject audit event, got %d", len(evs))
	}
}

func TestOAuthDoctorRenewAndLeaderGuard(t *testing.T) {
	svc := newV2TestService(t)
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "lark-state.json")

	// Initial state: expires in 20h (within 48h warn_before -> warning).
	initialExp := time.Now().Add(20 * time.Hour).UTC().Truncate(time.Second)
	extendedExp := time.Now().Add(7 * 24 * time.Hour).UTC().Truncate(time.Second)

	writeState := func(exp time.Time) {
		body := fmt.Sprintf(`{"identities":{"user":{"status":"ready","refreshExpiresAt":%q,"expiresAt":%q}}}`,
			exp.Format(time.RFC3339), time.Now().Add(2*time.Hour).UTC().Format(time.RFC3339))
		if err := os.WriteFile(stateFile, []byte(body), 0o600); err != nil {
			t.Fatalf("write state: %v", err)
		}
	}
	writeState(initialExp)

	pingScript := filepath.Join(tmp, "ping.sh")
	scriptBody := fmt.Sprintf("#!/bin/sh\nprintf '{\"identities\":{\"user\":{\"status\":\"ready\",\"refreshExpiresAt\":\"%s\",\"expiresAt\":\"%s\"}}}' > %s\n",
		extendedExp.Format(time.RFC3339), time.Now().Add(2*time.Hour).UTC().Format(time.RFC3339), stateFile)
	if err := os.WriteFile(pingScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatalf("write ping script: %v", err)
	}

	host, _ := os.Hostname()
	if _, err := svc.SetEntry(model.Meta{
		ID: "lark-oauth", Name: "Lark CLI OAuth", Kind: model.KindOAuth, Scope: model.ScopeWork,
		Summary: "Feishu user OAuth sliding 7d session",
		KeepAlive: &model.KeepAlive{
			StatusCmd:            "cat " + stateFile,
			ExpiryJSONPath:       "identities.user.refreshExpiresAt",
			AccessExpiryJSONPath: "identities.user.expiresAt",
			PingCmd:              pingScript,
			WarnBefore:           "48h",
			LeaderHost:           host,
		},
	}, model.Payload{}); err != nil {
		t.Fatalf("set lark-oauth: %v", err)
	}

	// Add a second OAuth entry pinned to a DIFFERENT leader host + JWT payload auto-parse.
	jwtExp := time.Now().Add(5 * 24 * time.Hour).Unix()
	jwtHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	jwtClaims := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":"user1","exp":%d}`, jwtExp)))
	fakeJWT := jwtHeader + "." + jwtClaims + ".sig"

	if _, err := svc.SetEntry(model.Meta{
		ID: "google-oauth", Name: "Google CLI OAuth", Kind: model.KindOAuth, Scope: model.ScopePersonal,
		Summary: "Google OAuth JWT payload",
		KeepAlive: &model.KeepAlive{
			PingCmd:          "true",
			WarnBefore:       "24h",
			LeaderHost:       "some-other-host-never-matches",
			AutoParsePayload: true,
		},
	}, model.Payload{
		Env: map[string]string{"ACCESS_JWT": fakeJWT},
	}); err != nil {
		t.Fatalf("set google-oauth: %v", err)
	}

	// 1. Doctor before renew: lark-oauth=warning, google-oauth=healthy (parsed from JWT!)
	reports, err := Doctor(context.Background(), svc)
	if err != nil || len(reports) != 2 {
		t.Fatalf("Doctor failed: reports=%+v err=%v", reports, err)
	}
	byID := make(map[string]HealthReport)
	for _, r := range reports {
		byID[r.EntryID] = r
	}
	if byID["lark-oauth"].Status != HealthWarning {
		t.Fatalf("expected lark-oauth warning before renew, got %+v", byID["lark-oauth"])
	}
	if byID["google-oauth"].Status != HealthHealthy || byID["google-oauth"].Source != "payload_jwt" {
		t.Fatalf("expected google-oauth healthy from payload_jwt, got %+v", byID["google-oauth"])
	}

	// 2. Renew --all: lark-oauth should extend to +7d, google-oauth should skip as non-leader.
	sum, err := Renew(context.Background(), svc, RenewOptions{All: true})
	if err != nil {
		t.Fatalf("Renew failed: %v", err)
	}
	if !sum.OK || sum.Renewed != 1 || sum.Skipped != 1 {
		t.Fatalf("unexpected renew summary: %+v", sum)
	}
	resByID := make(map[string]RenewReport)
	for _, r := range sum.Results {
		resByID[r.EntryID] = r
	}
	if resByID["lark-oauth"].Status != "renewed" || !resByID["lark-oauth"].Extended {
		t.Fatalf("expected lark-oauth renewed & extended, got %+v", resByID["lark-oauth"])
	}
	if resByID["google-oauth"].Status != "skipped" || !strings.Contains(resByID["google-oauth"].Reason, "non-leader") {
		t.Fatalf("expected google-oauth skipped as non-leader, got %+v", resByID["google-oauth"])
	}

	// 3. Audit trail should contain a renew event for lark-oauth.
	evs, _ := svc.ReadAudit(audit.Filter{Entry: "lark-oauth", Action: "renew"})
	if len(evs) != 1 || !evs[0].OK {
		t.Fatalf("expected 1 OK renew audit event, got %+v", evs)
	}
}
