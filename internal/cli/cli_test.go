package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func execCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := NewRootCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return buf.String(), err
}

func TestCLIEndToEndWorkflow(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("CREDMAP_CONFIG_DIR", filepath.Join(tmp, "config"))
	t.Setenv("CREDMAP_DATA_DIR", filepath.Join(tmp, "data"))
	t.Setenv("CREDMAP_VAULT_DIR", filepath.Join(tmp, "vault"))
	t.Setenv("TEST_MASTER_PASS", "cli-test-passphrase-2026!")

	// 1. version
	out, err := execCLI(t, "version")
	if err != nil || !strings.Contains(out, "Argon2id") {
		t.Fatalf("version failed: out=%q err=%v", out, err)
	}

	// 2. init
	out, err = execCLI(t, "init", "--passphrase-env", "TEST_MASTER_PASS", "--no-auto-sync")
	if err != nil || !strings.Contains(out, "Initialized encrypted credmap vault") {
		t.Fatalf("init failed: out=%q err=%v", out, err)
	}

	// 3. set env entry
	out, err = execCLI(t, "set", "monid",
		"--kind", "env",
		"--scope", "personal",
		"--name", "Monid API",
		"--summary", "Cross-platform data scraper key",
		"--tags", "api,scraper",
		"--warning", "Personal account only",
		"--env", "MONID_API_KEY=monid-live-secret-abc",
	)
	if err != nil || !strings.Contains(out, "Saved encrypted entry") {
		t.Fatalf("set monid failed: out=%q err=%v", out, err)
	}

	// 4. index --format md (zero decryption, zero secrets)
	out, err = execCLI(t, "index", "--format", "md")
	if err != nil || !strings.Contains(out, "monid") || strings.Contains(out, "monid-live-secret-abc") {
		t.Fatalf("index md failed: out=%q err=%v", out, err)
	}

	// 5. info monid (zero decryption)
	out, err = execCLI(t, "info", "monid")
	if err != nil || !strings.Contains(out, "MONID_API_KEY") || strings.Contains(out, "monid-live-secret-abc") {
		t.Fatalf("info failed: out=%q err=%v", out, err)
	}

	// 6. get --key extracts exact value
	out, err = execCLI(t, "get", "monid", "--key", "MONID_API_KEY")
	if err != nil || strings.TrimSpace(out) != "monid-live-secret-abc" {
		t.Fatalf("get --key failed: out=%q err=%v", out, err)
	}

	// 7. run injects env var
	out, err = execCLI(t, "run", "--use", "monid", "--", "sh", "-c", "printf %s \"$MONID_API_KEY\"")
	if err != nil || out != "monid-live-secret-abc" {
		t.Fatalf("run failed: out=%q err=%v", out, err)
	}

	// 8. audit --json includes set, get, run events
	out, err = execCLI(t, "audit", "--entry", "monid", "--json")
	if err != nil {
		t.Fatalf("audit --json failed: %v", err)
	}
	var events []map[string]any
	if err := json.Unmarshal([]byte(out), &events); err != nil {
		t.Fatalf("parse audit json: %v\n%s", err, out)
	}
	if len(events) < 3 {
		t.Fatalf("expected >=3 audit events for monid, got %d: %s", len(events), out)
	}

	// 9. skill --install writes SKILL.md cleanly
	skillDir := filepath.Join(tmp, "skills", "credmap")
	if _, err := execCLI(t, "skill", "--install", skillDir); err != nil {
		t.Fatalf("skill --install failed: %v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(skillDir, "SKILL.md")); err != nil || !strings.Contains(string(raw), "name: credmap") {
		t.Fatalf("installed SKILL.md invalid: err=%v", err)
	}

	// 10. lock -> get fails -> unlock -> get succeeds
	if _, err := execCLI(t, "lock"); err != nil {
		t.Fatalf("lock failed: %v", err)
	}
	if _, err := execCLI(t, "get", "monid", "--key", "MONID_API_KEY"); err == nil {
		t.Fatalf("expected get to fail while locked")
	}
	if _, err := execCLI(t, "unlock", "--passphrase-env", "TEST_MASTER_PASS"); err != nil {
		t.Fatalf("unlock failed: %v", err)
	}
	out, err = execCLI(t, "get", "monid", "--key", "MONID_API_KEY")
	if err != nil || strings.TrimSpace(out) != "monid-live-secret-abc" {
		t.Fatalf("get after unlock failed: out=%q err=%v", out, err)
	}

	// 11. rm -y deletes entry cleanly
	if _, err := execCLI(t, "rm", "monid", "--yes"); err != nil {
		t.Fatalf("rm failed: %v", err)
	}
	if _, err := execCLI(t, "info", "monid"); err == nil {
		t.Fatalf("expected info to fail after rm")
	}
}

func TestCLIV2OAuthMCPSyncApplyAllInjectAndChinese(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("CREDMAP_CONFIG_DIR", filepath.Join(tmp, "config"))
	t.Setenv("CREDMAP_DATA_DIR", filepath.Join(tmp, "data"))
	t.Setenv("CREDMAP_VAULT_DIR", filepath.Join(tmp, "vault"))
	t.Setenv("TEST_MASTER_PASS", "v2-cli-passphrase-2026!")

	if _, err := execCLI(t, "init", "--passphrase-env", "TEST_MASTER_PASS", "--no-auto-sync"); err != nil {
		t.Fatalf("init: %v", err)
	}

	// Create env, file, stdio MCP, http MCP, and OAuth entries.
	if _, err := execCLI(t, "set", "tavily",
		"--kind", "env", "--scope", "personal", "--name", "Tavily 搜索",
		"--summary", "AI 联网搜索密钥", "--env", "TAVILY_API_KEY=tvly-test-abc123",
	); err != nil {
		t.Fatalf("set tavily: %v", err)
	}

	srcFile := filepath.Join(tmp, "src-cf.yaml")
	targetFile := filepath.Join(tmp, "applied", "cf.yaml")
	_ = os.WriteFile(srcFile, []byte("token: demo\n"), 0o600)
	if _, err := execCLI(t, "set", "cf-personal",
		"--kind", "file", "--scope", "personal", "--name", "Cloudflare 个人",
		"--summary", "个人域名解析配置", "--file-from", srcFile, "--target-path", targetFile,
	); err != nil {
		t.Fatalf("set cf-personal: %v", err)
	}

	if _, err := execCLI(t, "set", "tavily-mcp",
		"--kind", "mcp", "--scope", "personal", "--name", "Tavily MCP",
		"--summary", "联网搜索 stdio MCP", "--mcp-transport", "stdio",
		"--mcp-command", "npx", "--mcp-arg", "-y", "--mcp-arg", "tavily-mcp",
		"--env", "TAVILY_API_KEY=tvly-hidden-in-wrapper",
	); err != nil {
		t.Fatalf("set tavily-mcp: %v", err)
	}

	stateFile := filepath.Join(tmp, "oauth.json")
	_ = os.WriteFile(stateFile, []byte(`{"refreshExpiresAt":"2027-01-10T12:00:00Z"}`), 0o600)
	if _, err := execCLI(t, "set", "lark-oauth",
		"--kind", "oauth", "--scope", "work", "--name", "飞书 CLI",
		"--summary", "飞书 7 天滑动会话", "--status-cmd", "cat "+stateFile,
		"--expiry-json-path", "refreshExpiresAt", "--ping-cmd", "true",
	); err != nil {
		t.Fatalf("set lark-oauth: %v", err)
	}

	// Test Chinese index output via --lang zh.
	out, err := execCLI(t, "--lang", "zh", "index")
	if err != nil || !strings.Contains(out, "已解锁") || !strings.Contains(out, "用途说明") {
		t.Fatalf("chinese index failed: out=%q err=%v", out, err)
	}

	// Test apply --all
	out, err = execCLI(t, "--lang", "zh", "apply", "--all")
	if err != nil || !strings.Contains(out, "cf-personal") {
		t.Fatalf("apply --all failed: out=%q err=%v", out, err)
	}
	if _, err := os.Stat(targetFile); err != nil {
		t.Fatalf("expected target file materialized: %v", err)
	}

	// Test mcp sync --client agy
	mcpCfg := filepath.Join(tmp, "mcp_config.json")
	out, err = execCLI(t, "--lang", "zh", "mcp", "sync", "--client", "agy", "--path", mcpCfg)
	if err != nil || !strings.Contains(out, "tavily-mcp") {
		t.Fatalf("mcp sync failed: out=%q err=%v", out, err)
	}
	rawMCP, _ := os.ReadFile(mcpCfg)
	if strings.Contains(string(rawMCP), "tvly-hidden-in-wrapper") {
		t.Fatalf("stdio MCP secret leaked into config file")
	}

	// Test inject
	tmplPath := filepath.Join(tmp, "app.tmpl.yaml")
	outCfgPath := filepath.Join(tmp, "app.yaml")
	_ = os.WriteFile(tmplPath, []byte(`key: {{ credmap "tavily" "TAVILY_API_KEY" }}`), 0o600)
	if _, err := execCLI(t, "--lang", "zh", "inject", "-i", tmplPath, "-o", outCfgPath); err != nil {
		t.Fatalf("inject failed: %v", err)
	}
	gotInject, _ := os.ReadFile(outCfgPath)
	if string(gotInject) != "key: tvly-test-abc123" {
		t.Fatalf("unexpected injected content: %q", string(gotInject))
	}

	// Test doctor --json & renew --all --json
	out, err = execCLI(t, "doctor", "--json")
	if err != nil || !strings.Contains(out, "lark-oauth") || !strings.Contains(out, "healthy") {
		t.Fatalf("doctor --json failed: out=%q err=%v", out, err)
	}
	out, err = execCLI(t, "renew", "--all", "--json")
	if err != nil || !strings.Contains(out, `"ok": true`) {
		t.Fatalf("renew --all --json failed: out=%q err=%v", out, err)
	}
}

func TestSkillEmbedAndClientInstall(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	// Printed skill matches embedded single source of truth and covers key universal rules.
	printed, err := execCLI(t, "skill")
	if err != nil {
		t.Fatalf("skill print failed: %v", err)
	}
	for _, needle := range []string{
		"name: credmap",
		"Default Storage Rule",
		"Progressive Discovery",
		"Zero-Plaintext Execution",
		"credmap set",
		"credmap mcp sync",
		"credmap doctor --json",
		"credmap renew --all --json",
	} {
		if !strings.Contains(printed, needle) {
			t.Fatalf("embedded SKILL.md missing expected section/command %q", needle)
		}
	}

	// Standard agent client targets install cleanly.
	cases := map[string]string{
		"agy":    filepath.Join(home, ".gemini", "config", "skills", "credmap", "SKILL.md"),
		"claude": filepath.Join(home, ".claude", "skills", "credmap", "SKILL.md"),
		"codex":  filepath.Join(home, ".codex", "skills", "credmap", "SKILL.md"),
		"cursor": filepath.Join(home, ".cursor", "skills", "credmap", "SKILL.md"),
	}
	for client, wantPath := range cases {
		if _, err := execCLI(t, "skill", "--client", client); err != nil {
			t.Fatalf("skill --client %s failed: %v", client, err)
		}
		raw, err := os.ReadFile(wantPath)
		if err != nil {
			t.Fatalf("missing installed skill for %s at %s: %v", client, wantPath, err)
		}
		if string(raw) != printed {
			t.Fatalf("installed skill mismatch for %s", client)
		}
	}

	// Unsupported client returns a clear error.
	if _, err := execCLI(t, "skill", "--client", "unknown-agent"); err == nil {
		t.Fatalf("expected unsupported skill client to fail")
	}
}
