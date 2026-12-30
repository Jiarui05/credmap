package vault

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is persisted in ~/.config/credmap/config.yaml.
type Config struct {
	VaultDir  string `yaml:"vault_dir"`
	Repo      string `yaml:"repo,omitempty"`
	AutoSync  bool   `yaml:"auto_sync"`
	AuditSync string `yaml:"audit_sync"` // on_write (default), immediate, manual
	Lang      string `yaml:"lang,omitempty"`  // zh or en
	Theme     string `yaml:"theme,omitempty"` // bubblegum (default), mocha, cyberpunk, gruvbox, swiss, flexoki
}

// Paths holds all resolved filesystem locations for credmap.
type Paths struct {
	ConfigDir      string
	ConfigPath     string
	KeyPath        string
	DataDir        string
	LocalAuditPath string
	VaultDir       string
}

// ResolvePaths computes effective directories from environment variables and config.yaml.
func ResolvePaths(overrideVaultDir string) (Paths, Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, Config{}, fmt.Errorf("resolve home directory: %w", err)
	}

	configDir := strings.TrimSpace(os.Getenv("CREDMAP_CONFIG_DIR"))
	if configDir == "" {
		if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
			configDir = filepath.Join(xdg, "credmap")
		} else {
			configDir = filepath.Join(home, ".config", "credmap")
		}
	}

	dataDir := strings.TrimSpace(os.Getenv("CREDMAP_DATA_DIR"))
	if dataDir == "" {
		if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
			dataDir = filepath.Join(xdg, "credmap")
		} else {
			dataDir = filepath.Join(home, ".local", "share", "credmap")
		}
	}

	cfgPath := filepath.Join(configDir, "config.yaml")
	cfg := Config{
		VaultDir:  filepath.Join(dataDir, "vault"),
		AutoSync:  true,
		AuditSync: "on_write",
	}

	if raw, err := os.ReadFile(cfgPath); err == nil {
		var loaded Config
		if yamlErr := yaml.Unmarshal(raw, &loaded); yamlErr == nil {
			if loaded.VaultDir != "" {
				cfg.VaultDir = loaded.VaultDir
			}
			cfg.Repo = loaded.Repo
			cfg.AutoSync = loaded.AutoSync
			if loaded.AuditSync != "" {
				cfg.AuditSync = loaded.AuditSync
			}
			if loaded.Lang != "" {
				cfg.Lang = loaded.Lang
			}
			if loaded.Theme != "" {
				cfg.Theme = loaded.Theme
			}
		}
	}

	if envVault := strings.TrimSpace(os.Getenv("CREDMAP_VAULT_DIR")); envVault != "" {
		cfg.VaultDir = envVault
	}
	if strings.TrimSpace(overrideVaultDir) != "" {
		cfg.VaultDir = overrideVaultDir
	}
	cfg.VaultDir = ExpandHome(cfg.VaultDir)

	paths := Paths{
		ConfigDir:      configDir,
		ConfigPath:     cfgPath,
		KeyPath:        filepath.Join(configDir, "identity.key"),
		DataDir:        dataDir,
		LocalAuditPath: filepath.Join(dataDir, "audit.jsonl"),
		VaultDir:       cfg.VaultDir,
	}
	return paths, cfg, nil
}

// SaveConfig atomically writes config.yaml with 0600 permissions.
func SaveConfig(cfgPath string, cfg Config) error {
	dir := filepath.Dir(cfgPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := yaml.Marshal(&cfg)
	if err != nil {
		return err
	}
	return atomicWriteFile(cfgPath, data, 0o600)
}

// ExpandHome replaces a leading "~/" with the current user's home directory.
func ExpandHome(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			if trimmed == "~" {
				return home
			}
			return filepath.Join(home, trimmed[2:])
		}
	}
	return trimmed
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".credmap-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
