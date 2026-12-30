package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/Jiarui05/credmap/internal/audit"
	"github.com/Jiarui05/credmap/internal/crypto"
	"github.com/Jiarui05/credmap/internal/model"
	"github.com/Jiarui05/credmap/internal/syncer"
	"gopkg.in/yaml.v3"
)

const (
	MasterKeyFile = "vault.key.enc"
	IndexFile     = "INDEX.md"
	MetaDirName   = "meta"
	VaultDirName  = "vault"
	AuditDirName  = "audit"
)

// InitOptions configures a new credmap vault initialization.
type InitOptions struct {
	Passphrase  string
	Repo        string // optional owner/repo or git remote URL
	AutoSync    bool
	ArgonParams *crypto.Argon2Params // optional override (used in fast unit tests)
}

// InitResult reports key facts after vault initialization.
type InitResult struct {
	VaultDir  string
	Recipient string
	KeyPath   string
	Sync      syncer.SyncResult
}

// Status reports current vault health, lock state, entry count, and sync remote.
type Status struct {
	Initialized bool   `json:"initialized"`
	Unlocked    bool   `json:"unlocked"`
	VaultDir    string `json:"vault_dir"`
	KeyPath     string `json:"key_path"`
	Recipient   string `json:"recipient,omitempty"`
	Remote      string `json:"remote,omitempty"`
	AutoSync    bool   `json:"auto_sync"`
	EntryCount  int    `json:"entry_count"`
}

// Service coordinates encrypted vault storage, plaintext Skill metadata, audit logs, and git sync.
type Service struct {
	Paths    Paths
	Config   Config
	KeyStore crypto.KeyStore
	Audit    *audit.Logger
}

// Open resolves paths/config and returns a ready Service handle.
func Open(overrideVaultDir string) (*Service, error) {
	paths, cfg, err := ResolvePaths(overrideVaultDir)
	if err != nil {
		return nil, err
	}
	return NewService(paths, cfg), nil
}

// NewService constructs a Service from explicit paths and config.
func NewService(paths Paths, cfg Config) *Service {
	ks := crypto.NewFileKeyStore(paths.KeyPath)
	vaultAuditDir := filepath.Join(paths.VaultDir, AuditDirName)
	return &Service{
		Paths:    paths,
		Config:   cfg,
		KeyStore: ks,
		Audit:    audit.NewLogger(paths.LocalAuditPath, vaultAuditDir),
	}
}

// MasterKeyPath returns <vault>/vault.key.enc.
func (s *Service) MasterKeyPath() string {
	return filepath.Join(s.Paths.VaultDir, MasterKeyFile)
}

// MetaPath returns <vault>/meta/<id>.yaml.
func (s *Service) MetaPath(id string) string {
	return filepath.Join(s.Paths.VaultDir, MetaDirName, id+".yaml")
}

// CipherPath returns <vault>/vault/<id>.age.
func (s *Service) CipherPath(id string) string {
	return filepath.Join(s.Paths.VaultDir, VaultDirName, id+".age")
}

// Init creates a brand-new single vault, generates a master X25519 identity,
// wraps it with Argon2id + XChaCha20-Poly1305 into vault.key.enc, unlocks this machine once,
// and writes initial INDEX.md and git commit.
func (s *Service) Init(opts InitOptions) (*InitResult, error) {
	if strings.TrimSpace(opts.Passphrase) == "" {
		return nil, errors.New("master passphrase cannot be empty")
	}
	if _, err := os.Stat(s.MasterKeyPath()); err == nil {
		return nil, fmt.Errorf("vault already initialized at %s (delete it or choose another --vault path)", s.Paths.VaultDir)
	}

	if err := syncer.InitRepo(s.Paths.VaultDir); err != nil {
		return nil, err
	}
	for _, sub := range []string{MetaDirName, VaultDirName, AuditDirName} {
		if err := os.MkdirAll(filepath.Join(s.Paths.VaultDir, sub), 0o700); err != nil {
			return nil, err
		}
	}

	// Guard against accidentally committing unwrapped local keys into the vault git repo.
	gitignore := "# Never commit unwrapped local private keys or temporary files\nidentity.key\n*.tmp\n.DS_Store\n"
	if err := atomicWriteFile(filepath.Join(s.Paths.VaultDir, ".gitignore"), []byte(gitignore), 0o644); err != nil {
		return nil, err
	}

	identity, err := crypto.GenerateMasterIdentity()
	if err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}

	var env *crypto.MasterKeyEnvelope
	if opts.ArgonParams != nil {
		env, err = crypto.WrapMasterKeyWithParams(identity, opts.Passphrase, *opts.ArgonParams)
	} else {
		env, err = crypto.WrapMasterKey(identity, opts.Passphrase)
	}
	if err != nil {
		return nil, fmt.Errorf("wrap master key: %w", err)
	}

	envBytes, err := crypto.MarshalEnvelope(env)
	if err != nil {
		return nil, err
	}
	if err := atomicWriteFile(s.MasterKeyPath(), envBytes, 0o600); err != nil {
		return nil, err
	}

	if err := s.KeyStore.Save(identity); err != nil {
		return nil, fmt.Errorf("persist local unlocked identity: %w", err)
	}

	if err := s.RegenerateIndex(); err != nil {
		return nil, err
	}

	s.Config.VaultDir = s.Paths.VaultDir
	s.Config.AutoSync = opts.AutoSync
	if strings.TrimSpace(opts.Repo) != "" {
		remoteURL, err := syncer.SetRemote(s.Paths.VaultDir, opts.Repo)
		if err != nil {
			return nil, err
		}
		s.Config.Repo = remoteURL
	}
	if err := SaveConfig(s.Paths.ConfigPath, s.Config); err != nil {
		return nil, err
	}

	_ = s.Audit.Record("init", "", "", "credmap", nil)

	syncRes, err := syncer.CommitAndPush(s.Paths.VaultDir, "credmap: initialize encrypted vault", s.Config.AutoSync)
	if err != nil {
		return nil, err
	}

	return &InitResult{
		VaultDir:  s.Paths.VaultDir,
		Recipient: env.Recipient,
		KeyPath:   s.KeyStore.Location(),
		Sync:      syncRes,
	}, nil
}

// Clone clones an existing private vault repo and updates local config.yaml.
// The user then runs `credmap unlock` once to unwrap vault.key.enc on this machine.
func (s *Service) Clone(repoSpec string) error {
	if _, err := os.Stat(s.MasterKeyPath()); err == nil {
		return fmt.Errorf("vault already exists at %s", s.Paths.VaultDir)
	}
	if err := syncer.CloneRepo(repoSpec, s.Paths.VaultDir); err != nil {
		return err
	}
	if _, err := os.Stat(s.MasterKeyPath()); err != nil {
		return fmt.Errorf("cloned repo does not contain %s: %w", MasterKeyFile, err)
	}
	s.Config.VaultDir = s.Paths.VaultDir
	s.Config.Repo = syncer.NormalizeRemoteURL(repoSpec)
	s.Config.AutoSync = true
	return SaveConfig(s.Paths.ConfigPath, s.Config)
}

// Unlock verifies the master passphrase against vault.key.enc and persists the unwrapped
// local identity once so subsequent operations on this machine need no passphrase.
func (s *Service) Unlock(passphrase string) error {
	env, err := s.readMasterEnvelope()
	if err != nil {
		_ = s.Audit.Record("unlock", "", "", "credmap", err)
		return err
	}
	id, err := crypto.UnwrapMasterKey(env, passphrase)
	if err != nil {
		_ = s.Audit.Record("unlock", "", "", "credmap", err)
		return err
	}
	if err := s.KeyStore.Save(id); err != nil {
		_ = s.Audit.Record("unlock", "", "", "credmap", err)
		return err
	}
	_ = s.Audit.Record("unlock", "", "", "credmap", nil)
	return nil
}

// Lock wipes and removes the local unwrapped identity on this machine.
func (s *Service) Lock() error {
	err := s.KeyStore.Delete()
	_ = s.Audit.Record("lock", "", "", "credmap", err)
	return err
}

// Status inspects the current vault state without decrypting any secrets.
func (s *Service) Status() Status {
	st := Status{
		VaultDir: s.Paths.VaultDir,
		KeyPath:  s.KeyStore.Location(),
		AutoSync: s.Config.AutoSync,
	}
	env, err := s.readMasterEnvelope()
	if err != nil {
		return st
	}
	st.Initialized = true
	st.Recipient = env.Recipient
	if id, err := s.KeyStore.Load(); err == nil && id.Recipient().String() == env.Recipient {
		st.Unlocked = true
	}
	if remote, err := syncer.GetRemoteURL(s.Paths.VaultDir); err == nil {
		st.Remote = remote
	}
	if metas, err := s.ListMetas(); err == nil {
		st.EntryCount = len(metas)
	}
	return st
}

// SetEntry validates plaintext Skill metadata, encrypts the payload with age X25519,
// regenerates INDEX.md, logs an audit entry, and auto-commits/pushes to GitHub.
func (s *Service) SetEntry(meta model.Meta, payload model.Payload) (syncer.SyncResult, error) {
	env, err := s.readMasterEnvelope()
	if err != nil {
		return syncer.SyncResult{}, err
	}
	// Ensure this machine has already been unlocked and matches the vault recipient.
	if _, err := s.loadVerifiedIdentity(env.Recipient); err != nil {
		return syncer.SyncResult{}, err
	}

	meta.ID = model.NormalizeID(meta.ID)
	model.SyncSchemaHints(&meta, &payload)

	now := time.Now().UTC().Truncate(time.Second)
	if existing, err := s.GetMeta(meta.ID); err == nil && !existing.CreatedAt.IsZero() {
		meta.CreatedAt = existing.CreatedAt
	} else {
		meta.CreatedAt = now
	}
	meta.UpdatedAt = now

	if err := model.ValidateMeta(&meta); err != nil {
		return syncer.SyncResult{}, err
	}

	payloadJSON, err := json.MarshalIndent(&payload, "", "  ")
	if err != nil {
		return syncer.SyncResult{}, fmt.Errorf("marshal payload: %w", err)
	}
	defer crypto.ZeroBytes(payloadJSON)

	ciphertext, err := crypto.EncryptForRecipient(payloadJSON, env.Recipient)
	if err != nil {
		return syncer.SyncResult{}, err
	}
	metaYAML, err := yaml.Marshal(&meta)
	if err != nil {
		return syncer.SyncResult{}, fmt.Errorf("marshal metadata: %w", err)
	}

	if err := atomicWriteFile(s.CipherPath(meta.ID), ciphertext, 0o600); err != nil {
		return syncer.SyncResult{}, err
	}
	if err := atomicWriteFile(s.MetaPath(meta.ID), metaYAML, 0o644); err != nil {
		return syncer.SyncResult{}, err
	}
	if err := s.RegenerateIndex(); err != nil {
		return syncer.SyncResult{}, err
	}

	_ = s.Audit.Record("set", meta.ID, string(meta.Kind), "credmap", nil)

	return syncer.CommitAndPush(
		s.Paths.VaultDir,
		fmt.Sprintf("credmap: set %s (%s)", meta.ID, meta.Kind),
		s.Config.AutoSync,
	)
}

// GetEntry decrypts an entry using the locally unlocked identity and logs a read audit record.
func (s *Service) GetEntry(id string, action string) (*model.Entry, error) {
	return s.GetEntryWithCmd(id, action, "credmap")
}

// GetEntryWithCmd decrypts an entry and records the audited read with a sanitized command name.
func (s *Service) GetEntryWithCmd(id string, action string, cmdName string) (*model.Entry, error) {
	if action == "" {
		action = "get"
	}
	normID := model.NormalizeID(id)
	if err := model.ValidateID(normID); err != nil {
		_ = s.Audit.Record(action, id, "", cmdName, err)
		return nil, err
	}

	meta, err := s.GetMeta(normID)
	if err != nil {
		_ = s.Audit.Record(action, normID, "", cmdName, err)
		return nil, err
	}

	env, err := s.readMasterEnvelope()
	if err != nil {
		_ = s.Audit.Record(action, normID, string(meta.Kind), cmdName, err)
		return nil, err
	}
	identity, err := s.loadVerifiedIdentity(env.Recipient)
	if err != nil {
		_ = s.Audit.Record(action, normID, string(meta.Kind), cmdName, err)
		return nil, err
	}

	ciphertext, err := os.ReadFile(s.CipherPath(normID))
	if err != nil {
		_ = s.Audit.Record(action, normID, string(meta.Kind), cmdName, err)
		return nil, fmt.Errorf("read encrypted payload for %q: %w", normID, err)
	}
	plaintext, err := crypto.DecryptWithIdentity(ciphertext, identity)
	if err != nil {
		_ = s.Audit.Record(action, normID, string(meta.Kind), cmdName, err)
		return nil, err
	}
	defer crypto.ZeroBytes(plaintext)

	var payload model.Payload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		_ = s.Audit.Record(action, normID, string(meta.Kind), cmdName, err)
		return nil, fmt.Errorf("decode decrypted payload for %q: %w", normID, err)
	}

	_ = s.Audit.Record(action, normID, string(meta.Kind), cmdName, nil)
	if s.Config.AuditSync == "immediate" && s.Config.AutoSync {
		_, _ = syncer.CommitAndPush(s.Paths.VaultDir, fmt.Sprintf("credmap: audit %s %s", action, normID), true)
	}

	return &model.Entry{Meta: *meta, Payload: &payload}, nil
}

// DeleteEntry removes both plaintext metadata and encrypted ciphertext, regenerates INDEX.md,
// records an audit event, and commits/pushes automatically.
func (s *Service) DeleteEntry(id string) (syncer.SyncResult, error) {
	normID := model.NormalizeID(id)
	meta, err := s.GetMeta(normID)
	if err != nil {
		_ = s.Audit.Record("delete", normID, "", "credmap", err)
		return syncer.SyncResult{}, err
	}

	if err := os.Remove(s.MetaPath(normID)); err != nil && !os.IsNotExist(err) {
		return syncer.SyncResult{}, err
	}
	if err := os.Remove(s.CipherPath(normID)); err != nil && !os.IsNotExist(err) {
		return syncer.SyncResult{}, err
	}
	if err := s.RegenerateIndex(); err != nil {
		return syncer.SyncResult{}, err
	}

	_ = s.Audit.Record("delete", normID, string(meta.Kind), "credmap", nil)
	return syncer.CommitAndPush(
		s.Paths.VaultDir,
		fmt.Sprintf("credmap: delete %s", normID),
		s.Config.AutoSync,
	)
}

// ApplyFile decrypts a file entry and materializes it to its target path with strict permissions.
func (s *Service) ApplyFile(id string, overridePath string) (string, error) {
	entry, err := s.GetEntryWithCmd(id, "apply", "credmap")
	if err != nil {
		return "", err
	}
	if entry.Meta.Kind != model.KindFile && !(entry.Meta.Kind == model.KindOAuth && entry.Payload.FileContent != "") {
		return "", fmt.Errorf("entry %q has kind %q; apply only supports file entries", entry.Meta.ID, entry.Meta.Kind)
	}
	target := strings.TrimSpace(overridePath)
	if target == "" {
		target = entry.Payload.TargetPath
	}
	if target == "" {
		return "", fmt.Errorf("entry %q has no target_path; pass --output <path>", entry.Meta.ID)
	}
	target = ExpandHome(target)

	raw, err := decodeFilePayload(entry.Payload)
	if err != nil {
		return "", err
	}
	defer crypto.ZeroBytes(raw)

	perm := os.FileMode(0o600)
	if entry.Payload.FileMode != "" {
		if parsed, parseErr := strconv.ParseUint(entry.Payload.FileMode, 8, 32); parseErr == nil {
			perm = os.FileMode(parsed)
		}
	}
	if err := atomicWriteFile(target, raw, perm); err != nil {
		return "", err
	}
	return target, nil
}

// GetMeta reads a single entry's plaintext Skill metadata (zero decryption).
func (s *Service) GetMeta(id string) (*model.Meta, error) {
	normID := model.NormalizeID(id)
	if err := model.ValidateID(normID); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(s.MetaPath(normID))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("entry %q not found", normID)
		}
		return nil, err
	}
	var m model.Meta
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse metadata for %q: %w", normID, err)
	}
	if m.ID == "" {
		m.ID = normID
	}
	return &m, nil
}

// ListMetas returns all plaintext Skill metadata sorted by ID (zero decryption).
func (s *Service) ListMetas() ([]model.Meta, error) {
	metaDir := filepath.Join(s.Paths.VaultDir, MetaDirName)
	entries, err := os.ReadDir(metaDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	metas := make([]model.Meta, 0, len(entries))
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".yaml") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(metaDir, ent.Name()))
		if err != nil {
			continue
		}
		var m model.Meta
		if err := yaml.Unmarshal(raw, &m); err != nil {
			continue
		}
		if m.ID == "" {
			m.ID = strings.TrimSuffix(ent.Name(), ".yaml")
		}
		metas = append(metas, m)
	}
	sort.Slice(metas, func(i, j int) bool {
		return metas[i].ID < metas[j].ID
	})
	return metas, nil
}

// SearchMetas filters plaintext metadata by query, kind, scope, and/or tag (zero decryption).
func (s *Service) SearchMetas(query, kind, scope, tag string) ([]model.Meta, error) {
	all, err := s.ListMetas()
	if err != nil {
		return nil, err
	}
	q := strings.ToLower(strings.TrimSpace(query))
	k := strings.ToLower(strings.TrimSpace(kind))
	sc := strings.ToLower(strings.TrimSpace(scope))
	tg := strings.ToLower(strings.TrimSpace(tag))

	out := make([]model.Meta, 0, len(all))
	for _, m := range all {
		if k != "" && strings.ToLower(string(m.Kind)) != k {
			continue
		}
		if sc != "" && strings.ToLower(string(m.Scope)) != sc {
			continue
		}
		if tg != "" {
			matchedTag := false
			for _, t := range m.Tags {
				if strings.EqualFold(t, tg) {
					matchedTag = true
					break
				}
			}
			if !matchedTag {
				continue
			}
		}
		if q != "" {
			haystack := strings.ToLower(strings.Join([]string{
				m.ID, m.Name, string(m.Kind), string(m.Scope),
				m.Summary, m.Description, m.UsageHint, m.TargetPath,
				strings.Join(m.Tags, " "),
				strings.Join(m.EnvKeys, " "),
				strings.Join(m.Warnings, " "),
			}, " "))
			if !strings.Contains(haystack, q) {
				continue
			}
		}
		out = append(out, m)
	}
	return out, nil
}

// RegenerateIndex deterministically rewrites INDEX.md from all meta/*.yaml files.
func (s *Service) RegenerateIndex() error {
	metas, err := s.ListMetas()
	if err != nil {
		return err
	}
	content := RenderIndexMarkdown(metas)
	return atomicWriteFile(filepath.Join(s.Paths.VaultDir, IndexFile), []byte(content), 0o644)
}

// Sync synchronizes the vault with the configured git remote, regenerating INDEX.md after pull.
func (s *Service) Sync() (syncer.SyncResult, error) {
	res, err := syncer.Sync(s.Paths.VaultDir, func() error {
		return s.RegenerateIndex()
	})
	_ = s.Audit.Record("sync", "", "", "credmap", err)
	return res, err
}

// ReadAudit aggregates audit events across the local machine and all synced hosts in vault/audit/.
func (s *Service) ReadAudit(filter audit.Filter) ([]audit.Event, error) {
	return audit.ReadAll(s.Paths.LocalAuditPath, filepath.Join(s.Paths.VaultDir, AuditDirName), filter)
}

func (s *Service) readMasterEnvelope() (*crypto.MasterKeyEnvelope, error) {
	raw, err := os.ReadFile(s.MasterKeyPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("vault not initialized at %s; run `credmap init` or `credmap clone <owner/repo>`", s.Paths.VaultDir)
		}
		return nil, err
	}
	return crypto.UnmarshalEnvelope(raw)
}

func (s *Service) loadVerifiedIdentity(expectedRecipient string) (*age.X25519Identity, error) {
	id, err := s.KeyStore.Load()
	if err != nil {
		return nil, err
	}
	if id.Recipient().String() != expectedRecipient {
		return nil, fmt.Errorf("local identity key does not match vault recipient; run `credmap unlock` again")
	}
	return id, nil
}
