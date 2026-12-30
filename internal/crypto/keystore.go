package crypto

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"filippo.io/age"
)

var ErrKeyNotFound = errors.New("vault is locked on this machine; run `credmap unlock` once with your master passphrase")

// KeyStore persists the unwrapped local age identity after a human runs `credmap unlock` once.
// Implementations can target a chmod-0600 file, OS Keychain, or hardware FIDO2 provider.
type KeyStore interface {
	Save(identity *age.X25519Identity) error
	Load() (*age.X25519Identity, error)
	Delete() error
	Exists() bool
	Location() string
}

// FileKeyStore stores the unwrapped local identity in a 0700 directory as a 0600 key file.
type FileKeyStore struct {
	path string
}

// NewFileKeyStore returns a FileKeyStore pointing to the given file path.
func NewFileKeyStore(path string) *FileKeyStore {
	return &FileKeyStore{path: path}
}

// Location returns the filesystem path of the persisted key.
func (s *FileKeyStore) Location() string {
	return s.path
}

// Exists checks whether a local identity file is present.
func (s *FileKeyStore) Exists() bool {
	_, err := os.Stat(s.path)
	return err == nil
}

// Save atomically persists the identity with strict 0700/0600 permissions.
func (s *FileKeyStore) Save(identity *age.X25519Identity) error {
	if identity == nil {
		return errors.New("identity cannot be nil")
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create keystore dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("chmod keystore dir: %w", err)
	}

	content := []byte(identity.String() + "\n")
	defer ZeroBytes(content)

	tmp, err := os.CreateTemp(dir, ".identity-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp key file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp key file: %w", err)
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp key file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp key file: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("commit key file: %w", err)
	}
	cleanup = false
	return nil
}

// Load reads and verifies permissions on the persisted local identity.
func (s *FileKeyStore) Load() (*age.X25519Identity, error) {
	info, err := os.Stat(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrKeyNotFound
		}
		return nil, fmt.Errorf("stat key file: %w", err)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return nil, fmt.Errorf("insecure permissions %04o on %s; expected 0600 (run chmod 600)", mode, s.path)
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	defer ZeroBytes(raw)
	return ParseIdentity(string(raw))
}

// Delete overwrites and removes the local unwrapped key file.
func (s *FileKeyStore) Delete() error {
	info, err := os.Stat(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if size := info.Size(); size > 0 && size < 1024*1024 {
		zeros := make([]byte, size)
		if f, openErr := os.OpenFile(s.path, os.O_WRONLY, 0o600); openErr == nil {
			_, _ = f.Write(zeros)
			_ = f.Sync()
			_ = f.Close()
		}
	}
	return os.Remove(s.path)
}
