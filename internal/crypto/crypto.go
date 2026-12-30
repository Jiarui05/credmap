package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	EnvelopeVersion    = 1
	DefaultArgonTime   = 3
	DefaultArgonMemKiB = 64 * 1024 // 64 MiB
	DefaultArgonThread = 4
	DefaultKeyLen      = chacha20poly1305.KeySize // 32 bytes
	SaltSize           = 16
	masterKeyAADPrefix = "credmap-master-key-v1:"
)

var (
	ErrWrongPassphrase     = errors.New("failed to unlock master key: wrong passphrase or tampered vault.key.enc")
	ErrCorruptedEnvelope   = errors.New("corrupted master key envelope")
	ErrCorruptedCiphertext = errors.New("failed to decrypt entry: wrong key or tampered ciphertext")
)

// Argon2Params records the KDF cost parameters stored alongside the wrapped master key.
type Argon2Params struct {
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
	KeyLen    uint32 `json:"key_len"`
}

// MasterKeyEnvelope is stored as vault.key.enc inside the private Git vault repo.
// The private age X25519 identity is wrapped with Argon2id + XChaCha20-Poly1305.
type MasterKeyEnvelope struct {
	Version       int          `json:"version"`
	KDF           string       `json:"kdf"`
	KDFParams     Argon2Params `json:"kdf_params"`
	Cipher        string       `json:"cipher"`
	Recipient     string       `json:"recipient"`
	SaltB64       string       `json:"salt_b64"`
	NonceB64      string       `json:"nonce_b64"`
	CiphertextB64 string       `json:"ciphertext_b64"`
}

// GenerateMasterIdentity generates a fresh X25519 age identity for a new vault.
func GenerateMasterIdentity() (*age.X25519Identity, error) {
	return age.GenerateX25519Identity()
}

// ParseIdentity parses an age X25519 private identity string.
func ParseIdentity(raw string) (*age.X25519Identity, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return nil, errors.New("empty identity key")
	}
	return age.ParseX25519Identity(cleaned)
}

// WrapMasterKey encrypts an age X25519 identity under a human passphrase using
// Argon2id + XChaCha20-Poly1305 AEAD, binding the recipient public key as AAD.
func WrapMasterKey(identity *age.X25519Identity, passphrase string) (*MasterKeyEnvelope, error) {
	return WrapMasterKeyWithParams(identity, passphrase, Argon2Params{
		Time:      DefaultArgonTime,
		MemoryKiB: DefaultArgonMemKiB,
		Threads:   DefaultArgonThread,
		KeyLen:    DefaultKeyLen,
	})
}

// WrapMasterKeyWithParams allows tests or custom profiles to specify Argon2id parameters.
func WrapMasterKeyWithParams(identity *age.X25519Identity, passphrase string, params Argon2Params) (*MasterKeyEnvelope, error) {
	if identity == nil {
		return nil, errors.New("identity cannot be nil")
	}
	if passphrase == "" {
		return nil, errors.New("passphrase cannot be empty")
	}
	if params.Time == 0 || params.MemoryKiB < 8*1024 || params.Threads == 0 || params.KeyLen != chacha20poly1305.KeySize {
		return nil, errors.New("invalid argon2id parameters")
	}

	salt := make([]byte, SaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	key := argon2.IDKey([]byte(passphrase), salt, params.Time, params.MemoryKiB, params.Threads, params.KeyLen)
	defer ZeroBytes(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("init xchacha20-poly1305: %w", err)
	}

	recipient := identity.Recipient().String()
	aad := []byte(masterKeyAADPrefix + recipient)
	plaintext := []byte(identity.String())
	defer ZeroBytes(plaintext)

	ciphertext := aead.Seal(nil, nonce, plaintext, aad)

	return &MasterKeyEnvelope{
		Version:       EnvelopeVersion,
		KDF:           "argon2id",
		KDFParams:     params,
		Cipher:        "xchacha20-poly1305",
		Recipient:     recipient,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}

// UnwrapMasterKey decrypts and verifies a MasterKeyEnvelope using the human passphrase.
func UnwrapMasterKey(env *MasterKeyEnvelope, passphrase string) (*age.X25519Identity, error) {
	if env == nil {
		return nil, ErrCorruptedEnvelope
	}
	if env.Version != EnvelopeVersion || env.KDF != "argon2id" || env.Cipher != "xchacha20-poly1305" {
		return nil, fmt.Errorf("%w: unsupported envelope version or cipher", ErrCorruptedEnvelope)
	}
	if env.KDFParams.Time == 0 || env.KDFParams.MemoryKiB == 0 || env.KDFParams.Threads == 0 || env.KDFParams.KeyLen != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("%w: invalid kdf parameters", ErrCorruptedEnvelope)
	}

	salt, err := base64.StdEncoding.DecodeString(env.SaltB64)
	if err != nil || len(salt) != SaltSize {
		return nil, fmt.Errorf("%w: invalid salt", ErrCorruptedEnvelope)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, fmt.Errorf("%w: invalid nonce", ErrCorruptedEnvelope)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil || len(ciphertext) < chacha20poly1305.Overhead {
		return nil, fmt.Errorf("%w: invalid ciphertext", ErrCorruptedEnvelope)
	}

	key := argon2.IDKey([]byte(passphrase), salt, env.KDFParams.Time, env.KDFParams.MemoryKiB, env.KDFParams.Threads, env.KDFParams.KeyLen)
	defer ZeroBytes(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("init xchacha20-poly1305: %w", err)
	}

	aad := []byte(masterKeyAADPrefix + env.Recipient)
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	defer ZeroBytes(plaintext)

	id, err := ParseIdentity(string(plaintext))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptedEnvelope, err)
	}
	if id.Recipient().String() != env.Recipient {
		return nil, fmt.Errorf("%w: recipient mismatch", ErrCorruptedEnvelope)
	}
	return id, nil
}

// MarshalEnvelope serializes a MasterKeyEnvelope to formatted JSON.
func MarshalEnvelope(env *MasterKeyEnvelope) ([]byte, error) {
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// UnmarshalEnvelope parses a MasterKeyEnvelope from JSON.
func UnmarshalEnvelope(data []byte) (*MasterKeyEnvelope, error) {
	var env MasterKeyEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptedEnvelope, err)
	}
	return &env, nil
}

// EncryptForRecipient encrypts plaintext into age v1 format (X25519 + HKDF-SHA256 + ChaCha20-Poly1305).
func EncryptForRecipient(plaintext []byte, recipientStr string) ([]byte, error) {
	recipient, err := age.ParseX25519Recipient(strings.TrimSpace(recipientStr))
	if err != nil {
		return nil, fmt.Errorf("parse age recipient: %w", err)
	}
	var out bytes.Buffer
	w, err := age.Encrypt(&out, recipient)
	if err != nil {
		return nil, fmt.Errorf("init age encryptor: %w", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, fmt.Errorf("write age ciphertext: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("finalize age ciphertext: %w", err)
	}
	return out.Bytes(), nil
}

// DecryptWithIdentity decrypts age v1 ciphertext using the provided X25519 identity.
func DecryptWithIdentity(ciphertext []byte, identity *age.X25519Identity) ([]byte, error) {
	if identity == nil {
		return nil, errors.New("identity cannot be nil")
	}
	r, err := age.Decrypt(bytes.NewReader(ciphertext), identity)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptedCiphertext, err)
	}
	plaintext, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptedCiphertext, err)
	}
	return plaintext, nil
}

// ZeroBytes overwrites a byte slice with zeros in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
