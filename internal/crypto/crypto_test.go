package crypto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func fastArgonParams() Argon2Params {
	return Argon2Params{
		Time:      1,
		MemoryKiB: 8 * 1024,
		Threads:   1,
		KeyLen:    DefaultKeyLen,
	}
}

func TestMasterKeyWrapUnwrapAndTamperDetection(t *testing.T) {
	id, err := GenerateMasterIdentity()
	if err != nil {
		t.Fatalf("GenerateMasterIdentity: %v", err)
	}

	env, err := WrapMasterKeyWithParams(id, "correct-horse-battery-staple", fastArgonParams())
	if err != nil {
		t.Fatalf("WrapMasterKeyWithParams: %v", err)
	}

	// JSON roundtrip
	rawJSON, err := MarshalEnvelope(env)
	if err != nil {
		t.Fatalf("MarshalEnvelope: %v", err)
	}
	parsed, err := UnmarshalEnvelope(rawJSON)
	if err != nil {
		t.Fatalf("UnmarshalEnvelope: %v", err)
	}

	// 1. Correct passphrase succeeds
	unwrapped, err := UnwrapMasterKey(parsed, "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("UnwrapMasterKey valid: %v", err)
	}
	if unwrapped.String() != id.String() {
		t.Fatalf("unwrapped identity mismatch")
	}

	// 2. Wrong passphrase rejected
	if _, err := UnwrapMasterKey(parsed, "wrong-passphrase"); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("expected ErrWrongPassphrase, got %v", err)
	}

	// 3. Tampered ciphertext rejected
	tampered := *parsed
	ct, _ := base64.StdEncoding.DecodeString(parsed.CiphertextB64)
	ct[0] ^= 0xff
	tampered.CiphertextB64 = base64.StdEncoding.EncodeToString(ct)
	if _, err := UnwrapMasterKey(&tampered, "correct-horse-battery-staple"); err == nil {
		t.Fatalf("expected tampered ciphertext to fail authentication")
	}

	// 4. Tampered AAD (recipient) rejected
	tamperedRec := *parsed
	otherID, _ := GenerateMasterIdentity()
	tamperedRec.Recipient = otherID.Recipient().String()
	if _, err := UnwrapMasterKey(&tamperedRec, "correct-horse-battery-staple"); err == nil {
		t.Fatalf("expected tampered recipient AAD to fail authentication")
	}

	// 5. Tampered nonce rejected
	tamperedNonce := *parsed
	nonce, _ := base64.StdEncoding.DecodeString(parsed.NonceB64)
	nonce[len(nonce)-1] ^= 0x01
	tamperedNonce.NonceB64 = base64.StdEncoding.EncodeToString(nonce)
	if _, err := UnwrapMasterKey(&tamperedNonce, "correct-horse-battery-staple"); err == nil {
		t.Fatalf("expected tampered nonce to fail authentication")
	}
}

func TestAgeEntryEncryptDecryptAndTamperDetection(t *testing.T) {
	id, err := GenerateMasterIdentity()
	if err != nil {
		t.Fatalf("GenerateMasterIdentity: %v", err)
	}
	otherID, err := GenerateMasterIdentity()
	if err != nil {
		t.Fatalf("GenerateMasterIdentity other: %v", err)
	}

	secret := []byte(`{"env":{"MONID_API_KEY":"super-secret-token-123"}}`)
	ct, err := EncryptForRecipient(secret, id.Recipient().String())
	if err != nil {
		t.Fatalf("EncryptForRecipient: %v", err)
	}
	if bytes.Contains(ct, []byte("super-secret-token-123")) {
		t.Fatalf("ciphertext leaked plaintext!")
	}

	// Roundtrip decrypt
	pt, err := DecryptWithIdentity(ct, id)
	if err != nil {
		t.Fatalf("DecryptWithIdentity: %v", err)
	}
	if !bytes.Equal(pt, secret) {
		t.Fatalf("decrypted plaintext mismatch: got %q", pt)
	}

	// Wrong identity rejected
	if _, err := DecryptWithIdentity(ct, otherID); !errors.Is(err, ErrCorruptedCiphertext) {
		t.Fatalf("expected ErrCorruptedCiphertext with wrong identity, got %v", err)
	}

	// Tampered ciphertext rejected
	badCT := append([]byte(nil), ct...)
	badCT[len(badCT)-1] ^= 0x55
	if _, err := DecryptWithIdentity(badCT, id); !errors.Is(err, ErrCorruptedCiphertext) {
		t.Fatalf("expected ErrCorruptedCiphertext on tampered age file, got %v", err)
	}
}

func TestFileKeyStoreUnlockOncePersistence(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "cfg", "identity.key")
	ks := NewFileKeyStore(keyPath)

	if ks.Exists() {
		t.Fatalf("expected key not to exist initially")
	}
	if _, err := ks.Load(); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound, got %v", err)
	}

	id, err := GenerateMasterIdentity()
	if err != nil {
		t.Fatalf("GenerateMasterIdentity: %v", err)
	}
	if err := ks.Save(id); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Verify strict 0600 file permissions and 0700 dir permissions.
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("Stat key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %04o", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(keyPath))
	if err != nil {
		t.Fatalf("Stat dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 dir permissions, got %04o", dirInfo.Mode().Perm())
	}

	loaded, err := ks.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.String() != id.String() {
		t.Fatalf("loaded identity mismatch")
	}

	// Reject insecure permissions
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if _, err := ks.Load(); err == nil {
		t.Fatalf("expected Load to reject 0644 permissions")
	}
	_ = os.Chmod(keyPath, 0o600)

	// Delete wipes and removes
	if err := ks.Delete(); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if ks.Exists() {
		t.Fatalf("expected key deleted")
	}
}
