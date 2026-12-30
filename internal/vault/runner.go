package vault

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Jiarui05/credmap/internal/crypto"
	"github.com/Jiarui05/credmap/internal/model"
)

// RunWithEntries decrypts the requested entries in memory, injects them as environment
// variables and/or ephemeral 0600 temp files into a child command, records read audit logs,
// and wipes/removes all temporary files before returning the child exit code.
func RunWithEntries(
	ctx context.Context,
	svc *Service,
	entryIDs []string,
	cmdArgs []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) (int, error) {
	if len(entryIDs) == 0 {
		return 1, errors.New("at least one entry id is required (--use <id1,id2>)")
	}
	if len(cmdArgs) == 0 {
		return 1, errors.New("command is required after --")
	}

	cmdName := cmdArgs[0]
	injectedEnv := make(map[string]string)
	var tempDir string
	var tempFiles []string

	defer func() {
		for _, tf := range tempFiles {
			wipeAndRemove(tf)
		}
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
	}()

	for _, rawID := range entryIDs {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		entry, err := svc.GetEntryWithCmd(id, "run", cmdName)
		if err != nil {
			return 1, fmt.Errorf("load entry %q: %w", id, err)
		}

		switch entry.Meta.Kind {
		case model.KindEnv:
			for k, val := range entry.Payload.Env {
				injectedEnv[k] = val
			}
		case model.KindPassword:
			prefix := "CREDMAP_" + model.EnvSafeID(entry.Meta.ID) + "_"
			if entry.Payload.Username != "" {
				injectedEnv[prefix+"USERNAME"] = entry.Payload.Username
			}
			if entry.Payload.Password != "" {
				injectedEnv[prefix+"PASSWORD"] = entry.Payload.Password
			}
			if entry.Payload.URL != "" {
				injectedEnv[prefix+"URL"] = entry.Payload.URL
			}
			if entry.Payload.TOTP != "" {
				injectedEnv[prefix+"TOTP"] = entry.Payload.TOTP
			}
			for k, val := range entry.Payload.Extra {
				injectedEnv[prefix+model.EnvSafeID(k)] = val
			}
		case model.KindFile:
			if tempDir == "" {
				dir, err := os.MkdirTemp("", "credmap-run-*")
				if err != nil {
					return 1, fmt.Errorf("create temp dir: %w", err)
				}
				if err := os.Chmod(dir, 0o700); err != nil {
					_ = os.RemoveAll(dir)
					return 1, fmt.Errorf("chmod temp dir: %w", err)
				}
				tempDir = dir
			}
			rawBytes, err := decodeFilePayload(entry.Payload)
			if err != nil {
				return 1, fmt.Errorf("decode file entry %q: %w", id, err)
			}
			ext := fileExtForFormat(entry.Payload.FileFormat, entry.Payload.TargetPath)
			filePath := filepath.Join(tempDir, entry.Meta.ID+ext)
			if err := os.WriteFile(filePath, rawBytes, 0o600); err != nil {
				crypto.ZeroBytes(rawBytes)
				return 1, fmt.Errorf("write ephemeral file for %q: %w", id, err)
			}
			crypto.ZeroBytes(rawBytes)
			tempFiles = append(tempFiles, filePath)

			envVar := entry.Meta.FileEnvVar
			if envVar == "" {
				envVar = "CREDMAP_FILE_" + model.EnvSafeID(entry.Meta.ID)
			}
			injectedEnv[envVar] = filePath
		case model.KindMCP:
			if entry.Payload.MCP != nil {
				for k, val := range entry.Payload.MCP.Env {
					injectedEnv[k] = val
				}
				prefix := "CREDMAP_MCP_" + model.EnvSafeID(entry.Meta.ID) + "_"
				if entry.Payload.MCP.URL != "" {
					injectedEnv[prefix+"URL"] = entry.Payload.MCP.URL
				}
				for hk, hv := range entry.Payload.MCP.Headers {
					injectedEnv[prefix+"HEADER_"+model.EnvSafeID(hk)] = hv
				}
			}
		case model.KindOAuth:
			for k, val := range entry.Payload.Env {
				injectedEnv[k] = val
			}
			if entry.Payload.FileContent != "" {
				if tempDir == "" {
					dir, err := os.MkdirTemp("", "credmap-run-*")
					if err != nil {
						return 1, fmt.Errorf("create temp dir: %w", err)
					}
					if err := os.Chmod(dir, 0o700); err != nil {
						_ = os.RemoveAll(dir)
						return 1, fmt.Errorf("chmod temp dir: %w", err)
					}
					tempDir = dir
				}
				rawBytes, err := decodeFilePayload(entry.Payload)
				if err != nil {
					return 1, fmt.Errorf("decode oauth file entry %q: %w", id, err)
				}
				ext := fileExtForFormat(entry.Payload.FileFormat, entry.Payload.TargetPath)
				filePath := filepath.Join(tempDir, entry.Meta.ID+ext)
				if err := os.WriteFile(filePath, rawBytes, 0o600); err != nil {
					crypto.ZeroBytes(rawBytes)
					return 1, fmt.Errorf("write ephemeral file for %q: %w", id, err)
				}
				crypto.ZeroBytes(rawBytes)
				tempFiles = append(tempFiles, filePath)
				envVar := entry.Meta.FileEnvVar
				if envVar == "" {
					envVar = "CREDMAP_FILE_" + model.EnvSafeID(entry.Meta.ID)
				}
				injectedEnv[envVar] = filePath
			}
		}
	}

	child := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	child.Stdin = stdin
	child.Stdout = stdout
	child.Stderr = stderr
	child.Env = mergeEnv(os.Environ(), injectedEnv)

	err := child.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

func decodeFilePayload(p *model.Payload) ([]byte, error) {
	if strings.EqualFold(p.FileEncoding, "base64") {
		return base64.StdEncoding.DecodeString(p.FileContent)
	}
	return []byte(p.FileContent), nil
}

func fileExtForFormat(format, targetPath string) string {
	if targetPath != "" {
		if ext := filepath.Ext(targetPath); ext != "" {
			return ext
		}
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "yaml", "yml":
		return ".yaml"
	case "json":
		return ".json"
	case "toml":
		return ".toml"
	case "env":
		return ".env"
	default:
		return ".conf"
	}
}

func mergeEnv(base []string, overrides map[string]string) []string {
	merged := make(map[string]string, len(base)+len(overrides))
	for _, kv := range base {
		if k, v, ok := strings.Cut(kv, "="); ok {
			merged[k] = v
		}
	}
	for k, v := range overrides {
		merged[k] = v
	}
	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	return out
}

func wipeAndRemove(path string) {
	info, err := os.Stat(path)
	if err == nil && info.Size() > 0 && info.Size() < 16*1024*1024 {
		zeros := make([]byte, info.Size())
		if f, openErr := os.OpenFile(path, os.O_WRONLY, 0o600); openErr == nil {
			_, _ = f.Write(zeros)
			_ = f.Sync()
			_ = f.Close()
		}
	}
	_ = os.Remove(path)
}
