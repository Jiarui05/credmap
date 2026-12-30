package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Jiarui05/credmap/internal/model"
)

// ApplyResult summarizes one file materialization from `credmap apply --all`.
type ApplyResult struct {
	EntryID    string `json:"entry_id"`
	TargetPath string `json:"target_path"`
	FileMode   string `json:"file_mode"`
	DryRun     bool   `json:"dry_run"`
	Status     string `json:"status"` // applied, planned, error
	Error      string `json:"error,omitempty"`
}

// ApplyAll materializes all file (or oauth-with-file) entries that have a configured TargetPath.
func (s *Service) ApplyAll(dryRun bool) ([]ApplyResult, error) {
	metas, err := s.ListMetas()
	if err != nil {
		return nil, err
	}
	var results []ApplyResult
	for _, m := range metas {
		if (m.Kind != model.KindFile && m.Kind != model.KindOAuth) || strings.TrimSpace(m.TargetPath) == "" {
			continue
		}
		target := ExpandHome(m.TargetPath)
		mode := m.FileMode
		if mode == "" {
			mode = "0600"
		}
		if dryRun {
			results = append(results, ApplyResult{
				EntryID:    m.ID,
				TargetPath: target,
				FileMode:   mode,
				DryRun:     true,
				Status:     "planned",
			})
			continue
		}
		written, err := s.ApplyFile(m.ID, "")
		if err != nil {
			results = append(results, ApplyResult{
				EntryID:    m.ID,
				TargetPath: target,
				FileMode:   mode,
				Status:     "error",
				Error:      err.Error(),
			})
			continue
		}
		results = append(results, ApplyResult{
			EntryID:    m.ID,
			TargetPath: written,
			FileMode:   mode,
			Status:     "applied",
		})
	}
	return results, nil
}

// MCPClient identifies a target MCP configuration format.
type MCPClient string

const (
	MCPClientAgy    MCPClient = "agy"
	MCPClientClaude MCPClient = "claude"
	MCPClientCursor MCPClient = "cursor"
)

// MCPSyncOptions configures `credmap mcp sync`.
type MCPSyncOptions struct {
	Client     MCPClient
	ConfigPath string // optional custom override
	EntryIDs   []string
	CredmapBin string // binary path used in stdio zero-plaintext wrappers
	DryRun     bool
}

// MCPSyncItem describes one synced MCP entry.
type MCPSyncItem struct {
	EntryID   string `json:"entry_id"`
	Transport string `json:"transport"`
	Mode      string `json:"mode"` // stdio_wrapper (zero plaintext) or http_merge
}

// MCPSyncResult summarizes a `credmap mcp sync` execution.
type MCPSyncResult struct {
	Client        MCPClient     `json:"client"`
	ConfigPath    string        `json:"config_path"`
	DryRun        bool          `json:"dry_run"`
	Synced        []MCPSyncItem `json:"synced"`
	PreservedKeys []string      `json:"preserved_servers,omitempty"`
}

// DefaultMCPConfigPath returns the standard config file location for agy/claude/cursor.
func DefaultMCPConfigPath(client MCPClient) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch client {
	case MCPClientAgy:
		return filepath.Join(home, ".gemini", "config", "mcp_config.json"), nil
	case MCPClientClaude:
		return filepath.Join(home, ".claude.json"), nil
	case MCPClientCursor:
		return filepath.Join(home, ".cursor", "mcp.json"), nil
	default:
		return "", fmt.Errorf("unsupported MCP client %q: must be agy, claude, or cursor", client)
	}
}

// SyncMCP non-destructively merges Vault MCP entries into the target client's JSON config:
// - stdio entries are wrapped via `credmap run --use <id> -- <cmd> ...` (ZERO plaintext secrets on disk!)
// - http/sse entries are merged securely with 0600 permissions while preserving all unrelated servers.
func SyncMCP(svc *Service, opts MCPSyncOptions) (*MCPSyncResult, error) {
	client := MCPClient(strings.ToLower(strings.TrimSpace(string(opts.Client))))
	if client == "" {
		client = MCPClientAgy
	}
	targetPath := strings.TrimSpace(opts.ConfigPath)
	if targetPath == "" {
		var err error
		targetPath, err = DefaultMCPConfigPath(client)
		if err != nil {
			return nil, err
		}
	} else {
		targetPath = ExpandHome(targetPath)
	}

	credmapBin := strings.TrimSpace(opts.CredmapBin)
	if credmapBin == "" {
		if exe, err := os.Executable(); err == nil && exe != "" {
			credmapBin = exe
		} else {
			credmapBin = "credmap"
		}
	}

	metas, err := svc.ListMetas()
	if err != nil {
		return nil, err
	}
	wanted := make(map[string]bool)
	for _, raw := range opts.EntryIDs {
		if id := model.NormalizeID(raw); id != "" {
			wanted[id] = true
		}
	}

	var mcpMetas []model.Meta
	for _, m := range metas {
		if m.Kind != model.KindMCP {
			continue
		}
		if len(wanted) > 0 && !wanted[m.ID] {
			continue
		}
		mcpMetas = append(mcpMetas, m)
	}
	if len(mcpMetas) == 0 {
		return nil, errors.New("no matching kind=mcp entries found in vault")
	}

	// Read existing JSON root without clobbering unrelated top-level keys or servers.
	rootDoc := make(map[string]any)
	if raw, err := os.ReadFile(targetPath); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &rootDoc); err != nil {
			return nil, fmt.Errorf("parse existing MCP config %s: %w", targetPath, err)
		}
	}

	servers, _ := rootDoc["mcpServers"].(map[string]any)
	if servers == nil {
		servers = make(map[string]any)
	}

	managedIDs := make(map[string]bool, len(mcpMetas))
	synced := make([]MCPSyncItem, 0, len(mcpMetas))

	for _, m := range mcpMetas {
		entry, err := svc.GetEntryWithCmd(m.ID, "mcp-sync", "credmap")
		if err != nil {
			return nil, fmt.Errorf("decrypt MCP entry %q: %w", m.ID, err)
		}
		if entry.Payload == nil || entry.Payload.MCP == nil {
			return nil, fmt.Errorf("MCP entry %q has empty mcp payload", m.ID)
		}
		mp := entry.Payload.MCP
		transport := strings.ToLower(strings.TrimSpace(mp.Transport))
		if transport == "" {
			if mp.Command != "" {
				transport = "stdio"
			} else {
				transport = "http"
			}
		}

		managedIDs[m.ID] = true

		switch transport {
		case "stdio":
			if strings.TrimSpace(mp.Command) == "" {
				return nil, fmt.Errorf("stdio MCP entry %q is missing command", m.ID)
			}
			wrapArgs := []string{"run", "--use", m.ID, "--", mp.Command}
			wrapArgs = append(wrapArgs, mp.Args...)
			cfg := map[string]any{
				"command": credmapBin,
				"args":    wrapArgs,
			}
			if client == MCPClientAgy {
				cfg["disabled"] = false
			} else if client == MCPClientClaude {
				cfg["type"] = "stdio"
			}
			servers[m.ID] = cfg
			synced = append(synced, MCPSyncItem{
				EntryID:   m.ID,
				Transport: "stdio",
				Mode:      "stdio_wrapper",
			})

		case "http", "sse":
			if strings.TrimSpace(mp.URL) == "" {
				return nil, fmt.Errorf("%s MCP entry %q is missing url", transport, m.ID)
			}
			cfg := make(map[string]any)
			switch client {
			case MCPClientAgy:
				cfg["serverUrl"] = mp.URL
				cfg["disabled"] = false
			case MCPClientClaude:
				cfg["type"] = transport
				cfg["url"] = mp.URL
			case MCPClientCursor:
				cfg["url"] = mp.URL
			}
			if len(mp.Headers) > 0 {
				hdrs := make(map[string]string, len(mp.Headers))
				for k, v := range mp.Headers {
					hdrs[k] = v
				}
				cfg["headers"] = hdrs
			}
			servers[m.ID] = cfg
			synced = append(synced, MCPSyncItem{
				EntryID:   m.ID,
				Transport: transport,
				Mode:      "http_merge",
			})

		default:
			return nil, fmt.Errorf("unsupported MCP transport %q on entry %q", transport, m.ID)
		}
	}

	var preserved []string
	for k := range servers {
		if !managedIDs[k] {
			preserved = append(preserved, k)
		}
	}
	sort.Strings(preserved)

	rootDoc["mcpServers"] = servers

	if !opts.DryRun {
		outBytes, err := json.MarshalIndent(rootDoc, "", "  ")
		if err != nil {
			return nil, err
		}
		outBytes = append(outBytes, '\n')
		if err := atomicWriteFile(targetPath, outBytes, 0o600); err != nil {
			return nil, fmt.Errorf("write %s: %w", targetPath, err)
		}
	}

	return &MCPSyncResult{
		Client:        client,
		ConfigPath:    targetPath,
		DryRun:        opts.DryRun,
		Synced:        synced,
		PreservedKeys: preserved,
	}, nil
}
