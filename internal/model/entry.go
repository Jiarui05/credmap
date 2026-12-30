package model

import (
	"net/url"
	"sort"
	"strings"
	"time"
)

// Kind identifies the payload category of a credential entry.
type Kind string

const (
	KindEnv      Kind = "env"
	KindPassword Kind = "password"
	KindFile     Kind = "file"
	KindMCP      Kind = "mcp"
	KindOAuth    Kind = "oauth"
)

// AllKinds enumerates all valid entry kinds in display order.
var AllKinds = []Kind{KindEnv, KindFile, KindMCP, KindOAuth, KindPassword}

// Scope describes the ownership/trust boundary of a credential.
type Scope string

const (
	ScopePersonal Scope = "personal"
	ScopeWork     Scope = "work"
	ScopeShared   Scope = "shared"
)

// AllScopes enumerates all valid scopes.
var AllScopes = []Scope{ScopePersonal, ScopeWork, ScopeShared}

// KeepAlive configures generic OAuth / sliding-session expiry inspection and renewal.
// It is stored in plaintext metadata and MUST NEVER contain secret values.
type KeepAlive struct {
	StatusCmd            string `yaml:"status_cmd,omitempty" json:"status_cmd,omitempty"`
	ExpiryJSONPath       string `yaml:"expiry_json_path,omitempty" json:"expiry_json_path,omitempty"`
	AccessExpiryJSONPath string `yaml:"access_expiry_json_path,omitempty" json:"access_expiry_json_path,omitempty"`
	PingCmd              string `yaml:"ping_cmd,omitempty" json:"ping_cmd,omitempty"`
	WarnBefore           string `yaml:"warn_before,omitempty" json:"warn_before,omitempty"` // e.g. "48h", "7d"
	LeaderHost           string `yaml:"leader_host,omitempty" json:"leader_host,omitempty"`
	AutoParsePayload     bool   `yaml:"auto_parse_payload,omitempty" json:"auto_parse_payload,omitempty"`
}

// Meta is the plaintext, Skill-like metadata stored in meta/<id>.yaml.
// It MUST NEVER contain secret values.
type Meta struct {
	ID           string     `yaml:"id" json:"id"`
	Name         string     `yaml:"name" json:"name"`
	Kind         Kind       `yaml:"kind" json:"kind"`
	Scope        Scope      `yaml:"scope" json:"scope"`
	Summary      string     `yaml:"summary" json:"summary"`
	Description  string     `yaml:"description,omitempty" json:"description,omitempty"`
	Tags         []string   `yaml:"tags,omitempty" json:"tags,omitempty"`
	EnvKeys      []string   `yaml:"env_keys,omitempty" json:"env_keys,omitempty"`
	HeaderKeys   []string   `yaml:"header_keys,omitempty" json:"header_keys,omitempty"`
	TargetPath   string     `yaml:"target_path,omitempty" json:"target_path,omitempty"`
	FileFormat   string     `yaml:"file_format,omitempty" json:"file_format,omitempty"`
	FileMode     string     `yaml:"file_mode,omitempty" json:"file_mode,omitempty"`
	FileEnvVar   string     `yaml:"file_env_var,omitempty" json:"file_env_var,omitempty"`
	MCPTransport string     `yaml:"mcp_transport,omitempty" json:"mcp_transport,omitempty"`
	MCPURL       string     `yaml:"mcp_url,omitempty" json:"mcp_url,omitempty"`
	KeepAlive    *KeepAlive `yaml:"keepalive,omitempty" json:"keepalive,omitempty"`
	UsageHint    string     `yaml:"usage_hint,omitempty" json:"usage_hint,omitempty"`
	Warnings     []string   `yaml:"warnings,omitempty" json:"warnings,omitempty"`
	CreatedAt    time.Time  `yaml:"created_at" json:"created_at"`
	UpdatedAt    time.Time  `yaml:"updated_at" json:"updated_at"`
}

// MCPPayload stores encrypted MCP server configuration details.
type MCPPayload struct {
	Transport string            `json:"transport"` // http, sse, stdio
	URL       string            `json:"url,omitempty"`
	Command   string            `json:"command,omitempty"`
	Args      []string          `json:"args,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
}

// Payload is the encrypted JSON document stored inside vault/<id>.age.
type Payload struct {
	Version      int               `json:"version"`
	Kind         Kind              `json:"kind"`
	Env          map[string]string `json:"env,omitempty"`
	Username     string            `json:"username,omitempty"`
	Password     string            `json:"password,omitempty"`
	URL          string            `json:"url,omitempty"`
	TOTP         string            `json:"totp,omitempty"`
	Extra        map[string]string `json:"extra,omitempty"`
	Notes        string            `json:"notes,omitempty"`
	FileContent  string            `json:"file_content,omitempty"`
	FileEncoding string            `json:"file_encoding,omitempty"` // utf8 (default) or base64
	FileFormat   string            `json:"file_format,omitempty"`   // yaml, json, toml, env, raw
	TargetPath   string            `json:"target_path,omitempty"`
	FileMode     string            `json:"file_mode,omitempty"` // e.g. "0600"
	MCP          *MCPPayload       `json:"mcp,omitempty"`
}

// Entry combines plaintext Skill metadata and decrypted payload in memory.
type Entry struct {
	Meta    Meta     `json:"meta"`
	Payload *Payload `json:"payload,omitempty"`
}

// HasOAuthKeepAlive reports whether this entry participates in OAuth expiry inspection / renewal.
func (m Meta) HasOAuthKeepAlive() bool {
	return m.Kind == KindOAuth || m.KeepAlive != nil
}

// SyncSchemaHints updates non-secret schema fields on Meta based on Payload.
// Secret values are never copied into Meta.
func SyncSchemaHints(meta *Meta, payload *Payload) {
	if meta == nil || payload == nil {
		return
	}
	if payload.Version == 0 {
		payload.Version = 1
	}
	payload.Kind = meta.Kind

	meta.EnvKeys = nil
	meta.HeaderKeys = nil
	meta.MCPTransport = ""
	meta.MCPURL = ""

	switch meta.Kind {
	case KindEnv:
		meta.EnvKeys = sortedMapKeys(payload.Env)
		if meta.UsageHint == "" && meta.ID != "" {
			meta.UsageHint = "credmap run --use " + meta.ID + " -- <command>"
		}
	case KindPassword:
		if meta.UsageHint == "" && meta.ID != "" {
			meta.UsageHint = "credmap get " + meta.ID
		}
	case KindFile:
		if payload.FileFormat != "" {
			meta.FileFormat = payload.FileFormat
		}
		if payload.TargetPath != "" {
			meta.TargetPath = payload.TargetPath
		}
		if payload.FileMode != "" {
			meta.FileMode = payload.FileMode
		} else if meta.FileMode == "" {
			meta.FileMode = "0600"
			payload.FileMode = "0600"
		}
		if meta.FileEnvVar == "" && meta.ID != "" {
			meta.FileEnvVar = "CREDMAP_FILE_" + envSafeID(meta.ID)
		}
		if meta.UsageHint == "" && meta.ID != "" {
			meta.UsageHint = "credmap run --use " + meta.ID + " -- <command>"
		}
	case KindMCP:
		if payload.MCP != nil {
			meta.MCPTransport = payload.MCP.Transport
			meta.MCPURL = redactURL(payload.MCP.URL)
			meta.HeaderKeys = sortedMapKeys(payload.MCP.Headers)
			meta.EnvKeys = sortedMapKeys(payload.MCP.Env)
		}
		if meta.UsageHint == "" && meta.ID != "" {
			meta.UsageHint = "credmap mcp sync --client agy"
		}
	case KindOAuth:
		meta.EnvKeys = sortedMapKeys(payload.Env)
		if payload.FileFormat != "" {
			meta.FileFormat = payload.FileFormat
		}
		if payload.TargetPath != "" {
			meta.TargetPath = payload.TargetPath
		}
		if payload.FileContent != "" {
			if payload.FileMode != "" {
				meta.FileMode = payload.FileMode
			} else if meta.FileMode == "" {
				meta.FileMode = "0600"
				payload.FileMode = "0600"
			}
			if meta.FileEnvVar == "" && meta.ID != "" {
				meta.FileEnvVar = "CREDMAP_FILE_" + envSafeID(meta.ID)
			}
		}
		if meta.KeepAlive != nil && meta.KeepAlive.WarnBefore == "" {
			meta.KeepAlive.WarnBefore = "48h"
		}
		if meta.UsageHint == "" && meta.ID != "" {
			meta.UsageHint = "credmap renew " + meta.ID
		}
	}
}

// EnvSafeID converts an entry ID to an uppercase environment-variable-safe identifier.
func EnvSafeID(id string) string {
	return envSafeID(id)
}

func envSafeID(id string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(id) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "ENTRY"
	}
	return res
}

func sortedMapKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func redactURL(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}
