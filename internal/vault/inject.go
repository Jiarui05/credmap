package vault

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Jiarui05/credmap/internal/model"
)

// Matches `{{ credmap "entry-id" "KEY_NAME" }}` or `{{ credmap "entry-id" }}` (single or double quotes).
var injectPlaceholderRe = regexp.MustCompile(`\{\{\s*credmap\s+["']([^"']+)["'](?:\s+["']([^"']+)["'])?\s*\}\}`)

// InjectResult summarizes placeholder expansion for `credmap inject`.
type InjectResult struct {
	Rendered     []byte
	Substituted  int
	EntriesUsed  []string
	OutputPath   string
}

// InjectTemplate expands `{{ credmap "<id>" "<key>" }}` placeholders in arbitrary config templates
// (YAML, JSON, TOML, .env, etc.) while caching per-entry decryption and recording audited reads.
func InjectTemplate(svc *Service, tmpl []byte, outputPath string) (*InjectResult, error) {
	cache := make(map[string]*model.Entry)
	var entriesOrder []string
	var firstErr error
	count := 0

	out := injectPlaceholderRe.ReplaceAllStringFunc(string(tmpl), func(match string) string {
		if firstErr != nil {
			return match
		}
		sub := injectPlaceholderRe.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		rawID := strings.TrimSpace(sub[1])
		key := ""
		if len(sub) >= 3 {
			key = strings.TrimSpace(sub[2])
		}

		normID := model.NormalizeID(rawID)
		entry, ok := cache[normID]
		if !ok {
			var err error
			entry, err = svc.GetEntryWithCmd(normID, "inject", "credmap")
			if err != nil {
				firstErr = fmt.Errorf("inject %q: %w", rawID, err)
				return match
			}
			cache[normID] = entry
			entriesOrder = append(entriesOrder, normID)
		}

		val, found := extractEntryValue(entry, key)
		if !found {
			if key == "" {
				firstErr = fmt.Errorf("entry %q requires an explicit key in {{ credmap %q \"KEY\" }}", normID, normID)
			} else {
				firstErr = fmt.Errorf("key %q not found in entry %q", key, normID)
			}
			return match
		}
		count++
		return val
	})
	if firstErr != nil {
		return nil, firstErr
	}

	rendered := []byte(out)
	var writtenPath string
	if strings.TrimSpace(outputPath) != "" {
		writtenPath = ExpandHome(outputPath)
		if err := atomicWriteFile(writtenPath, rendered, 0o600); err != nil {
			return nil, fmt.Errorf("write %s: %w", writtenPath, err)
		}
	}

	return &InjectResult{
		Rendered:    rendered,
		Substituted: count,
		EntriesUsed: entriesOrder,
		OutputPath:  writtenPath,
	}, nil
}

func extractEntryValue(entry *model.Entry, key string) (string, bool) {
	if entry == nil || entry.Payload == nil {
		return "", false
	}
	p := entry.Payload
	if key == "" {
		switch entry.Meta.Kind {
		case model.KindFile, model.KindOAuth:
			if p.FileContent != "" {
				return p.FileContent, true
			}
			if len(p.Env) == 1 {
				for _, v := range p.Env {
					return v, true
				}
			}
		case model.KindPassword:
			if p.Password != "" {
				return p.Password, true
			}
		case model.KindEnv:
			if len(p.Env) == 1 {
				for _, v := range p.Env {
					return v, true
				}
			}
		}
		return "", false
	}

	switch entry.Meta.Kind {
	case model.KindEnv:
		v, ok := p.Env[key]
		return v, ok
	case model.KindOAuth:
		if v, ok := p.Env[key]; ok {
			return v, true
		}
		if key == "content" && p.FileContent != "" {
			return p.FileContent, true
		}
		if v, ok := p.Extra[key]; ok {
			return v, true
		}
	case model.KindPassword:
		switch strings.ToLower(key) {
		case "username":
			return p.Username, p.Username != ""
		case "password":
			return p.Password, p.Password != ""
		case "url":
			return p.URL, p.URL != ""
		case "totp":
			return p.TOTP, p.TOTP != ""
		case "notes":
			return p.Notes, p.Notes != ""
		default:
			v, ok := p.Extra[key]
			return v, ok
		}
	case model.KindFile:
		if key == "content" {
			return p.FileContent, true
		}
		if key == "target_path" {
			return p.TargetPath, p.TargetPath != ""
		}
	case model.KindMCP:
		if p.MCP != nil {
			if v, ok := p.MCP.Env[key]; ok {
				return v, true
			}
			if v, ok := p.MCP.Headers[key]; ok {
				return v, true
			}
			if key == "url" {
				return p.MCP.URL, p.MCP.URL != ""
			}
		}
	}
	return "", false
}
