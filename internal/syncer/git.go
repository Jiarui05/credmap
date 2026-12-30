package syncer

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// SyncResult describes the outcome of a git commit/pull/push operation.
type SyncResult struct {
	Committed bool   `json:"committed"`
	Pulled    bool   `json:"pulled"`
	Pushed    bool   `json:"pushed"`
	Remote    string `json:"remote,omitempty"`
	Warning   string `json:"warning,omitempty"`
}

// InitRepo initializes a git repository with a main branch and clean vault .gitignore.
func InitRepo(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		return nil
	}
	if _, err := runGit(dir, "init", "-b", "main"); err != nil {
		// Fallback for older git versions without -b
		if _, err2 := runGit(dir, "init"); err2 != nil {
			return fmt.Errorf("git init: %w", err2)
		}
		_, _ = runGit(dir, "symbolic-ref", "HEAD", "refs/heads/main")
	}
	return ensureGitIdentity(dir)
}

// SetRemote sets or updates the origin remote URL (accepts owner/repo shorthand or full URL/path).
func SetRemote(dir, repoSpec string) (string, error) {
	remoteURL := NormalizeRemoteURL(repoSpec)
	if remoteURL == "" {
		return "", fmt.Errorf("empty repository specification")
	}
	if existing, err := GetRemoteURL(dir); err == nil && existing != "" {
		if _, err := runGit(dir, "remote", "set-url", "origin", remoteURL); err != nil {
			return "", fmt.Errorf("git remote set-url: %w", err)
		}
	} else {
		if _, err := runGit(dir, "remote", "add", "origin", remoteURL); err != nil {
			return "", fmt.Errorf("git remote add: %w", err)
		}
	}
	return remoteURL, nil
}

// NormalizeRemoteURL expands "owner/repo" into a GitHub HTTPS URL while preserving local paths and full URLs.
func NormalizeRemoteURL(spec string) string {
	s := strings.TrimSpace(spec)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") ||
		strings.HasPrefix(s, "git@") || strings.HasPrefix(s, "ssh://") ||
		strings.HasPrefix(s, "file://") || strings.HasPrefix(s, "/") ||
		strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") {
		return s
	}
	parts := strings.Split(s, "/")
	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		repo := strings.TrimSuffix(parts[1], ".git")
		return fmt.Sprintf("https://github.com/%s/%s.git", parts[0], repo)
	}
	return s
}

// CloneRepo clones a private vault repository using `gh repo clone` (for owner/repo) or `git clone`.
func CloneRepo(repoSpec, destDir string) error {
	if err := os.MkdirAll(filepath.Dir(destDir), 0o700); err != nil {
		return err
	}
	spec := strings.TrimSpace(repoSpec)
	isShorthand := !strings.Contains(spec, "://") && !strings.HasPrefix(spec, "/") &&
		!strings.HasPrefix(spec, "./") && !strings.HasPrefix(spec, "../") &&
		!strings.HasPrefix(spec, "git@") && strings.Count(spec, "/") == 1

	if isShorthand {
		if ghPath, err := exec.LookPath("gh"); err == nil {
			cmd := exec.Command(ghPath, "repo", "clone", spec, destDir)
			var out bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &out
			if err := cmd.Run(); err == nil {
				return ensureGitIdentity(destDir)
			}
		}
	}

	remoteURL := NormalizeRemoteURL(spec)
	cmd := exec.Command("git", "clone", remoteURL, destDir)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("clone %s: %s", remoteURL, strings.TrimSpace(out.String()))
	}
	return ensureGitIdentity(destDir)
}

// GetRemoteURL returns the configured origin URL or empty string if none.
func GetRemoteURL(dir string) (string, error) {
	out, err := runGit(dir, "remote", "get-url", "origin")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// HasRemote reports whether origin is configured.
func HasRemote(dir string) bool {
	u, err := GetRemoteURL(dir)
	return err == nil && strings.TrimSpace(u) != ""
}

// CommitAndPush stages all changes in the vault, commits them, and pushes to origin if enabled.
// On push rejection due to remote ahead, it automatically rebases once and retries.
// If offline or remote unreachable, the local commit is preserved and Warning is populated.
func CommitAndPush(dir, message string, autoPush bool) (SyncResult, error) {
	var res SyncResult
	if err := ensureGitIdentity(dir); err != nil {
		return res, err
	}
	if _, err := runGit(dir, "add", "-A"); err != nil {
		return res, fmt.Errorf("git add: %w", err)
	}
	statusOut, err := runGit(dir, "status", "--porcelain")
	if err != nil {
		return res, fmt.Errorf("git status: %w", err)
	}
	if strings.TrimSpace(statusOut) != "" {
		if _, err := runGit(dir, "commit", "-m", message); err != nil {
			return res, fmt.Errorf("git commit: %w", err)
		}
		res.Committed = true
	}

	remote, err := GetRemoteURL(dir)
	if err != nil || remote == "" {
		return res, nil
	}
	res.Remote = remote
	if !autoPush {
		return res, nil
	}

	branch := currentBranch(dir)
	if _, err := runGit(dir, "push", "-u", "origin", branch); err != nil {
		// Try rebase + retry once for non-fast-forward updates from another machine.
		if _, pullErr := runGit(dir, "pull", "--rebase", "--autostash", "origin", branch); pullErr == nil {
			res.Pulled = true
			if _, pushErr2 := runGit(dir, "push", "-u", "origin", branch); pushErr2 == nil {
				res.Pushed = true
				return res, nil
			} else {
				res.Warning = fmt.Sprintf("saved locally, push failed after rebase: %s", compactErr(pushErr2))
				return res, nil
			}
		}
		res.Warning = fmt.Sprintf("saved locally, auto-push deferred: %s", compactErr(err))
		return res, nil
	}
	res.Pushed = true
	return res, nil
}

// Sync pulls remote updates with rebase, invokes onAfterPull (e.g. to regenerate INDEX.md),
// commits any resulting local changes, and pushes back to origin.
func Sync(dir string, onAfterPull func() error) (SyncResult, error) {
	var res SyncResult
	if err := ensureGitIdentity(dir); err != nil {
		return res, err
	}

	// Commit any pending local changes before pulling.
	if _, err := runGit(dir, "add", "-A"); err != nil {
		return res, fmt.Errorf("git add: %w", err)
	}
	if st, err := runGit(dir, "status", "--porcelain"); err == nil && strings.TrimSpace(st) != "" {
		if _, err := runGit(dir, "commit", "-m", "credmap: sync local changes"); err != nil {
			return res, fmt.Errorf("git commit: %w", err)
		}
		res.Committed = true
	}

	remote, err := GetRemoteURL(dir)
	if err != nil || remote == "" {
		if onAfterPull != nil {
			if err := onAfterPull(); err != nil {
				return res, err
			}
		}
		return res, nil
	}
	res.Remote = remote
	branch := currentBranch(dir)

	// Check whether remote branch already exists before pulling.
	if refs, lsErr := runGit(dir, "ls-remote", "--heads", "origin", branch); lsErr == nil && strings.TrimSpace(refs) != "" {
		if _, err := runGit(dir, "pull", "--rebase", "--autostash", "origin", branch); err != nil {
			// If INDEX.md caused a rebase conflict, abort and resolve cleanly by regenerating INDEX.md.
			_, _ = runGit(dir, "rebase", "--abort")
			if _, mergeErr := runGit(dir, "pull", "--no-rebase", "-X", "ours", "origin", branch); mergeErr != nil {
				return res, fmt.Errorf("git pull failed: %w", err)
			}
		}
		res.Pulled = true
	}

	if onAfterPull != nil {
		if err := onAfterPull(); err != nil {
			return res, err
		}
		if _, err := runGit(dir, "add", "-A"); err == nil {
			if st, err := runGit(dir, "status", "--porcelain"); err == nil && strings.TrimSpace(st) != "" {
				if _, err := runGit(dir, "commit", "-m", "credmap: refresh index and audit"); err != nil {
					return res, fmt.Errorf("git commit index: %w", err)
				}
				res.Committed = true
			}
		}
	}

	if _, err := runGit(dir, "push", "-u", "origin", branch); err != nil {
		return res, fmt.Errorf("git push failed: %w", err)
	}
	res.Pushed = true
	return res, nil
}

func currentBranch(dir string) string {
	out, err := runGit(dir, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return "main"
	}
	b := strings.TrimSpace(out)
	if b == "" || b == "HEAD" {
		return "main"
	}
	return b
}

func ensureGitIdentity(dir string) error {
	if name, err := runGit(dir, "config", "user.name"); err != nil || strings.TrimSpace(name) == "" {
		if _, err := runGit(dir, "config", "user.name", "credmap"); err != nil {
			return err
		}
	}
	if email, err := runGit(dir, "config", "user.email"); err != nil || strings.TrimSpace(email) == "" {
		if _, err := runGit(dir, "config", "user.email", "credmap@local"); err != nil {
			return err
		}
	}
	return nil
}

func runGit(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%v: %s", err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

func compactErr(err error) string {
	s := strings.ReplaceAll(strings.TrimSpace(err.Error()), "\n", " ")
	if len(s) > 160 {
		return s[:160] + "..."
	}
	return s
}
