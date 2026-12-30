package syncer

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBareRemoteAutoCommitPushAndTwoMachineSync(t *testing.T) {
	tmp := t.TempDir()
	bareRepo := filepath.Join(tmp, "origin.git")
	if out, err := exec.Command("git", "init", "--bare", "-b", "main", bareRepo).CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v (%s)", err, string(out))
	}

	// Machine A initializes and pushes initial commit.
	machineA := filepath.Join(tmp, "machine-a")
	if err := InitRepo(machineA); err != nil {
		t.Fatalf("InitRepo A: %v", err)
	}
	if _, err := SetRemote(machineA, bareRepo); err != nil {
		t.Fatalf("SetRemote A: %v", err)
	}
	if err := os.WriteFile(filepath.Join(machineA, "entry-a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatalf("write A: %v", err)
	}
	resA, err := CommitAndPush(machineA, "add entry-a", true)
	if err != nil {
		t.Fatalf("CommitAndPush A: %v", err)
	}
	if !resA.Committed || !resA.Pushed {
		t.Fatalf("expected A committed+pushed, got %+v", resA)
	}

	// Machine B clones from bare remote.
	machineB := filepath.Join(tmp, "machine-b")
	if err := CloneRepo(bareRepo, machineB); err != nil {
		t.Fatalf("CloneRepo B: %v", err)
	}

	// Machine A adds entry-a2 + audit/host-a.jsonl and pushes.
	_ = os.MkdirAll(filepath.Join(machineA, "audit"), 0o700)
	_ = os.WriteFile(filepath.Join(machineA, "entry-a2.txt"), []byte("a2"), 0o644)
	_ = os.WriteFile(filepath.Join(machineA, "audit", "host-a.jsonl"), []byte(`{"action":"set"}`+"\n"), 0o600)
	if res, err := CommitAndPush(machineA, "add entry-a2", true); err != nil || !res.Pushed {
		t.Fatalf("push A2 failed: res=%+v err=%v", res, err)
	}

	// Concurrently, Machine B adds entry-b1 + audit/host-b.jsonl (different files -> zero conflict) and pushes.
	_ = os.MkdirAll(filepath.Join(machineB, "audit"), 0o700)
	_ = os.WriteFile(filepath.Join(machineB, "entry-b1.txt"), []byte("b1"), 0o644)
	_ = os.WriteFile(filepath.Join(machineB, "audit", "host-b.jsonl"), []byte(`{"action":"run"}`+"\n"), 0o600)
	resB, err := CommitAndPush(machineB, "add entry-b1", true)
	if err != nil {
		t.Fatalf("CommitAndPush B: %v", err)
	}
	if !resB.Committed || !resB.Pushed || !resB.Pulled {
		t.Fatalf("expected B to auto-pull/rebase and push, got %+v", resB)
	}

	// Machine A runs Sync with deterministic INDEX.md rebuild hook.
	indexRebuilt := false
	resSync, err := Sync(machineA, func() error {
		indexRebuilt = true
		return os.WriteFile(filepath.Join(machineA, "INDEX.md"), []byte("# rebuilt\n"), 0o644)
	})
	if err != nil {
		t.Fatalf("Sync A: %v", err)
	}
	if !indexRebuilt || !resSync.Pulled || !resSync.Pushed {
		t.Fatalf("unexpected sync result: rebuilt=%v res=%+v", indexRebuilt, resSync)
	}

	// Verify Machine A now has Machine B's entry and per-host audit file.
	for _, rel := range []string{"entry-a.txt", "entry-a2.txt", "entry-b1.txt", "audit/host-a.jsonl", "audit/host-b.jsonl", "INDEX.md"} {
		if _, err := os.Stat(filepath.Join(machineA, rel)); err != nil {
			t.Fatalf("expected %s on machine A after sync: %v", rel, err)
		}
	}

	// Verify NormalizeRemoteURL shorthand expansion.
	if got := NormalizeRemoteURL("Jiarui05/credmap-vault"); !strings.EqualFold(got, "https://github.com/Jiarui05/credmap-vault.git") {
		t.Fatalf("unexpected normalized URL: %q", got)
	}
}
