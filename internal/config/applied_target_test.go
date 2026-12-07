package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/0xJacky/Nginx-UI/internal/nginx"
)

func TestAppliedFileProofDoesNotCrossTargets(t *testing.T) {
	invalidateAppliedFiles()
	t.Cleanup(invalidateAppliedFiles)
	content := []byte("server { listen 80; }\n")
	path := "/etc/nginx/site.conf"
	restoreFirst := nginx.UseRootedTargetFilesystemForTesting(t.TempDir())
	t.Cleanup(restoreFirst)
	mustTargetMkdir(t, "/etc/nginx")
	mustTargetWrite(t, path, string(content))
	first, err := CaptureFile(path)
	if err != nil {
		t.Fatal(err)
	}
	RecordAppliedFile(path, content)
	if !first.IsApplied(path, content) {
		t.Fatal("same-target successful apply proof was lost")
	}
	// Seed the second target without an observed write, so this assertion
	// isolates target switching from write-triggered invalidation.
	secondRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(secondRoot, "etc/nginx"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secondRoot, "etc/nginx/site.conf"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	restoreSecond := nginx.UseRootedTargetFilesystemForTesting(secondRoot)
	t.Cleanup(restoreSecond)
	second, err := CaptureFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if second.IsApplied(path, content) {
		t.Fatal("identical path and content on another target reused apply proof")
	}
	RecordAppliedFile(path, content)
	if !second.IsApplied(path, content) {
		t.Fatal("second target cannot retain its own apply proof")
	}
	mustTargetWrite(t, "/etc/nginx/included.conf", "# changed include\n")
	if second.IsApplied(path, content) {
		t.Fatal("target mutation did not expire apply proof")
	}
}
