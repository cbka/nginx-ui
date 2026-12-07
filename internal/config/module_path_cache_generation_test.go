package config

import (
	"testing"

	"github.com/0xJacky/Nginx-UI/internal/nginx"
)

func TestModuleInspectionCacheDoesNotCrossTargetGenerations(t *testing.T) {
	previous := inspectTargetModules
	resetTargetModulesCache()
	t.Cleanup(func() {
		inspectTargetModules = previous
		resetTargetModulesCache()
	})
	const dir = "/usr/lib/nginx/modules"
	aliases := []string{"/usr/share/nginx/modules"}
	owner := 0
	calls := 0
	inspectTargetModules = func(string, []string) (nginx.ModulesInspection, error) {
		calls++
		return nginx.ModulesInspection{Dir: dir, Entries: map[string]nginx.ModulesEntry{
			dir: {Kind: nginx.ModulesEntryDir, UID: owner, Perm: 0o755},
		}}, nil
	}
	read := func(wantOwner, wantCalls int) {
		t.Helper()
		inspection, err := inspectTargetModulesCached(dir, aliases)
		if err != nil {
			t.Fatal(err)
		}
		if inspection.Entries[dir].UID != wantOwner || calls != wantCalls {
			t.Fatalf("cached module ownership: got uid=%d calls=%d, want uid=%d calls=%d", inspection.Entries[dir].UID, calls, wantOwner, wantCalls)
		}
	}
	t.Cleanup(nginx.UseRootedTargetFilesystemForTesting(t.TempDir()))
	read(0, 1)
	read(0, 1) // unchanged target retains the useful per-save cache
	owner = 33
	// No file writes or time sleeps: switching target alone must invalidate it.
	t.Cleanup(nginx.UseRootedTargetFilesystemForTesting(t.TempDir()))
	read(33, 2)
	read(33, 2)
}
