package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const securitySnippetRoot = "/usr/local/share/nginx-ui-security"

func useSecuritySnippetStandIn(t *testing.T) string {
	t.Helper()
	index := slices.Index(trustedIncludeDirs, securitySnippetRoot)
	if index < 0 {
		t.Fatal("fork security snippets must have a narrowly scoped trusted include root")
	}
	root := t.TempDir()
	dirs := slices.Clone(trustedIncludeDirs)
	dirs[index] = root
	useTrustedIncludeDirs(t, dirs...)
	return root
}

// Trusting image-owned snippets permits ordinary includes, not master Lua code.
func TestSecuritySnippetIncludesKeepRestrictedDirectiveBoundary(t *testing.T) {
	crowdsec, err := os.ReadFile("../../packaging/security/crowdsec-init.conf")
	if err != nil {
		t.Fatal(err)
	}
	forEachTargetView(t, func(t *testing.T) {
		confDir := useDataValidationRoot(t)
		root := useSecuritySnippetStandIn(t)
		nginxConf := filepath.Join(confDir, "nginx.conf")
		safe := filepath.Join(root, "ordinary.conf")
		writeIncludeTestFile(t, safe, "client_max_body_size 10m;\n")
		if err := ValidateConfigFile(nginxConf, "http { include "+safe+"; }"); err != nil {
			t.Fatalf("ordinary packaged include rejected: %v", err)
		}
		init := filepath.Join(root, "crowdsec-init.conf")
		writeIncludeTestFile(t, init, string(crowdsec))
		content := "http { include " + init + "; }"
		requireStepUpRestricted(t, ValidateConfigFile(nginxConf, content), "lua_package_path")
		if err := ValidateConfigFileWithRestricted(nginxConf, content, true); err != nil {
			t.Fatalf("verified packaged CrowdSec include rejected: %v", err)
		}
	})
}

func TestSecuritySnippetRootIsProtectedFromNginxWrites(t *testing.T) {
	forEachTargetView(t, func(t *testing.T) {
		confDir := useDataValidationRoot(t)
		root := useSecuritySnippetStandIn(t)
		content := "http { access_log " + filepath.Join(root, "injected.conf") + "; }"
		requireStepUpRestricted(t, ValidateConfigFile(filepath.Join(confDir, "nginx.conf"), content), "access_log")
	})
}

func TestSecuritySnippetTrustDoesNotExtendToSiblingOrEscapingDirectorySymlink(t *testing.T) {
	confDir := useDataValidationRoot(t)
	root := useSecuritySnippetStandIn(t)
	outside := t.TempDir()
	escape := filepath.Join(outside, "outside.conf")
	writeIncludeTestFile(t, escape, "client_max_body_size 10m;\n")
	link := filepath.Join(root, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	// Use a sibling with the trusted basename as a prefix to catch prefix-only checks.
	sibling := root + "-sibling"
	if err := os.Mkdir(sibling, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sibling) })
	other := filepath.Join(sibling, "other.conf")
	writeIncludeTestFile(t, other, "client_max_body_size 10m;\n")
	for _, target := range []string{filepath.Join(link, "outside.conf"), other} {
		if err := ValidateConfigFile(filepath.Join(confDir, "nginx.conf"), "http { include "+target+"; }"); err == nil {
			t.Fatalf("include escaped the packaged root: %s", target)
		}
	}
}

// A leaf symlink placed in a system-owned root is allowed by upstream policy,
// but it never exempts the linked content from restricted-directive validation.
func TestSecuritySnippetLeafSymlinkStillValidatesContent(t *testing.T) {
	confDir := useDataValidationRoot(t)
	root := useSecuritySnippetStandIn(t)
	outside := filepath.Join(t.TempDir(), "outside.conf")
	writeIncludeTestFile(t, outside, "client_max_body_size 10m;\n")
	link := filepath.Join(root, "system-link.conf")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(confDir, "nginx.conf")
	content := "http { include " + link + "; }"
	if err := ValidateConfigFile(path, content); err != nil {
		t.Fatalf("system-placed leaf symlink with ordinary content rejected: %v", err)
	}
	writeIncludeTestFile(t, outside, "init_by_lua_block { return }\n")
	requireStepUpRestricted(t, ValidateConfigFile(path, content), "init_by_lua_block")
}
