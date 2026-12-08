package security_center

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestExceptionCollectionRenderingAndLegacyCompatibility(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"legacy argument exact path", `{"rule_id":942100,"path":"/login","parameter":"query"}`, "SecRule REQUEST_FILENAME \"@streq /login\" \"id:2000000,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;ARGS:query\"\n"},
		{"legacy argument all paths", `{"rule_id":942100,"parameter":"query"}`, "SecAction \"id:2000000,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;ARGS:query\"\n"},
		{"legacy whole rule exact path", `{"rule_id":942100,"path":"/login"}`, "SecRule REQUEST_FILENAME \"@streq /login\" \"id:2000000,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100\"\n"},
		{"explicit argument", `{"rule_id":942100,"collection":"ARGS","parameter":"query"}`, "SecAction \"id:2000000,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;ARGS:query\"\n"},
		{"cookie exact path", `{"rule_id":942100,"path":"/login","collection":"REQUEST_COOKIES","parameter":"AspNetCore.Cookies"}`, "SecRule REQUEST_FILENAME \"@streq /login\" \"id:2000000,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;REQUEST_COOKIES:AspNetCore.Cookies\"\n"},
		{"cookie all paths", `{"rule_id":942100,"collection":"REQUEST_COOKIES","parameter":".AspNetCore.Cookies"}`, "SecAction \"id:2000000,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;REQUEST_COOKIES:.AspNetCore.Cookies\"\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var e RuleException
			if err := json.Unmarshal([]byte(tc.body), &e); err != nil {
				t.Fatal(err)
			}
			p := inheritedPolicy()
			p.Exceptions = []RuleException{e}
			if err := validateLocalRules(p); err != nil {
				t.Fatal(err)
			}
			if got := renderLocalRules(p); got != tc.want {
				t.Fatalf("unexpected scope: %q", got)
			}
			encoded, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			if e.Collection == "" && strings.Contains(string(encoded), "collection") {
				t.Fatal("legacy serialization changed")
			}
		})
	}
}

func TestExceptionCollectionsRejectUnsupportedAndUnsafeTargets(t *testing.T) {
	invalid := []RuleException{
		{RuleID: 942100, Path: "/login", Collection: "REQUEST_COOKIES"},
		{RuleID: 942100, Path: "/login", Collection: "ARGS"},
		{RuleID: 942100, Collection: "REQUEST_COOKIES"},
	}
	for _, collection := range []string{"REQUEST_HEADERS", "ARGS_NAMES", "request_cookies", "REQUEST_COOKIES ", "REQUEST_COOKIES:session", "REQUEST_COOKIES;ctl:ruleEngine=Off", "REQUEST_COOKIES\nSecRuleEngine Off"} {
		invalid = append(invalid, RuleException{RuleID: 942100, Path: "/login", Collection: collection, Parameter: "session"}, RuleException{RuleID: 942100, Path: "/login", Collection: collection})
	}
	for _, name := range []string{"REQUEST_COOKIES:AspNetCore.Cookies", "session;ctl:ruleEngine=Off", "session\"", "session'", "session\nSecRuleEngine Off", "session|ARGS:q", "/session.*/", "session[0]", "session cookie", strings.Repeat("a", 101)} {
		invalid = append(invalid, RuleException{RuleID: 942100, Path: "/login", Collection: "REQUEST_COOKIES", Parameter: name})
	}
	for _, e := range invalid {
		p := inheritedPolicy()
		p.Exceptions = []RuleException{e}
		if !errors.Is(validateLocalRules(p), ErrInvalid) {
			t.Fatalf("accepted unsafe exception %+v", e)
		}
	}
}

func TestCookieExceptionApplyReadAndInvalidUpdatePreserveScope(t *testing.T) {
	s := siteService(t)
	p := inheritedPolicy()
	p.Exceptions = []RuleException{{RuleID: 942100, Path: "/login", Collection: "REQUEST_COOKIES", Parameter: "AspNetCore.Cookies"}}
	if _, err := s.ApplySite(context.Background(), "a.conf", p); err != nil {
		t.Fatal(err)
	}
	state, err := s.GetSite("a.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(state.Policy.Exceptions, p.Exceptions) {
		t.Fatal("cookie scope lost on read")
	}
	jsonPath, rulesPath, snippetPath := s.sitePaths("a.conf")
	rules, err := os.ReadFile(rulesPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rules), "ctl:ruleRemoveTargetById=942100;REQUEST_COOKIES:AspNetCore.Cookies") || strings.Contains(string(rules), "ctl:ruleRemoveById=942100") {
		t.Fatal("cookie exception broadened")
	}
	before := map[string]string{}
	for _, path := range []string{jsonPath, rulesPath, snippetPath} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		before[path] = string(b)
	}
	s.Run = func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("invalid update reached command execution")
		return nil, nil
	}
	p.Exceptions[0].Parameter = ""
	if _, err = s.ApplySite(context.Background(), "a.conf", p); !errors.Is(err, ErrInvalid) {
		t.Fatal("missing cookie name accepted", err)
	}
	for path, want := range before {
		b, err := os.ReadFile(path)
		if err != nil || string(b) != want {
			t.Fatal("invalid update changed persisted policy", path)
		}
	}
}
