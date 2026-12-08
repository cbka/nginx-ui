package security_center

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	center "github.com/0xJacky/Nginx-UI/plugins/security-center/internal/center"
	"github.com/gin-gonic/gin"
)

func TestCookieExceptionTemplateAPIValidatesAndPersistsCollection(t *testing.T) {
	gin.SetMode(gin.TestMode)
	previous := service
	t.Cleanup(func() { service = previous })
	root := t.TempDir()
	s := center.New(center.Config{Enabled: true, ModSecurityEnabled: true, ModSecurityPath: filepath.Join(root, "modsecurity.conf")})
	s.Run = func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("template API executed runtime command")
		return nil, nil
	}
	SetService(s)
	router := gin.New()
	InitRouter(router.Group(""))
	request := func(method, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	body := []byte(`{"name":"Cookie exception","policy":{"modsecurity":"inherit","crowdsec":"inherit","exceptions":[{"rule_id":942100,"path":"/login","collection":"REQUEST_COOKIES","parameter":"AspNetCore.Cookies"}]}}`)
	w := request(http.MethodPut, "/security-center/templates/cookie-test", body)
	if w.Code != http.StatusOK {
		t.Fatalf("valid cookie exception rejected: %d %s", w.Code, w.Body)
	}
	before, err := os.ReadFile(filepath.Join(root, "policy-templates.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"rule_id":942100,"path":"/login","collection":"REQUEST_COOKIES"}`,
		`{"rule_id":942100,"path":"/login","collection":"ARGS"}`,
		`{"rule_id":942100,"path":"/login","collection":"REQUEST_HEADERS","parameter":"session"}`,
		`{"rule_id":942100,"path":"/login","collection":"REQUEST_HEADERS"}`,
		`{"rule_id":942100,"path":"/login","collection":"REQUEST_COOKIES","parameter":"REQUEST_COOKIES:AspNetCore.Cookies"}`,
		`{"rule_id":942100,"path":"/login","collection":"REQUEST_COOKIES","parameter":"session;ctl:ruleEngine=Off"}`,
	} {
		payload := []byte(`{"name":"Cookie exception","policy":{"modsecurity":"inherit","crowdsec":"inherit","exceptions":[` + bad + `]}}`)
		w = request(http.MethodPut, "/security-center/templates/cookie-test", payload)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid cookie exception accepted: %d", w.Code)
		}
		after, err := os.ReadFile(filepath.Join(root, "policy-templates.json"))
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("rejected request changed saved template")
		}
	}
	w = request(http.MethodGet, "/security-center/templates", nil)
	if w.Code != http.StatusOK {
		t.Fatal("template read failed", w.Code)
	}
	var got struct {
		Items []center.PolicyTemplate `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for _, item := range got.Items {
		if item.ID != "cookie-test" {
			continue
		}
		if len(item.Policy.Exceptions) != 1 {
			t.Fatal("lost exception")
		}
		e := item.Policy.Exceptions[0]
		if e.Collection != "REQUEST_COOKIES" || e.Parameter != "AspNetCore.Cookies" || e.Path != "/login" {
			t.Fatal("lost exact cookie scope", e)
		}
		return
	}
	t.Fatal("saved cookie template missing")
}
