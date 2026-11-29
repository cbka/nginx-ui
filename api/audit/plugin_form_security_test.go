package audit

import (
	"net/http"
	"testing"

	"github.com/0xJacky/Nginx-UI/model"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

// Exercise the real asynchronous audit pipeline: plugin-defined field names
// need not look like credentials, and authenticated administrator responses
// intentionally contain the values the editor needs.
func TestPluginFormAuditBodiesHideOpaqueValuesAndKeepActor(t *testing.T) {
	const secret = "synthetic-opaque-plugin-form-value"
	const form = `{"config":{"opaque_option":"` + secret + `"}}`
	type routeCase struct {
		method, route, target, request, response string
		hideRequest, hideResponse                bool
	}
	cases := []routeCase{
		{http.MethodPost, "/api/plugins/:id/settings", "/api/plugins/example/settings", `{"opaque_option":"` + secret + `"}`, `{"message":"saved"}`, true, false},
		{http.MethodPost, "/api/auto_backup/test_storage", "/api/auto_backup/test_storage", `{"storage_config":{"opaque_option":"` + secret + `"}}`, `{"message":"tested"}`, true, false},
		{http.MethodPost, "/api/cert_deploy_targets/test", "/api/cert_deploy_targets/test", form, `{"message":"tested"}`, true, false},
	}
	for _, prefix := range []string{"/api/cert_deploy_targets", "/api/blocklist_sources", "/api/upstream_discoveries"} {
		cases = append(cases,
			routeCase{http.MethodGet, prefix, prefix, "", `{"data":[` + form + `]}`, false, true},
			routeCase{http.MethodGet, prefix + "/:id", prefix + "/7", "", form, false, true},
			routeCase{http.MethodPost, prefix, prefix, form, form, true, true},
			routeCase{http.MethodPost, prefix + "/:id", prefix + "/7", form, form, true, true},
			routeCase{http.MethodPatch, prefix + "/:id", prefix + "/7", `{"action":"recover"}`, form, false, true},
		)
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.route, func(t *testing.T) {
			server := newAuditedServer(t, func(engine *gin.Engine) {
				engine.Handle(tc.method, tc.route, func(c *gin.Context) {
					c.Set("user", &model.User{Model: model.Model{ID: 73}})
					if tc.request != "" {
						var payload map[string]any
						if err := c.ShouldBindJSON(&payload); err != nil {
							c.AbortWithStatus(http.StatusBadRequest)
							return
						}
					}
					c.Data(http.StatusOK, "application/json", []byte(tc.response))
				})
			})
			server.send(t, tc.method, tc.target, tc.request)
			entry := server.waitForLogs(t, 1)[0]
			assert.Equal(t, "73", entry["user_id"], "redaction must preserve the authenticated actor")
			assert.Contains(t, entry["req_url"], tc.target)
			for _, value := range entry {
				assert.NotContains(t, value, secret, "opaque plugin values must not reach any audit field")
			}
			if tc.hideRequest {
				assert.Equal(t, redactedRequestBody, entry["req_body"])
			} else if tc.request != "" {
				assert.JSONEq(t, tc.request, entry["req_body"])
			}
			if tc.hideResponse {
				assert.Equal(t, redactedResponseBody, entry["resp_body"])
			} else {
				assert.JSONEq(t, tc.response, entry["resp_body"])
			}
			assert.Equal(t, redactedSessionLogs, entry["session_logs"])
		})
	}
}

// Schema/kind listings are adjacent routes that contain no stored form
// values; do not suppress their useful audit responses by prefix matching.
func TestPluginFormAuditKeepsKindListings(t *testing.T) {
	const body = `{"data":[{"kind":"plugin:example","label":"Example"}]}`
	for _, prefix := range []string{"/api/cert_deploy_targets", "/api/blocklist_sources", "/api/upstream_discoveries"} {
		t.Run(prefix, func(t *testing.T) {
			entry := runAudit(t, auditCase{method: http.MethodGet, route: prefix + "/kinds", target: prefix + "/kinds", respBody: body})
			assert.JSONEq(t, body, entry["resp_body"])
		})
	}
}
