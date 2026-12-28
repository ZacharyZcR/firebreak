package community

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebHoneypotResponses(t *testing.T) {
	dir := t.TempDir()
	q := change{Action: "manual", Domain: controlSite, Mode: "honeypot", Confirm: true, WebPage: "spring", WebPort: 7998}
	t.Run("configure", func(t *testing.T) {
		c := newTestConsole(t, dir)
		invalid := q
		invalid.WebPort = 65536
		c.call(c.admin, "admission", invalid, 400)
		invalid.WebPort = -1
		c.call(c.admin, "admission", invalid, 400)
		invalid = q
		invalid.WebPage = "unknown"
		c.call(c.admin, "admission", invalid, 400)
		invalid = q
		invalid.Mode = "waf"
		invalid.Origin = "http://127.0.0.1:8881"
		c.call(c.admin, "admission", invalid, 400)
		c.call(c.admin, "admission", q, 200)
	})
	c := newTestConsole(t, dir)
	var state struct{ Listen string }
	if json.Unmarshal(c.call(c.admin, "status", nil, 200), &state) != nil || state.Listen != "127.0.0.1:7998" {
		t.Fatalf("listener not restored: %+v", state)
	}
	for i, v := range []struct {
		key, name, fragment string
		code                int
	}{
		{"spring", "Spring Whitelabel", "Whitelabel Error Page", 404},
		{"php", "PHP Info", "PHP Version 8.2.24", 200},
	} {
		if i > 0 {
			q.WebPage = v.key
			q.Revision = int64(i)
			c.call(c.admin, "admission", q, 200)
		}
		for _, path := range []string{"/", "/example?demo=sample-marker"} {
			res := exerciseEntry(c, "GET", path, "192.0.2.11", "")
			if res.Code != v.code || !strings.Contains(res.Body.String(), v.fragment) || strings.Contains(res.Body.String(), "sample-marker") || !strings.HasPrefix(res.Header().Get("Content-Type"), "text/html") || !strings.Contains(res.Header().Get("Content-Security-Policy"), "sandbox") {
				t.Fatal("bad response", v.key, path, res)
			}
		}
		if res := exerciseEntry(c, "HEAD", "/", "192.0.2.11", ""); res.Code != v.code || res.Body.Len() != 0 {
			t.Fatal("HEAD", res)
		}
		if res := exerciseEntry(c, "POST", "/", "192.0.2.11", ""); res.Code != 405 {
			t.Fatal("method", res)
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			var captures capturePage
			body := c.call(c.admin, "captures", captureQuery{Site: controlSite}, 200)
			if json.Unmarshal(body, &captures) != nil {
				t.Fatal("invalid captures")
			}
			if captures.Total == (i+1)*4 {
				found := false
				for _, row := range captures.Rows {
					if row.Name == v.name && row.Code == v.code && row.Method == "GET" && row.Path == "/" {
						found = true
					}
				}
				if !found {
					t.Fatalf("missing web capture for %s: %s", v.key, body)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("missing web events")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

func TestTrapWithoutDomain(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	q := change{Action: "manual", Mode: "honeypot", Confirm: true, WebPage: "spring", WebPort: 9080, WebBind: "0.0.0.0"}
	c.call(c.admin, "admission", q, 400)
	q.WebPort = 8800
	q.WebBind = "192.0.2.11"
	c.call(c.admin, "admission", q, 400)
	q.WebBind = "0.0.0.0"
	q.Action = "probe"
	c.call(c.admin, "admission", q, 200)
	q.Action = "manual"
	c.call(c.admin, "admission", q, 200)
	policy := c.App.Current()
	var state struct{ Listen, DefaultListen string }
	if json.Unmarshal(c.call(c.admin, "status", nil, 200), &state) != nil || state.Listen != "0.0.0.0:8800" || state.DefaultListen != "127.0.0.1:8880" || policy.Site != "*" {
		t.Fatalf("wrong scope: %+v %+v", state, policy)
	}
	visit := func(host, path string, expect int) {
		t.Helper()
		req := httptest.NewRequest("GET", path, nil)
		req.Host = host
		req.RemoteAddr = "192.0.2.10:19240"
		w := httptest.NewRecorder()
		c.App.ServeHTTP(w, req)
		if w.Code != expect || (expect == 404 && !strings.Contains(w.Body.String(), "Whitelabel")) {
			t.Fatalf("%s %s returned %d", host, path, w.Code)
		}
	}
	visit("intranet.example.test:8800", "/", 404)
	visit("192.0.2.9:8800", "/", 404)
	visit("[2001:db8::1]:8800", "/api/status", 404)
	deadline := time.Now().Add(3 * time.Second)
	for {
		var page capturePage
		if err := json.Unmarshal(c.call(c.admin, "captures", captureQuery{Site: "*"}, 200), &page); err != nil {
			t.Fatal(err)
		}
		if page.Total == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("captures split across hosts")
		}
		time.Sleep(20 * time.Millisecond)
	}
	var filtered capturePage
	if json.Unmarshal(c.call(c.admin, "captures", captureQuery{Site: "*", Search: "INTRANET"}, 200), &filtered) != nil || filtered.Total != 1 || filtered.Rows[0].RequestHost != "intranet.example.test:8800" {
		t.Fatalf("host filter: %+v", filtered)
	}
	c.call(c.admin, "trap-overview?site=%2A", nil, 200)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer upstream.Close()
	q = change{Action: "manual", Mode: "waf", Revision: policy.Revision, Origin: upstream.URL, Confirm: true}
	c.call(c.admin, "admission", q, 400)
	q.Domain = "*"
	c.call(c.admin, "admission", q, 400)
	q.Domain = controlSite
	c.call(c.admin, "admission", q, 200)
	visit("other.example.test", "/", 421)
	visit(controlSite, "/", 204)
	q = change{Action: "manual", Mode: "honeypot", WebPage: "spring", WebBind: "0.0.0.0", Revision: c.App.Current().Revision, Confirm: true}
	c.call(c.admin, "admission", q, 200)
	if c.App.Current().Site != controlSite || c.App.PausedWAF(c.App.Current()) == nil {
		t.Fatal("lost suspended WAF")
	}
	visit("other.example.test", "/", 404)
}
