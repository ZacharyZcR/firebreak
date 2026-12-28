package community

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/internal/geoip"
)

func TestIsolatedModeRoundTrip(t *testing.T) {
	dir := t.TempDir()
	var requests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(204) }))
	defer origin.Close()
	observe := false
	t.Run("isolate", func(t *testing.T) {
		c := newTestConsole(t, dir)
		c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "waf", Origin: origin.URL, Enforce: &observe, Confirm: true}, 200)
		q := change{Action: "manual", Domain: controlSite, Revision: 1, Mode: "honeypot"}
		c.call(c.admin, "admission", q, 400)
		q.Confirm = true
		c.call(c.admin, "admission", q, 200)
		c.call(c.admin, "admission", q, 400)
		if c.App.Current().Origin != "" || c.App.Current().Mode != contracts.Honeypot {
			t.Fatal("active policy contains an upstream")
		}
		for _, path := range []string{"/", "/test/example"} {
			if exerciseEntry(c, "GET", path, "192.0.2.13", "").Code != 200 {
				t.Fatal("isolated response missing")
			}
		}
		if requests.Load() != 0 {
			t.Fatal("request reached origin")
		}
		c.call(c.admin, "user", map[string]string{"name": "readOnly", "password": fixturePassword, "role": "monitor", "action": "add"}, 200)
	})
	c := newTestConsole(t, dir)
	u := c.login(map[string]string{"name": "readOnly", "password": fixturePassword})
	for _, session := range []string{u, c.admin} {
		var view struct {
			Paused *contracts.Policy `json:"pausedWaf"`
		}
		if err := json.Unmarshal(c.call(session, "status", nil, 200), &view); err != nil {
			t.Fatal(err)
		}
		if session == u && view.Paused != nil {
			t.Fatal("upstream exposed to monitor")
		}
		if session == c.admin && (view.Paused == nil || view.Paused.Enforce || view.Paused.Origin != origin.URL) {
			t.Fatal("missing restore settings")
		}
		c.call(session, "trap-overview?site="+controlSite, nil, 200)
	}
	c.call(u, "trap-overview?site=other.example", nil, 400)
	q := change{Action: "manual", Domain: controlSite, Mode: "waf", Revision: 2, Origin: origin.URL, Confirm: true}
	c.call(u, "admission", q, 403)
	c.call(c.admin, "admission", q, 200)
	if c.App.Current().Enforce || exerciseEntry(c, "GET", "/", "192.0.2.13", "").Code != 204 || requests.Load() != 1 {
		t.Fatal("could not resume observation")
	}
	c.call(c.admin, "trap-overview?site="+controlSite, nil, 400)
	c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Revision: 3, Confirm: true}, 200)
	c.call(c.admin, "admission", change{Action: "detach", Domain: controlSite, Revision: 4, Confirm: true}, 200)
	c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Revision: 5, Confirm: true}, 200)
	if c.App.PausedWAF(c.App.Current()) != nil {
		t.Fatal("detached upstream restored on fresh setup")
	}
}

func TestTrapOverviewWindow(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	c.call(c.admin, "admission", change{Action: "manual", Domain: "127.0.0.1", Mode: "honeypot", Confirm: true}, 200)
	now := time.Now()
	for _, v := range []struct {
		site, ip, session, path string
		seconds                 int64
		important               int
	}{
		{"127.0.0.1", "127.0.0.1", "1", "/", 0, 1}, {"127.0.0.1", "127.0.0.1", "1", "/", 6 * 3600, 0}, {"127.0.0.1", "b", "2", "/help", 7*86400 - 1, 1},
		{"127.0.0.1", "b", "3", "/old", 7 * 86400, 1}, {"other", "b", "4", "/other", 0, 1},
	} {
		if _, e := c.srv.db.Exec("INSERT INTO trap_captures(site,created,ip,session,mount_path,path,kind,important,data) VALUES(?,?,?,?,'/*',?,'docs',?,'{}')", v.site, now.Unix()-v.seconds, v.ip, v.session, v.path, v.important); e != nil {
			t.Fatal(e)
		}
	}
	r, e := c.srv.trapOverview(context.Background(), "127.0.0.1", "7d", now)
	if e != nil || r.Total != 3 || r.Sources != 2 || r.Sessions != 2 || r.Important != 2 || r.Paths != 2 || r.Buckets[0].Hits != 1 || r.Buckets[26].Hits != 1 || r.Buckets[27].Important != 1 {
		t.Fatalf("wrong scope %#v %v", r, e)
	}
	if len(r.Places) != 2 || r.Places[0].Country != "LOCAL" || r.Places[0].Requests != 2 || r.Places[0].Hits != 1 || r.Places[1].Country != "UNKNOWN" || r.Places[1].Hits != 1 || r.TopPaths[0].Name != "/" || r.TopPaths[0].Hits != 2 {
		t.Fatalf("wrong place or route counters: %+v", r)
	}
	for period, expected := range map[string]int{"15m": 1, "1h": 1, "24h": 2, "": 3} {
		v, err := c.srv.trapOverview(context.Background(), "127.0.0.1", period, now)
		if err != nil || v.Total != expected || v.Buckets[len(v.Buckets)-1].Hits != 1 {
			t.Fatalf("bad window %q: %+v %v", period, v, err)
		}
	}
	c.call(c.admin, "trap-overview?site=127.0.0.1&period=invalid", nil, 400)
	c.call(c.admin, "captures", captureQuery{Site: "127.0.0.1", Period: "invalid"}, 400)
	var page capturePage
	if err := json.Unmarshal(c.call(c.admin, "captures", captureQuery{Site: "127.0.0.1", Period: "24h", Path: "/"}, 200), &page); err != nil || page.Total != 2 {
		t.Fatalf("wrong capture list: %v %+v", err, page)
	}
}

func TestModeSwitchRechecksEntry(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer origin.Close()
	c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Confirm: true}, 200)
	q := change{Action: "probe", Domain: controlSite, Revision: 1, Mode: "waf", Origin: origin.URL}
	c.call(c.admin, "admission", q, 200)
	// A second admin can update the entry without changing the gateway revision.
	edit := mountEdit{Site: controlSite, Action: "policy", Path: "/*", Kind: "docs", Revision: 1, Confirm: true, Auto: &trapPolicy{Minutes: 10, Signals: []string{"anomaly"}}}
	c.call(c.admin, "mount", edit, 200)
	c.call(c.admin, "admission", q, 400)
	q.Action, q.Confirm = "manual", true
	c.call(c.admin, "admission", q, 400)
	active := c.App.Current()
	if active.Mode != contracts.Honeypot || c.srv.decoys.baseMount(active).Auto == nil {
		t.Fatal("a concurrent change to the running policy was discarded")
	}
}

// The public addresses here are offline GeoIP lookup samples only.
func TestTrapOverviewGeoIP(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Confirm: true}, 200)
	resolver, err := geoip.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	c.srv.insights.resolver.Store(resolver)
	now := time.Now()
	for i, ip := range []string{"8.8.8.8", "8.8.8.8", "1.1.1.1", "127.0.0.1"} {
		visit := trapCapture{IP: ip, Path: "/docs", Session: "preview"}
		data, _ := json.Marshal(visit)
		_, err = c.srv.db.Exec("INSERT INTO trap_captures(site,created,ip,session,mount_path,path,kind,important,data) VALUES(?,?,?,'preview','/*','/docs','docs',?,?)", controlSite, now.Unix(), ip, i == 0, data)
		if err != nil {
			t.Fatal(err)
		}
	}
	result, err := c.srv.trapOverview(context.Background(), controlSite, "1h", now)
	if err != nil {
		t.Fatal(err)
	}
	var located, local, hits int
	for _, p := range result.Places {
		if len(p.Country) == 2 {
			located += p.Requests
		}
		if p.Country == "LOCAL" {
			local += p.Requests
		}
		hits += p.Hits
	}
	if result.Geo != "ready" || result.Sources != 3 || located != 3 || local != 1 || hits != 1 || result.Total != located+local {
		t.Fatalf("unexpected map result %+v", result)
	}
	page, err := c.srv.captures(context.Background(), captureQuery{Site: controlSite, Period: "1h", Path: "/docs"})
	if err != nil || len(page.Rows) != 4 || page.Rows[0].Country != "LOCAL" || len(page.Rows[1].Country) != 2 {
		t.Fatalf("unexpected capture locations: %+v %v", page, err)
	}
}
