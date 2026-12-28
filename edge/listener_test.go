package edge

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/yaklang/firebreak/contracts"
)

func TestBusinessRebind(t *testing.T) {
	a, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	listen := func() net.Listener {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		return l
	}
	base, other := listen(), listen()
	defer other.Close()
	defer base.Close()
	current, alt := base.Addr().String(), other.Addr().String()
	done := make(chan error, 2)
	b := &businessRuntime{ln: base, base: current, server: &http.Server{Handler: a, BaseContext: listenerContext}, done: done}
	a.business = b
	defer b.server.Close()
	go b.serve(base)
	check := func(addr string, status int) {
		t.Helper()
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: time.Second}
		res, err := client.Get("http://" + addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("%s returned %s", addr, res.Status)
		}
	}
	if err = a.Apply(contracts.Policy{Mode: "honeypot", Site: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	check(current, 200)
	old := a.Current()
	next := old
	next.WebPort = other.Addr().(*net.TCPAddr).Port
	if a.CheckListener(next) == nil || a.Apply(next) == nil || old != a.Current() {
		t.Fatal("occupied port replaced the active policy")
	}
	check(current, 200)
	other.Close()
	if err = a.CheckListener(next); err != nil {
		t.Fatal(err)
	}
	if err = a.Apply(next); err != nil {
		t.Fatal(err)
	}
	check(alt, 200)
	if con, e := net.DialTimeout("tcp", current, time.Second); e == nil {
		con.Close()
		t.Fatal("old listener still active")
	}
	if err = a.Detach(a.Current().Revision); err != nil {
		t.Fatal(err)
	}
	check(current, 503)
	select {
	case err := <-done:
		t.Fatal("rebind stopped the runtime", err)
	default:
	}
}

func TestSamePortTrapScope(t *testing.T) {
	a, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	base, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	_, port, _ := net.SplitHostPort(base.Addr().String())
	srv := &http.Server{Handler: a, BaseContext: listenerContext}
	b := &businessRuntime{ln: base, base: base.Addr().String(), server: srv, done: make(chan error, 2)}
	a.business = b
	defer srv.Close()
	go b.serve(base)
	trap := contracts.Policy{Mode: contracts.Honeypot, WebBind: "0.0.0.0"}
	b.proxy = true
	if a.CheckListener(trap) == nil {
		t.Fatal("proxy listener may not become public")
	}
	b.proxy = false
	b.adminPort = port
	if a.CheckListener(trap) == nil {
		t.Fatal("management port accepted")
	}
	b.adminPort = ""
	if err = a.CheckListener(trap); err != nil || b.ln != base {
		t.Fatal("probe interrupted current listener", err)
	}
	if err = a.Apply(trap); err != nil {
		t.Fatal(err)
	}
	if b.ln.Addr().String() != "0.0.0.0:"+port {
		t.Fatal("not IPv4 wildcard", b.ln.Addr())
	}
	con, err := net.DialTimeout("tcp4", b.base, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer con.Close()
	con.SetDeadline(time.Now().Add(4 * time.Second))
	reader := bufio.NewReader(con)
	check := func(want int) {
		t.Helper()
		if _, err := io.WriteString(con, "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		io.Copy(io.Discard, res.Body)
		if res.StatusCode != want {
			t.Fatalf("got %d, want %d", res.StatusCode, want)
		}
	}
	check(200)
	waf := contracts.Policy{Site: "example.test", Mode: contracts.WAF, Origin: "http://127.0.0.1:1", Revision: a.Current().Revision}
	if err = a.Apply(waf); err != nil {
		t.Fatal(err)
	}
	if b.ln.Addr().String() != b.base {
		t.Fatal("WAF failed to restore original interface")
	}
	check(421)
}
