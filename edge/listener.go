package edge

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"

	"github.com/yaklang/firebreak/contracts"
)

// The WAF always uses --listen. An isolated web trap can override its
// interface and port without changing the WAF or the management listener.
func BusinessAddress(base string, p contracts.Policy) string {
	if p.Mode != contracts.Honeypot {
		return base
	}
	host, port, err := net.SplitHostPort(base)
	if err != nil {
		return base
	}
	if p.WebBind != "" {
		host = p.WebBind
	}
	if p.WebPort != 0 {
		port = strconv.Itoa(p.WebPort)
	}
	return net.JoinHostPort(host, port)
}

func listenBusiness(addr string) (net.Listener, error) {
	network := "tcp"
	// Go can otherwise interpret 0.0.0.0 as a dual-stack wildcard.
	if host, _, _ := net.SplitHostPort(addr); host == "0.0.0.0" {
		network = "tcp4"
	}
	return net.Listen(network, addr)
}

type businessRuntime struct {
	base      string
	proxy     bool
	adminPort string
	ln        net.Listener // replaced only under App.mu
	server    *http.Server
	done      chan<- error
}

func (b *businessRuntime) address(p contracts.Policy) (string, error) {
	if b.proxy && p.WebBind != "" {
		return "", errors.New("本机代理模式不能更改监听地址")
	}
	addr := BusinessAddress(b.base, p)
	if _, port, _ := net.SplitHostPort(addr); p.Mode == contracts.Honeypot && port == b.adminPort {
		return "", errors.New("蜜罐与管理端不能使用相同端口")
	}
	return addr, nil
}

func (b *businessRuntime) serve(ln net.Listener) {
	if err := b.server.Serve(ln); !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
		b.done <- err
	}
}

var errListen = errors.New("无法监听该端口，请检查端口占用或权限")

// A wildcard bind overlaps the loopback bind on the same port. Never
// interrupt the running site for a probe. On apply, restore the original
// listener if the new bind or the subsequent policy write fails.
func (a *App) prepareListener(p contracts.Policy, probe bool) (func(bool), error) {
	noop := func(bool) {}
	b := a.business
	if b == nil {
		return noop, nil
	}
	addr, err := b.address(p)
	if err != nil {
		return nil, err
	}
	old := b.ln
	prev := old.Addr().String()
	if addr == prev {
		return noop, nil
	}
	_, port, _ := net.SplitHostPort(addr)
	_, oldPort, _ := net.SplitHostPort(prev)
	samePort := port == oldPort
	if samePort {
		if probe {
			return noop, nil
		}
		old.Close()
	}
	restore := func() {
		if !samePort {
			return
		}
		ln, e := listenBusiness(prev)
		if e != nil {
			// A third party claimed the old port. Do not keep reporting
			// the old policy as live without a listener.
			b.done <- e
			return
		}
		b.ln = ln
		go b.serve(ln)
	}
	next, err := listenBusiness(addr)
	if err != nil {
		restore()
		return nil, errListen
	}
	return func(commit bool) {
		if !commit {
			next.Close()
			restore()
			return
		}
		b.ln = next
		go b.serve(next)
		if !samePort {
			old.Close()
		}
	}, nil
}

func (a *App) CheckListener(p contracts.Policy) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	finish, err := a.prepareListener(p, true)
	if err == nil {
		finish(false)
	}
	return err
}

// Associate each keep-alive connection with its original interface AND
// port. A retired wildcard listener must never forward to a resumed WAF.
type businessKey struct{}

func listenerContext(ln net.Listener) context.Context {
	return context.WithValue(context.Background(), businessKey{}, ln.Addr().String())
}
func (b *businessRuntime) accepts(r *http.Request, p contracts.Policy) bool {
	addr, ok := r.Context().Value(businessKey{}).(string)
	return !ok || addr == BusinessAddress(b.base, p)
}
