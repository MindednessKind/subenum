package main

import (
	"context"
	"errors"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Resolved struct {
	Host     string
	IPs      []string
	CNAMEs   []string
	Status   string // ok / nx / err
	Wildcard bool
}

type DNS struct {
	servers  []string
	timeout  time.Duration
	idx      atomic.Uint64
	resolver *net.Resolver
}

func NewDNS(servers []string, timeout time.Duration) *DNS {
	d := &DNS{servers: servers, timeout: timeout}
	d.resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			n := len(d.servers)
			ns := d.servers[int(d.idx.Add(1))%n]
			dialer := net.Dialer{Timeout: d.timeout}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ns, "53"))
		},
	}
	return d
}

func dnsStatus(err error) string {
	var de *net.DNSError
	if errors.As(err, &de) && de.IsNotFound {
		return "nx"
	}
	return "err"
}

func (d *DNS) lookup(ctx context.Context, host, network string) ([]string, string) {
	qctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	ips, err := d.resolver.LookupIP(qctx, network, host)
	if err != nil {
		if dnsStatus(err) == "nx" {
			return nil, "nx"
		}
		// 自定义解析器异常（超时/服务器不可达）时回退系统解析器一次
		qctx2, cancel2 := context.WithTimeout(ctx, d.timeout)
		defer cancel2()
		ips2, err2 := net.DefaultResolver.LookupIP(qctx2, network, host)
		if err2 != nil {
			return nil, dnsStatus(err2)
		}
		ips = ips2
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out, "ok"
}

func (d *DNS) lookupCNAME(ctx context.Context, host string) []string {
	qctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	cname, err := d.resolver.LookupCNAME(qctx, host)
	if err != nil {
		qctx2, cancel2 := context.WithTimeout(ctx, d.timeout)
		defer cancel2()
		cname, err = net.DefaultResolver.LookupCNAME(qctx2, host)
		if err != nil {
			return nil
		}
	}
	cname = strings.TrimSuffix(strings.ToLower(cname), ".")
	if cname == "" || cname == host {
		return nil
	}
	return []string{cname}
}

func (a *App) resolveHost(ctx context.Context, host string) *Resolved {
	r := &Resolved{Host: host}
	var wg sync.WaitGroup
	var v4, v6 []string
	var s4, s6 string
	wg.Add(3)
	go func() {
		defer wg.Done()
		v4, s4 = a.dns.lookup(ctx, host, "ip4")
	}()
	go func() {
		defer wg.Done()
		v6, s6 = a.dns.lookup(ctx, host, "ip6")
	}()
	go func() {
		defer wg.Done()
		r.CNAMEs = a.dns.lookupCNAME(ctx, host)
	}()
	wg.Wait()
	r.IPs = append(v4, v6...)
	switch {
	case len(r.IPs) > 0:
		r.Status = "ok"
	case s4 == "nx" && (s6 == "nx" || s6 == "ok"):
		r.Status = "nx"
	default:
		r.Status = "err"
	}
	return r
}

func (a *App) resolveAll(ctx context.Context, hosts []string) map[string]*Resolved {
	out := make(map[string]*Resolved, len(hosts))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			if err := a.dnsSem.Acquire(ctx); err != nil {
				return
			}
			defer a.dnsSem.Release()
			r := a.resolveHost(ctx, h)
			mu.Lock()
			out[h] = r
			mu.Unlock()
		}(h)
	}
	wg.Wait()
	return out
}

func randomLabel(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rand.Intn(len(alphabet))]
	}
	return string(b)
}

// detectWildcard 用几个随机标签探测泛解析，返回泛解析 IP 集合。
func (a *App) detectWildcard(ctx context.Context, root string) []string {
	labels := []string{
		randomLabel(14) + "." + root,
		randomLabel(14) + "." + root,
		randomLabel(14) + "." + root,
	}
	resolved := a.resolveAll(ctx, labels)
	seen := make(map[string]struct{})
	var ips []string
	for _, r := range resolved {
		for _, ip := range r.IPs {
			if _, ok := seen[ip]; ok {
				continue
			}
			seen[ip] = struct{}{}
			ips = append(ips, ip)
		}
	}
	return ips
}

func ipsSubset(ips, set []string) bool {
	if len(ips) == 0 || len(set) == 0 {
		return false
	}
	allowed := make(map[string]struct{}, len(set))
	for _, s := range set {
		allowed[s] = struct{}{}
	}
	for _, ip := range ips {
		if _, ok := allowed[ip]; !ok {
			return false
		}
	}
	return true
}
