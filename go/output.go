package main

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type DomainResult struct {
	Root     string
	Dir      string
	Subs     map[string]struct{}
	Resolved map[string]*Resolved
}

func NewDomainResult(root, outDir string) (*DomainResult, error) {
	dir := filepath.Join(outDir, root)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &DomainResult{
		Root:     root,
		Dir:      dir,
		Subs:     make(map[string]struct{}),
		Resolved: make(map[string]*Resolved),
	}, nil
}

func joinSemis(items []string) string {
	out := ""
	for i, s := range items {
		if i > 0 {
			out += ";"
		}
		out += s
	}
	return out
}

func writeLines(path string, lines []string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, line := range lines {
		if _, err := f.WriteString(line + "\n"); err != nil {
			return err
		}
	}
	return nil
}

func (r *DomainResult) writeFinal() {
	var live, dead []string
	for host, res := range r.Resolved {
		if len(res.IPs) > 0 {
			live = append(live, host)
		} else {
			dead = append(dead, host)
		}
	}
	sort.Strings(live)
	sort.Strings(dead)
	_ = writeLines(filepath.Join(r.Dir, "subdomains.txt"), live)
	_ = writeLines(filepath.Join(r.Dir, "unresolved.txt"), dead)

	f, err := os.Create(filepath.Join(r.Dir, "resolved.csv"))
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString("\ufeff")
	w := csv.NewWriter(f)
	defer w.Flush()
	_ = w.Write([]string{"host", "ip", "family", "cname", "status", "wildcard"})
	hosts := make([]string, 0, len(r.Resolved))
	for h := range r.Resolved {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		res := r.Resolved[host]
		cnames := joinSemis(res.CNAMEs)
		wild := "0"
		if res.Wildcard {
			wild = "1"
		}
		if len(res.IPs) == 0 {
			_ = w.Write([]string{host, "", "", cnames, res.Status, wild})
			continue
		}
		for _, ip := range res.IPs {
			family := "6"
			if isIPv4(ip) {
				family = "4"
			}
			_ = w.Write([]string{host, ip, family, cnames, res.Status, wild})
		}
	}
}

func isIPv4(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == ':' {
			return false
		}
	}
	return true
}

type DomainStats struct {
	Subdomains    int `json:"subdomains"`
	Unresolved    int `json:"unresolved"`
	ResolvedHosts int `json:"resolved_hosts"`
	UniqueIPs     int `json:"unique_ips"`
}

func (r *DomainResult) stats() DomainStats {
	st := DomainStats{}
	ips := make(map[string]struct{})
	for _, res := range r.Resolved {
		if len(res.IPs) > 0 {
			st.Subdomains++
		} else {
			st.Unresolved++
		}
		for _, ip := range res.IPs {
			ips[ip] = struct{}{}
		}
	}
	st.ResolvedHosts = st.Subdomains
	st.UniqueIPs = len(ips)
	return st
}

// --------------------------------------------------------------------------
// 汇总
// --------------------------------------------------------------------------
type summaryTotal struct {
	Domains    int `json:"domains"`
	Subdomains int `json:"subdomains"`
	Unresolved int `json:"unresolved"`
}

type summaryDoc struct {
	Version  string                 `json:"version"`
	ElapsedS float64                `json:"elapsed_s"`
	Domains  map[string]DomainStats `json:"domains"`
	Total    summaryTotal           `json:"total"`
}

func (a *App) writeAggregate() {
	out := a.cfg.Out
	_ = os.MkdirAll(out, 0o755)

	a.resMu.Lock()
	roots := make([]string, 0, len(a.results))
	for root := range a.results {
		roots = append(roots, root)
	}
	a.resMu.Unlock()
	sort.Strings(roots)

	allSubs := make(map[string]struct{})
	allDead := make(map[string]struct{})
	summary := summaryDoc{
		Version:  version,
		ElapsedS: float64(int(time.Since(startTime).Seconds()*10)) / 10,
		Domains:  make(map[string]DomainStats),
	}

	for _, root := range roots {
		a.resMu.Lock()
		res := a.results[root]
		a.resMu.Unlock()
		if res == nil {
			continue
		}
		summary.Domains[root] = res.stats()
		for host, rr := range res.Resolved {
			if len(rr.IPs) > 0 {
				allSubs[host] = struct{}{}
			} else {
				allDead[host] = struct{}{}
			}
		}
	}

	subs := make([]string, 0, len(allSubs))
	for h := range allSubs {
		subs = append(subs, h)
	}
	sort.Strings(subs)
	_ = writeLines(filepath.Join(out, "all_subdomains.txt"), subs)

	dead := make([]string, 0, len(allDead))
	for h := range allDead {
		dead = append(dead, h)
	}
	sort.Strings(dead)
	_ = writeLines(filepath.Join(out, "all_unresolved.txt"), dead)

	summary.Total = summaryTotal{
		Domains:    len(summary.Domains),
		Subdomains: len(allSubs),
		Unresolved: len(allDead),
	}
	data, _ := json.MarshalIndent(summary, "", "  ")
	_ = os.WriteFile(filepath.Join(out, "summary.json"), data, 0o644)

	logLevel("summary", "ok", "输出目录 %s", out)
	logLevel("summary", "ok", "%d 域名 / %d 子域 / %d 未解析",
		summary.Total.Domains, summary.Total.Subdomains, summary.Total.Unresolved)
}
