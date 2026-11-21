package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type sourceFunc func(ctx context.Context, root string, a *App) ([]string, error)

var sourceOrder = []string{
	"crtsh", "certspotter", "rapiddns", "hackertarget", "otx",
	"urlscan", "threatminer", "anubis", "wayback",
}

var sourceRegistry = map[string]sourceFunc{
	"crtsh":        sourceCrtsh,
	"certspotter":  sourceCertspotter,
	"rapiddns":     sourceRapiddns,
	"hackertarget": sourceHackertarget,
	"otx":          sourceOTX,
	"urlscan":      sourceURLScan,
	"threatminer":  sourceThreatMiner,
	"anubis":       sourceAnubis,
	"wayback":      sourceWayback,
}

// --------------------------------------------------------------------------
// 名称清洗
// --------------------------------------------------------------------------
func validHost(h string) bool {
	if len(h) < 3 || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok {
				return false
			}
			if c == '-' && (i == 0 || i == len(label)-1) {
				return false
			}
		}
	}
	return true
}

func normalizeNames(raw []string, root string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		item = strings.ReplaceAll(item, ",", "\n")
		for _, n := range strings.Split(item, "\n") {
			n = strings.ToLower(strings.TrimSpace(n))
			n = strings.Trim(n, ".")
			n = strings.TrimLeft(n, "*.")
			if n == "" || strings.ContainsAny(n, " \t") {
				continue
			}
			if n != root && !strings.HasSuffix(n, "."+root) {
				continue
			}
			if !validHost(n) {
				continue
			}
			if _, ok := seen[n]; ok {
				continue
			}
			seen[n] = struct{}{}
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// --------------------------------------------------------------------------
// 被动源
// --------------------------------------------------------------------------
func sourceCrtsh(ctx context.Context, root string, a *App) ([]string, error) {
	u := "https://crt.sh/?q=%25." + url.QueryEscape(root) + "&output=json"
	body, err := a.fetchText(ctx, u, a.cfg.SourceTimeout)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(body) == "" {
		return nil, nil
	}
	var rows []struct {
		NameValue  string `json:"name_value"`
		CommonName string `json:"common_name"`
	}
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %w", err)
	}
	raw := make([]string, 0, len(rows)*2)
	for _, r := range rows {
		raw = append(raw, r.NameValue, r.CommonName)
	}
	return normalizeNames(raw, root), nil
}

func sourceCertspotter(ctx context.Context, root string, a *App) ([]string, error) {
	u := "https://api.certspotter.com/v1/issuances?domain=" + url.QueryEscape(root) +
		"&include_subdomains=true&expand=dns_names"
	body, err := a.fetchText(ctx, u, a.cfg.SourceTimeout)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(body) == "" {
		return nil, nil
	}
	var rows []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %w", err)
	}
	var raw []string
	for _, r := range rows {
		raw = append(raw, r.DNSNames...)
	}
	return normalizeNames(raw, root), nil
}

var rapidCellRe = regexp.MustCompile(`<td>\s*([a-zA-Z0-9*._-]{3,253})\s*</td>`)

func sourceRapiddns(ctx context.Context, root string, a *App) ([]string, error) {
	u := "https://rapiddns.io/subdomain/" + url.QueryEscape(root) + "?full=1"
	body, err := a.fetchText(ctx, u, a.cfg.SourceTimeout)
	if err != nil {
		return nil, err
	}
	if body == "" {
		return nil, nil
	}
	raw := rapidCellRe.FindAllStringSubmatch(body, -1)
	names := make([]string, 0, len(raw))
	for _, m := range raw {
		names = append(names, m[1])
	}
	return normalizeNames(names, root), nil
}

func sourceHackertarget(ctx context.Context, root string, a *App) ([]string, error) {
	u := "https://api.hackertarget.com/hostsearch/?q=" + url.QueryEscape(root)
	body, err := a.fetchText(ctx, u, a.cfg.SourceTimeout)
	if err != nil {
		return nil, err
	}
	if body == "" || strings.Contains(body, "API count exceeded") ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(body)), "error") {
		return nil, nil
	}
	var names []string
	for _, line := range strings.Split(body, "\n") {
		if i := strings.IndexByte(line, ','); i > 0 {
			names = append(names, line[:i])
		}
	}
	return normalizeNames(names, root), nil
}

func sourceOTX(ctx context.Context, root string, a *App) ([]string, error) {
	u := "https://otx.alienvault.com/api/v1/indicators/domain/" +
		url.QueryEscape(root) + "/passive_dns"
	body, err := a.fetchText(ctx, u, a.cfg.SourceTimeout)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(body) == "" {
		return nil, nil
	}
	var data struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %w", err)
	}
	names := make([]string, 0, len(data.PassiveDNS))
	for _, row := range data.PassiveDNS {
		names = append(names, row.Hostname)
	}
	return normalizeNames(names, root), nil
}

func sourceURLScan(ctx context.Context, root string, a *App) ([]string, error) {
	u := "https://urlscan.io/api/v1/search/?q=domain:" + url.QueryEscape(root) + "&size=1000"
	body, err := a.fetchText(ctx, u, a.cfg.SourceTimeout)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(body) == "" {
		return nil, nil
	}
	var data struct {
		Results []struct {
			Page struct {
				Domain string `json:"domain"`
			} `json:"page"`
			Task struct {
				URL string `json:"url"`
			} `json:"task"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %w", err)
	}
	var raw []string
	for _, row := range data.Results {
		if row.Page.Domain != "" {
			raw = append(raw, row.Page.Domain)
		}
		if row.Task.URL != "" {
			if pu, err := url.Parse(row.Task.URL); err == nil {
				raw = append(raw, pu.Hostname())
			}
		}
	}
	return normalizeNames(raw, root), nil
}

func sourceThreatMiner(ctx context.Context, root string, a *App) ([]string, error) {
	u := "https://api.threatminer.org/v2/domain.php?q=" + url.QueryEscape(root) + "&rt=5"
	body, err := a.fetchText(ctx, u, a.cfg.SourceTimeout)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(body) == "" {
		return nil, nil
	}
	var data struct {
		Results []string `json:"results"`
	}
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %w", err)
	}
	return normalizeNames(data.Results, root), nil
}

func sourceAnubis(ctx context.Context, root string, a *App) ([]string, error) {
	u := "https://jldc.me/anubis/subdomains/" + url.QueryEscape(root)
	body, err := a.fetchText(ctx, u, a.cfg.SourceTimeout)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(body) == "" {
		return nil, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(body), &names); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %w", err)
	}
	return normalizeNames(names, root), nil
}

func sourceWayback(ctx context.Context, root string, a *App) ([]string, error) {
	u := "http://web.archive.org/cdx/search/cdx?url=*." + url.QueryEscape(root) +
		"&output=json&fl=original&collapse=urlkey&limit=50000"
	body, err := a.fetchText(ctx, u, a.cfg.SourceTimeout)
	if err != nil {
		return nil, err
	}
	if body == "" || strings.Contains(body, "No Captures found") {
		return nil, nil
	}
	var rows [][]string
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %w", err)
	}
	start := 0
	if len(rows) > 0 && len(rows[0]) > 0 && rows[0][0] == "original" {
		start = 1
	}
	var raw []string
	for _, row := range rows[start:] {
		if len(row) == 0 {
			continue
		}
		if pu, err := url.Parse(row[0]); err == nil {
			raw = append(raw, pu.Hostname())
		}
	}
	return normalizeNames(raw, root), nil
}

// --------------------------------------------------------------------------
// 调度
// --------------------------------------------------------------------------
func (a *App) gatherPassive(ctx context.Context, root string) []string {
	if a.cfg.NoPassive {
		return nil
	}
	wanted := a.cfg.Sources
	if len(wanted) == 0 {
		wanted = append([]string{}, sourceOrder...)
	}
	var mu sync.Mutex
	union := make(map[string]struct{})
	var wg sync.WaitGroup
	for _, name := range wanted {
		fn, ok := sourceRegistry[name]
		if !ok {
			logLevel(root, "warn", "未知源: %s", name)
			continue
		}
		wg.Add(1)
		go func(name string, fn sourceFunc) {
			defer wg.Done()
			sctx, cancel := context.WithTimeout(ctx, a.cfg.SourceTimeout)
			defer cancel()
			t0 := time.Now()
			names, err := fn(sctx, root, a)
			if err != nil {
				logLevel(root, "warn", "源 %-12s %v", name, err)
				return
			}
			logLevel(root, "ok", "源 %-12s +%4d (%.1fs)",
				name, len(names), time.Since(t0).Seconds())
			mu.Lock()
			for _, n := range names {
				union[n] = struct{}{}
			}
			mu.Unlock()
		}(name, fn)
	}
	wg.Wait()
	out := make([]string, 0, len(union))
	for n := range union {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
