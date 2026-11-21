package main

import (
	"context"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

var wordRe = regexp.MustCompile(`^[a-z0-9_-]{1,63}$`)

func loadWordlist(path string) ([]string, error) {
	var raw string
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		raw = string(b)
	} else {
		raw = defaultWords
	}
	seen := make(map[string]struct{})
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, w := range strings.Fields(line) {
			w = strings.ToLower(w)
			if !wordRe.MatchString(w) {
				continue
			}
			if _, ok := seen[w]; ok {
				continue
			}
			seen[w] = struct{}{}
			out = append(out, w)
		}
	}
	sort.Strings(out)
	return out, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func preview(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:n], ", ") + " ..."
}

// runDomain 只做枚举与解析：被动源 -> 可选字典爆破 -> DNS(A/AAAA/CNAME)。
func (a *App) runDomain(ctx context.Context, root string) {
	t0 := time.Now()
	res, err := NewDomainResult(root, a.cfg.Out)
	if err != nil {
		logLevel(root, "err", "创建输出目录失败: %v", err)
		return
	}
	a.resMu.Lock()
	a.results[root] = res
	a.resMu.Unlock()
	defer func() {
		res.writeFinal()
		st := res.stats()
		logLevel(root, "ok", "完成：%d 子域 / %d 解析 / %d IP，%.0fs",
			st.Subdomains, st.ResolvedHosts, st.UniqueIPs,
			time.Since(t0).Seconds())
	}()

	logf(root, "阶段 1/2 被动枚举")
	names := make(map[string]struct{})
	for _, n := range a.gatherPassive(ctx, root) {
		names[n] = struct{}{}
	}
	names[root] = struct{}{}
	names["www."+root] = struct{}{}

	bruteHosts := make(map[string]struct{})
	if a.cfg.Brute {
		words, err := loadWordlist(a.cfg.Wordlist)
		if err != nil {
			logLevel(root, "err", "字典读取失败: %v", err)
			return
		}
		for _, w := range words {
			h := w + "." + root
			bruteHosts[h] = struct{}{}
			names[h] = struct{}{}
		}
		logf(root, "字典爆破候选 %d", len(bruteHosts))
	}
	if ctx.Err() != nil {
		return
	}

	logf(root, "阶段 2/2 DNS 解析（候选 %d）", len(names))
	var wildcard []string
	if a.cfg.Brute {
		wildcard = a.detectWildcard(ctx, root)
		if len(wildcard) > 0 {
			logLevel(root, "warn", "检测到泛解析：%s（爆破结果按泛解析过滤）",
				preview(wildcard, 3))
		}
	}
	if ctx.Err() != nil {
		return
	}

	hostList := sortedKeys(names)
	resolved := a.resolveAll(ctx, hostList)
	filtered := 0
	for h, r := range resolved {
		if _, isBrute := bruteHosts[h]; isBrute && len(wildcard) > 0 &&
			ipsSubset(r.IPs, wildcard) {
			r.Wildcard = true
			filtered++
			delete(resolved, h)
		}
	}
	res.Resolved = resolved
	res.Subs = names
	res.writeFinal()

	live, dead := 0, 0
	for _, r := range resolved {
		if len(r.IPs) > 0 {
			live++
		} else {
			dead++
		}
	}
	logf(root, "解析完成：%d 个有记录，%d 个无记录，过滤泛解析 %d",
		live, dead, filtered)
}
