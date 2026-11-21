package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/idna"
)

type Config struct {
	Sources        []string
	NoPassive      bool
	Brute          bool
	Wordlist       string
	Resolvers      []string
	DNSTimeout     time.Duration
	DNSConcurrency int
	APIConcurrency int
	SourceTimeout  time.Duration
	Proxy          string
	Out            string
	Quiet          bool
	NoColor        bool
}

type App struct {
	cfg        *Config
	httpClient *http.Client
	dns        *DNS
	apiSem     Sem
	dnsSem     Sem

	resMu   sync.Mutex
	results map[string]*DomainResult
}

func NewApp(cfg *Config) *App {
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     30 * time.Second,
	}
	if cfg.Proxy != "" {
		if u, err := url.Parse(cfg.Proxy); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &App{
		cfg:        cfg,
		httpClient: &http.Client{Transport: tr},
		dns:        NewDNS(cfg.Resolvers, cfg.DNSTimeout),
		apiSem:     NewSem(cfg.APIConcurrency),
		dnsSem:     NewSem(cfg.DNSConcurrency),
		results:    make(map[string]*DomainResult),
	}
}

func (a *App) fetchText(ctx context.Context, rawURL string, timeout time.Duration) (string, error) {
	if err := a.apiSem.Acquire(ctx); err != nil {
		return "", err
	}
	defer a.apiSem.Release()

	var last error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(1200 * time.Millisecond):
			}
		}
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
		if err != nil {
			cancel()
			return "", err
		}
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.7")
		req.Header.Set("Connection", "close")

		resp, err := a.httpClient.Do(req)
		if err != nil {
			cancel()
			last = err
			continue
		}

		var text string
		var ok bool
		func() {
			defer cancel()
			defer resp.Body.Close()
			switch {
			case resp.StatusCode == http.StatusOK:
				b, rerr := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
				if rerr != nil {
					last = rerr
					return
				}
				text = string(b)
				ok = true
			case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
				ok = true
			case resp.StatusCode == http.StatusTooManyRequests:
				last = fmt.Errorf("HTTP 429 限流")
			default:
				last = fmt.Errorf("HTTP %d", resp.StatusCode)
			}
		}()
		if ok {
			return text, nil
		}
	}
	if last == nil {
		last = fmt.Errorf("请求失败")
	}
	return "", last
}

func (a *App) Run(ctx context.Context, roots []string) int {
	logLevel("main", "ok", "目标 %d 个域名，并行枚举启动", len(roots))

	var wg sync.WaitGroup
	for _, root := range roots {
		wg.Add(1)
		go func(root string) {
			defer wg.Done()
			a.runDomain(ctx, root)
		}(root)
	}
	wg.Wait()
	a.writeAggregate()

	if ctx.Err() != nil {
		logLevel("main", "warn", "已中断，已完成的部分已写入输出目录")
		return 130
	}
	return 0
}

// --------------------------------------------------------------------------
// 参数
// --------------------------------------------------------------------------
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, strings.ToLower(part))
		}
	}
	return out
}

func normalizeDomain(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" || strings.HasPrefix(s, "#") {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	}
	if i := strings.IndexAny(s, "/?"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimPrefix(s, "*.")
	if strings.Count(s, ":") == 1 {
		s = s[:strings.Index(s, ":")]
	}
	s = strings.Trim(s, ".")
	if !strings.Contains(s, ".") {
		return ""
	}
	if ascii, err := idna.Lookup.ToASCII(s); err == nil && ascii != "" {
		s = ascii
	}
	return s
}

func reorderArgs(argv []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			pos = append(pos, argv[i+1:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if strings.IndexByte(name, '=') >= 0 {
				continue
			}
			if valueFlags[name] && i+1 < len(argv) {
				flags = append(flags, argv[i+1])
				i++
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func parseFlags() (*Config, []string, bool) {
	cfg := &Config{}
	var domainFlags stringList
	var domainsFile, sourcesSpec, resolversSpec string
	var sourceTimeout, dnsTimeout float64
	var versionFlag bool

	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintf(out, "subenum %s — 并行子域名枚举（静态单文件，不含端口扫描）\n\n", version)
		fmt.Fprintf(out, "用法: subenum [选项] <domain> [domain...]\n\n选项:\n")
		flag.PrintDefaults()
		fmt.Fprintf(out, `
示例:
  subenum example.com
  subenum -d a.com -d b.com -f domains.txt
  subenum example.com --brute --wordlist sub.txt
  subenum example.com --no-passive --brute
`)
	}

	flag.Var(&domainFlags, "d", "根域名（可重复）")
	flag.StringVar(&domainsFile, "f", "", "域名列表文件，每行一个")
	flag.StringVar(&sourcesSpec, "sources", "all",
		"逗号分隔的被动源，all=全部: "+strings.Join(sourceOrder, ","))
	flag.BoolVar(&cfg.NoPassive, "no-passive", false, "跳过被动枚举")
	flag.BoolVar(&cfg.Brute, "brute", false, "启用字典爆破")
	flag.StringVar(&cfg.Wordlist, "wordlist", "", "爆破字典（默认内置）")
	flag.StringVar(&resolversSpec, "resolvers",
		"223.5.5.5,119.29.29.29,8.8.8.8,1.1.1.1", "DNS 服务器，逗号分隔")
	flag.Float64Var(&dnsTimeout, "dns-timeout", 4, "DNS 查询超时（秒）")
	flag.IntVar(&cfg.DNSConcurrency, "dns-concurrency", 256, "DNS 并发")
	flag.IntVar(&cfg.APIConcurrency, "api-concurrency", 10, "被动源并发")
	flag.Float64Var(&sourceTimeout, "source-timeout", 30, "单个被动源超时（秒）")
	flag.StringVar(&cfg.Proxy, "proxy", "", "HTTP(S) 代理，如 http://127.0.0.1:8080")
	flag.StringVar(&cfg.Out, "out", "subenum-out", "输出目录")
	flag.StringVar(&cfg.Out, "o", "subenum-out", "输出目录（简写）")
	flag.BoolVar(&cfg.Quiet, "quiet", false, "只输出关键信息")
	flag.BoolVar(&cfg.NoColor, "no-color", false, "禁用彩色输出")
	flag.BoolVar(&versionFlag, "version", false, "显示版本")

	valueFlags := map[string]bool{
		"d": true, "f": true, "sources": true, "wordlist": true,
		"resolvers": true, "dns-timeout": true, "dns-concurrency": true,
		"api-concurrency": true, "source-timeout": true,
		"proxy": true, "out": true, "o": true,
	}
	_ = flag.CommandLine.Parse(reorderArgs(os.Args[1:], valueFlags))

	if versionFlag {
		return cfg, nil, true
	}
	quietMode = cfg.Quiet
	if cfg.NoColor {
		colorMode = false
	}

	cfg.Sources = splitCSV(sourcesSpec)
	if len(cfg.Sources) == 0 {
		cfg.Sources = append([]string{}, sourceOrder...)
	}
	for _, s := range cfg.Sources {
		if s == "all" {
			cfg.Sources = append([]string{}, sourceOrder...)
			break
		}
	}
	cfg.Resolvers = splitCSV(resolversSpec)
	if len(cfg.Resolvers) == 0 {
		cfg.Resolvers = []string{"223.5.5.5"}
	}
	cfg.DNSTimeout = time.Duration(dnsTimeout * float64(time.Second))
	cfg.SourceTimeout = time.Duration(sourceTimeout * float64(time.Second))
	if cfg.DNSTimeout <= 0 {
		cfg.DNSTimeout = 4 * time.Second
	}
	if cfg.SourceTimeout <= 0 {
		cfg.SourceTimeout = 30 * time.Second
	}
	if cfg.Out == "" {
		cfg.Out = "subenum-out"
	}

	raw := append([]string{}, flag.Args()...)
	raw = append(raw, domainFlags...)
	if domainsFile != "" {
		b, err := os.ReadFile(domainsFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[x] 域名文件不存在: %s\n", domainsFile)
			os.Exit(2)
		}
		raw = append(raw, strings.Split(string(b), "\n")...)
	}
	var roots []string
	seen := make(map[string]struct{})
	for _, r := range raw {
		d := normalizeDomain(r)
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		roots = append(roots, d)
	}
	return cfg, roots, false
}

func main() {
	initConsole()
	initColor()
	cfg, roots, showVersion := parseFlags()
	if showVersion {
		fmt.Printf("subenum %s\n", version)
		return
	}
	if len(roots) == 0 {
		fmt.Fprintln(os.Stderr, "[x] 未提供有效域名")
		os.Exit(2)
	}
	if cfg.NoPassive && !cfg.Brute {
		fmt.Fprintln(os.Stderr, "[x] --no-passive 时必须配合 --brute，否则无主机来源")
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stop()

	app := NewApp(cfg)
	code := app.Run(ctx, roots)
	os.Exit(code)
}
