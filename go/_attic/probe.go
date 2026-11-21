package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
)

const maxBody = 64 << 10

var tlsHintPorts = map[int]bool{
	443: true, 8443: true, 9443: true, 4443: true, 10443: true, 4433: true,
	6443: true, 7443: true, 8843: true, 9444: true, 4430: true, 20443: true,
}

type Service struct {
	Host        string
	IP          string
	Port        int
	Scheme      string
	Status      int
	Title       string
	Server      string
	PoweredBy   string
	ContentType string
	Location    string
	TLSNames    []string
	Banner      string
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func certNames(conn *tls.Conn) []string {
	st := conn.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return nil
	}
	cert := st.PeerCertificates[0]
	seen := make(map[string]struct{})
	var out []string
	add := func(n string) {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n == "" {
			return
		}
		if _, ok := seen[n]; ok {
			return
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	for _, n := range cert.DNSNames {
		add(n)
	}
	if cert.Subject.CommonName != "" {
		add(cert.Subject.CommonName)
	}
	sort.Strings(out)
	return out
}

func charsetOf(ctype string) string {
	low := strings.ToLower(ctype)
	i := strings.Index(low, "charset=")
	if i < 0 {
		return ""
	}
	v := low[i+8:]
	if j := strings.IndexAny(v, "; \"'"); j >= 0 {
		v = v[:j]
	}
	return strings.TrimSpace(v)
}

func decodeText(b []byte, ctype string) string {
	enc := charsetOf(ctype)
	if strings.HasPrefix(enc, "gb") || enc == "gbk" || enc == "gb2312" ||
		enc == "gb18030" || enc == "cp936" {
		if out, _, err := transform.Bytes(
			simplifiedchinese.GB18030.NewDecoder(), b); err == nil && utf8.Valid(out) {
			return string(out)
		}
	}
	if utf8.Valid(b) {
		return string(b)
	}
	if out, _, err := transform.Bytes(
		simplifiedchinese.GB18030.NewDecoder(), b); err == nil {
		return strings.ToValidUTF8(string(out), "")
	}
	return strings.ToValidUTF8(string(b), "")
}

func extractTitle(body []byte, ctype string) string {
	m := titleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	text := strings.Join(strings.Fields(decodeText(m[1], ctype)), " ")
	r := []rune(text)
	if len(r) > 150 {
		r = r[:150]
	}
	return string(r)
}

func isPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	lim := len(b)
	if lim > 64 {
		lim = 64
	}
	ok := 0
	for _, c := range b[:lim] {
		if c >= 32 && c < 127 || c == '\t' || c == '\n' || c == '\r' {
			ok++
		}
	}
	return float64(ok)/float64(lim) >= 0.85
}

func readBody(resp *http.Response) []byte {
	var reader io.Reader = resp.Body
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Encoding")), "gzip") {
		if zr, err := gzip.NewReader(resp.Body); err == nil {
			defer zr.Close()
			reader = zr
		}
	}
	body, _ := io.ReadAll(io.LimitReader(reader, maxBody))
	return body
}

func (a *App) newService(host, ip string, port int, scheme string) *Service {
	return &Service{Host: host, IP: ip, Port: port, Scheme: scheme}
}

// probe 对单个 (host, ip, port) 做 HTTP/HTTPS 指纹；失败返回 nil。
func (a *App) probe(ctx context.Context, host, ip string, port int) *Service {
	if err := a.probeSem.Acquire(ctx); err != nil {
		return nil
	}
	defer a.probeSem.Release()
	order := []string{"http", "https"}
	if tlsHintPorts[port] {
		order = []string{"https", "http"}
	}
	for _, scheme := range order {
		if svc := a.probeOnce(ctx, host, ip, port, scheme); svc != nil {
			return svc
		}
		if ctx.Err() != nil {
			return nil
		}
	}
	return nil
}

func (a *App) probeOnce(ctx context.Context, host, ip string, port int, scheme string) *Service {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	pctx, cancel := context.WithTimeout(ctx, a.cfg.ProbeTimeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: a.cfg.ProbeTimeout}
	var conn net.Conn
	var err error
	var tlsNames []string
	if scheme == "https" {
		td := &tls.Dialer{
			NetDialer: dialer,
			Config: &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         host,
				NextProtos:         []string{"http/1.1"},
			},
		}
		conn, err = td.DialContext(pctx, "tcp", addr)
		if err == nil {
			if tc, ok := conn.(*tls.Conn); ok {
				tlsNames = certNames(tc)
			}
		}
	} else {
		conn, err = dialer.DialContext(pctx, "tcp", addr)
	}
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(a.cfg.ProbeTimeout))

	hostHeader := host
	if port != 80 && port != 443 {
		hostHeader = fmt.Sprintf("%s:%d", host, port)
	}
	req := fmt.Sprintf(
		"GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\n"+
			"Accept-Language: zh-CN,zh;q=0.9,en;q=0.7\r\nConnection: close\r\n\r\n",
		hostHeader, userAgent)
	if _, err := io.WriteString(conn, req); err != nil {
		return nil
	}

	br := bufio.NewReaderSize(conn, 16<<10)
	peek, _ := br.Peek(5)
	if len(peek) == 0 {
		svc := a.newService(host, ip, port, scheme)
		svc.TLSNames = tlsNames
		if scheme == "https" {
			svc.Banner = "tls-only"
		} else {
			svc.Banner = "no-response"
		}
		return svc
	}

	if bytes.HasPrefix(peek, []byte("HTTP/")) {
		resp, err := http.ReadResponse(br, nil)
		if err == nil {
			defer resp.Body.Close()
			body := readBody(resp)
			ctype := resp.Header.Get("Content-Type")
			svc := a.newService(host, ip, port, scheme)
			svc.Status = resp.StatusCode
			svc.Title = extractTitle(body, ctype)
			svc.Server = clip(resp.Header.Get("Server"), 200)
			svc.PoweredBy = clip(resp.Header.Get("X-Powered-By"), 200)
			svc.ContentType = clip(ctype, 120)
			svc.Location = clip(resp.Header.Get("Location"), 300)
			svc.TLSNames = tlsNames
			return svc
		}
	}

	// 非 HTTP：尝试读取首行 banner（SSH/FTP/SMTP 等）。
	line, _ := br.ReadString('\n')
	banner := strings.TrimSpace(line)
	if banner == "" {
		banner = strings.TrimSpace(string(peek))
	}
	if scheme == "http" && !isPrintable([]byte(banner)) {
		return nil // 疑似 TLS 服务，交给 https 再试
	}
	svc := a.newService(host, ip, port, scheme)
	svc.TLSNames = tlsNames
	if isPrintable([]byte(banner)) {
		svc.Banner = clip(banner, 160)
	} else {
		svc.Banner = "binary"
	}
	return svc
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
