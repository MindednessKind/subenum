package main

import (
	"context"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Sem 是带上下文的计数信号量。
type Sem chan struct{}

func NewSem(n int) Sem {
	if n < 1 {
		n = 1
	}
	return make(Sem, n)
}

func (s Sem) Acquire(ctx context.Context) error {
	select {
	case s <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s Sem) Release() { <-s }

// --------------------------------------------------------------------------
// 速率限制
// --------------------------------------------------------------------------
type RateLimiter struct {
	rate   float64
	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func NewRateLimiter(rate float64) *RateLimiter {
	return &RateLimiter{rate: rate, tokens: rate, last: time.Now()}
}

func (r *RateLimiter) Wait(ctx context.Context) error {
	for {
		r.mu.Lock()
		now := time.Now()
		r.tokens = math.Min(r.rate, r.tokens+now.Sub(r.last).Seconds()*r.rate)
		r.last = now
		if r.tokens >= 1 {
			r.tokens--
			r.mu.Unlock()
			return nil
		}
		wait := time.Duration((1 - r.tokens) / r.rate * float64(time.Second))
		r.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// --------------------------------------------------------------------------
// 端口扫描
// --------------------------------------------------------------------------
type IPScan struct {
	IP        string
	Hosts     []string
	Total     int
	remaining atomic.Int64
	done      atomic.Int64
	finished  chan struct{}
	mu        sync.Mutex
	open      []int
}

func (s *IPScan) addOpen(port int) {
	s.mu.Lock()
	s.open = append(s.open, port)
	n := len(s.open)
	s.mu.Unlock()
	if n <= 30 {
		logLevel(s.Hosts[0], "ok", "OPEN %s:%d", s.IP, port)
	}
}

func (s *IPScan) openPorts() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]int, len(s.open))
	copy(out, s.open)
	sort.Ints(out)
	return out
}

type scanJob struct {
	ip   string
	port int
	scan *IPScan
}

type Scanner struct {
	cfg     *Config
	jobs    chan scanJob
	limiter *RateLimiter
	once    sync.Once
}

func NewScanner(cfg *Config) *Scanner {
	s := &Scanner{cfg: cfg, jobs: make(chan scanJob, 32768)}
	if cfg.Rate > 0 {
		s.limiter = NewRateLimiter(cfg.Rate)
	}
	return s
}

func (s *Scanner) Start(ctx context.Context) {
	s.once.Do(func() {
		for i := 0; i < s.cfg.ScanConcurrency; i++ {
			go s.worker(ctx)
		}
	})
}

func (s *Scanner) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job, ok := <-s.jobs:
			if !ok {
				return
			}
			if s.tryDial(ctx, job.ip, job.port) {
				job.scan.addOpen(job.port)
			}
			job.scan.done.Add(1)
			if job.scan.remaining.Add(-1) == 0 {
				close(job.scan.finished)
			}
		}
	}
}

func (s *Scanner) tryDial(ctx context.Context, ip string, port int) bool {
	if s.limiter != nil {
		if err := s.limiter.Wait(ctx); err != nil {
			return false
		}
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	for attempt := 0; attempt <= s.cfg.ScanRetries; attempt++ {
		d := net.Dialer{Timeout: s.cfg.ScanTimeout}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			return true
		}
		if ctx.Err() != nil {
			return false
		}
	}
	return false
}

// ScanIP 把一个 IP 的全部端口投递到全局工作队列，并等待完成。
func (s *Scanner) ScanIP(ctx context.Context, ip string, hosts []string, ports []int) *IPScan {
	is := &IPScan{
		IP:       ip,
		Hosts:    hosts,
		Total:    len(ports),
		finished: make(chan struct{}),
	}
	is.remaining.Store(int64(len(ports)))
	if len(ports) == 0 {
		close(is.finished)
		return is
	}
	label := ip
	if len(hosts) > 0 {
		label = hosts[0]
	}
	stop := make(chan struct{})
	defer close(stop)
	start := time.Now()
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-is.finished:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				d := is.done.Load()
				total := int64(is.Total)
				pct := int64(0)
				if total > 0 {
					pct = d * 100 / total
				}
				is.mu.Lock()
				n := len(is.open)
				is.mu.Unlock()
				logLevel(label, "scan", "scan %s %d/%d (%d%%) open=%d %.0fs",
					ip, d, total, pct, n, time.Since(start).Seconds())
			}
		}
	}()

	for _, p := range ports {
		select {
		case <-ctx.Done():
			return is
		case s.jobs <- scanJob{ip: ip, port: p, scan: is}:
		}
	}
	select {
	case <-is.finished:
	case <-ctx.Done():
	}
	open := is.openPorts()
	logLevel(label, "scan", "scan %s %d/%d (100%%) open=%d %.0fs",
		ip, is.done.Load(), is.Total, len(open), time.Since(start).Seconds())
	return is
}

// --------------------------------------------------------------------------
// 跨域名扫描缓存
// --------------------------------------------------------------------------
type scanEntry struct {
	done chan struct{}
	is   *IPScan
}

func (a *App) scanIP(ctx context.Context, key, ip string, hosts []string, ports []int) *IPScan {
	cacheKey := fmt.Sprintf("%s|%s|%d", key, ip, len(ports))
	a.scanMu.Lock()
	if e, ok := a.scanCache[cacheKey]; ok {
		a.scanMu.Unlock()
		select {
		case <-e.done:
			return e.is
		case <-ctx.Done():
			return nil
		}
	}
	e := &scanEntry{done: make(chan struct{})}
	a.scanCache[cacheKey] = e
	a.scanMu.Unlock()

	e.is = a.scanner.ScanIP(ctx, ip, hosts, ports)
	close(e.done)
	return e.is
}
