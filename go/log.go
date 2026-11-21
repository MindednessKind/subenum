package main

import (
	"fmt"
	"os"
	"sync"
	"time"
)

const version = "1.1.0"

var (
	startTime = time.Now()
	quietMode bool
	colorMode = true
	logMu     sync.Mutex
	userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
		"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

var levelCode = map[string]string{
	"info": "36", "ok": "32", "warn": "33", "err": "31", "scan": "35",
}

var levelIcon = map[string]string{
	"info": "·", "ok": "+", "warn": "!", "err": "×", "scan": ">",
}

func colorize(code, s string) string {
	if !colorMode {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func initColor() {
	if os.Getenv("NO_COLOR") != "" {
		colorMode = false
		return
	}
	fi, err := os.Stdout.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		colorMode = false
	}
}

func logf(tag, format string, args ...any) {
	logLevel(tag, "info", format, args...)
}

func logLevel(tag, level, format string, args ...any) {
	if quietMode && (level == "info" || level == "scan") {
		return
	}
	msg := fmt.Sprintf(format, args...)
	ts := fmt.Sprintf("%7.1fs", time.Since(startTime).Seconds())
	if len(tag) > 22 {
		tag = tag[:22]
	}
	icon := levelIcon[level]
	code, ok := levelCode[level]
	if !ok {
		code = "36"
	}
	logMu.Lock()
	fmt.Fprintf(os.Stdout, "%s %s %s %s\n",
		colorize("90", ts),
		colorize(code, icon),
		colorize("1", fmt.Sprintf("[%-22s]", tag)),
		msg)
	logMu.Unlock()
}
