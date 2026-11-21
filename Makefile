# subenum — 根构建入口
# Go 源码: src/go/（vendor 已内置）    Python 版: subenum.py    产物: dist/
# Windows 上用 mingw32-make；Go 不在 PATH 时: mingw32-make GO=D:/Tools/go/bin/go.exe

GO      ?= go
PYTHON  ?= python
DIST    := dist
LDFLAGS := -s -w

export CGO_ENABLED := 0
export GOFLAGS ?= -mod=vendor

ifeq ($(OS),Windows_NT)
BINEXT := .exe
else
BINEXT :=
endif

.PHONY: all build py test cross windows windows-amd64 linux-amd64 linux-arm64 \
        darwin-arm64 darwin-amd64

all: build

build:
	cd src/go && $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ../../$(DIST)/subenum$(BINEXT) .

py:
	$(PYTHON) -m py_compile subenum.py

test: py
	cd src/go && $(GO) test ./...

cross: windows-amd64 linux-amd64 linux-arm64 darwin-arm64 darwin-amd64

windows: windows-amd64

windows-amd64: export GOOS := windows
windows-amd64: export GOARCH := amd64
windows-amd64:
	cd src/go && $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ../../$(DIST)/subenum-windows-amd64.exe .

linux-amd64: export GOOS := linux
linux-amd64: export GOARCH := amd64
linux-amd64:
	cd src/go && $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ../../$(DIST)/subenum-linux-amd64 .

linux-arm64: export GOOS := linux
linux-arm64: export GOARCH := arm64
linux-arm64:
	cd src/go && $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ../../$(DIST)/subenum-linux-arm64 .

darwin-arm64: export GOOS := darwin
darwin-arm64: export GOARCH := arm64
darwin-arm64:
	cd src/go && $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ../../$(DIST)/subenum-darwin-arm64 .

darwin-amd64: export GOOS := darwin
darwin-amd64: export GOARCH := amd64
darwin-amd64:
	cd src/go && $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ../../$(DIST)/subenum-darwin-amd64 .
