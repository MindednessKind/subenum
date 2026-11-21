@echo off
setlocal
cd /d "%~dp0"
if "%GO%"=="" set GO=go
set CGO_ENABLED=0
set GOFLAGS=-mod=vendor
if not exist "..\dist" mkdir "..\dist"

echo == windows/amd64 ==
%GO% build -trimpath -ldflags "-s -w" -o "..\dist\subenum-windows-amd64.exe" .

echo == linux/amd64 ==
set GOOS=linux
set GOARCH=amd64
%GO% build -trimpath -ldflags "-s -w" -o "..\dist\subenum-linux-amd64" .

echo == linux/arm64 ==
set GOARCH=arm64
%GO% build -trimpath -ldflags "-s -w" -o "..\dist\subenum-linux-arm64" .

echo == darwin/arm64 ==
set GOOS=darwin
set GOARCH=arm64
%GO% build -trimpath -ldflags "-s -w" -o "..\dist\subenum-darwin-arm64" .

echo == darwin/amd64 ==
set GOARCH=amd64
%GO% build -trimpath -ldflags "-s -w" -o "..\dist\subenum-darwin-amd64" .

echo Done. Output: ..\dist
dir ..\dist
