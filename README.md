# subenum — 并行子域名枚举

Go 实现，**静态单文件，无 CGO、无运行时依赖**：直接拷到任意 Linux/Windows/macOS 服务器即可运行，不调用 subfinder / naabu / httpx 等任何外部二进制。

每个根域名一条独立并行流水线，只做**被动枚举 + 字典爆破 + DNS 解析**，不做任何端口探测。

## 预编译二进制

| 文件 | 平台 |
|---|---|
| `dist/subenum-linux-amd64` | Linux x86_64（静态链接） |
| `dist/subenum-linux-arm64` | Linux ARM64（静态链接） |
| `dist/subenum-windows-amd64.exe` | Windows x64 |
| `dist/subenum-darwin-arm64` | macOS Apple Silicon |
| `dist/subenum-darwin-amd64` | macOS Intel |

部署：

```bash
scp dist/subenum-linux-amd64 user@server:/usr/local/bin/subenum
ssh user@server 'chmod +x /usr/local/bin/subenum && subenum example.com'
```

`file dist/subenum-linux-amd64` 显示 `statically linked`，不依赖目标机 glibc。

## 自行编译

Go 源码位于 `src/go/`，根目录 `Makefile` 是构建入口：

```bash
make                 # 当前平台 -> dist/subenum(.exe)
make windows-amd64   # 单目标
make cross           # 五平台 -> dist/
make test            # go test + Python 语法检查
```

Windows 上用 `mingw32-make` 替代 `make`。Go 不在 PATH 时显式传入：

```bash
mingw32-make GO=D:/Tools/go/bin/go.exe cross
```

要求 Go 1.26+。依赖已 `go mod vendor`，离线也能编译；产物自动写入 `dist/`。

## 用法

```bash
# 最少参数：全部被动源 + 内置字典不启用
subenum example.com

# 多域名并行（每个域名一条流水线，共享全局并发预算）
subenum -d a.com -d b.com -f domains.txt

# 字典爆破（内置 370+ 词）
subenum example.com --brute

# 自定义字典
subenum example.com --brute --wordlist sub.txt

# 只用字典，不走被动源
subenum example.com --no-passive --brute

# 走代理访问被动源
subenum example.com --proxy http://127.0.0.1:8080
```

## 流水线

1. **被动枚举**（并行）：crt.sh、Cert Spotter、RapidDNS、HackerTarget、AlienVault OTX、urlscan.io、ThreatMiner、Anubis、Wayback CDX；可选内置（374 词）或自定义字典爆破。
2. **DNS 解析**：A / AAAA / CNAME，多解析器轮询，自定义解析失败时自动回退系统解析器；爆破结果按泛解析过滤。
3. **输出**：已解析主机、未解析候选、IP/CNAME 明细、汇总统计。

## 参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `--sources` | `all` | 逗号分隔的被动源 |
| `--no-passive` | 关 | 跳过被动枚举（需配合 `--brute`） |
| `--brute` | 关 | 启用字典爆破 |
| `--wordlist` | 内置 374 词 | 自定义爆破字典 |
| `--resolvers` | 阿里/腾讯/Google/Cloudflare | DNS 服务器，逗号分隔 |
| `--dns-timeout` | `4` | DNS 查询超时（秒） |
| `--dns-concurrency` | `256` | DNS 并发 |
| `--api-concurrency` | `10` | 被动源并发 |
| `--source-timeout` | `30` | 单个被动源超时（秒） |
| `--proxy` | 无 | 被动源 HTTP(S) 代理 |
| `-o, --out` | `subenum-out` | 输出目录 |
| `--quiet` | 关 | 只输出关键信息 |
| `--no-color` | 关 | 禁用彩色输出 |

## 输出

```
subenum-out/
├── all_subdomains.txt          所有已解析主机
├── all_unresolved.txt          发现但未解析的候选名
├── summary.json                统计
└── <domain>/
    ├── subdomains.txt          已解析主机
    ├── unresolved.txt          未解析候选
    └── resolved.csv            host,ip,family,cname,status,wildcard
```

CSV 带 UTF-8 BOM，Excel 直接打开不乱码。

## 说明

- 被动源从部分网络访问较慢或超时，各源彼此隔离，单个失败不影响整体；可用 `--sources` 精简或 `--proxy` 加速。
- 泛解析检测只在启用 `--brute` 时执行，避免误删真实被动结果。
- 1.0.0 的全端口扫描与 HTTP/TLS 指纹代码已从主流水线移除，归档在 `src/go/_attic/`（Go 工具链不会编译），仅作参考。

仅用于你已获得明确授权的目标。
