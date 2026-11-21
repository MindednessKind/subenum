#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
subenum.py — 并行子域名枚举 + 全端口联动扫描
=================================================

纯 Python 实现，不依赖任何外部扫描二进制（subfinder / naabu / httpx 等）。

流水线（每个根域名独立并行执行）：
    1. 被动枚举   crt.sh / Cert Spotter / RapidDNS / HackerTarget / OTX /
                  urlscan / ThreatMiner / Anubis / Wayback(+可选的字典爆破)
    2. DNS 解析   A / AAAA / CNAME，自动检测泛解析并过滤爆破噪声
    3. 全端口     每个解析出的 IP 默认扫描 1-65535（并发 + 可选限速），
                  并按 CNAME 自动识别 CDN 直接跳过
    4. 服务联动   开放端口自动做 HTTP/HTTPS 指纹（状态码、标题、Server、
                  跳转、TLS 证书 SAN），SAN 中的新主机再回灌一轮探测

示例：
    python subenum.py example.com
    python subenum.py -d a.com -d b.com -f domains.txt
    python subenum.py example.com --ports 80,443,8000-9000 --brute
    python subenum.py example.com --scan-concurrency 4000 --scan-timeout 0.8
    python subenum.py example.com --no-scan            # 只枚举，不扫端口
    python subenum.py example.com --sources crtsh,rapiddns,otx --no-tls-pivot

输出：
    <out>/<domain>/subdomains.txt   全部发现的主机名
    <out>/<domain>/resolved.csv     主机 -> IP / CNAME
    <out>/<domain>/ports.csv        开放端口（按主机）
    <out>/<domain>/services.csv     HTTP 指纹 / 证书 SAN
    <out>/all_*.csv|txt             跨域名汇总
    <out>/summary.json              统计

仅用于你获得授权的目标。
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import gzip
import ipaddress
import json
import random
import re
import socket
import ssl
import string
import sys
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urlparse

VERSION = "1.0.0"

# Windows 下管道/重定向默认 cp936，统一改成 UTF-8，避免中文乱码
if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass

# --------------------------------------------------------------------------
# 可选依赖
# --------------------------------------------------------------------------
try:
    import requests
    import urllib3
    urllib3.disable_warnings()
except ImportError:  # 被动源不可用，其余功能仍可运行
    requests = None

try:
    import dns.asyncresolver
    import dns.exception
    import dns.resolver
    HAVE_DNS = True
except ImportError:
    HAVE_DNS = False

try:
    from cryptography import x509
    HAVE_X509 = True
except ImportError:
    HAVE_X509 = False


# --------------------------------------------------------------------------
# 终端输出
# --------------------------------------------------------------------------
COLOR = sys.stdout.isatty()
QUIET = False
START = time.time()
LEVEL_STYLE = {"info": "36", "ok": "32", "warn": "33", "err": "31", "scan": "35"}
LEVEL_ICON = {"info": "·", "ok": "+", "warn": "!", "err": "×", "scan": ">"}


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def log(tag: str, msg: str, level: str = "info") -> None:
    if QUIET and level in ("info", "scan"):
        return
    ts = f"{time.time() - START:7.1f}s"
    icon = LEVEL_ICON.get(level, "·")
    tag = (tag[:22]).ljust(22)
    print(f"{_c('90', ts)} {_c(LEVEL_STYLE.get(level, '36'), icon)} "
          f"{_c('1', f'[{tag}]')} {msg}", flush=True)


# --------------------------------------------------------------------------
# 常量
# --------------------------------------------------------------------------
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

TLS_HINT_PORTS = {443, 8443, 9443, 4443, 10443, 4433, 6443, 7443, 9444, 4430,
                  8843, 9443, 10443, 20443}

CDN_SUFFIXES = (
    ".cloudflare.net", ".cloudflare.com", ".akamai.net", ".akamaiedge.net",
    ".akamaitechnologies.com", ".edgesuite.net", ".edgekey.net", ".fastly.net",
    ".cloudfront.net", ".azureedge.net", ".azurefd.net", ".trafficmanager.net",
    ".incapdns.net", ".sucuri.net", ".hwcdn.net", ".stackpathdns.com",
    ".cdn77.org", ".llnwd.net", ".kxcdn.com", ".alicdn.com", ".kunlun.com",
    ".bdydns.com", ".ccgslb.com", ".cdngslb.com", ".wscloudcdn.com",
)

# 内置字典（--brute 时使用，可用 --wordlist 替换）
DEFAULT_WORDS = """
www www1 www2 www3 mail mail1 mail2 smtp smtp1 smtp2 pop pop3 imap imap4
webmail mx mx1 mx2 ns ns1 ns2 ns3 dns dns1 dns2 ftp ftps sftp ssh remote
vpn sslvpn webvpn oa erp crm hrm ehr cms portal admin admin2 manage manager
console dashboard api api1 api2 api3 openapi openapi2 gateway gw proxy waf
cdn static img image images upload file files download doc docs wiki git
gitlab github gitee svn jenkins ci cd build dev develop development dev1
dev2 test test1 test2 test3 testing stage staging uat pre preprod prod
production demo demo2 sandbox beta alpha app apps m mobile wap h5 web blog
news shop store pay payment order oms wms scm pos bi report reports data db
db1 db2 mysql mysql1 redis redis1 mongo mongo1 es elasticsearch kafka zk
zookeeper hadoop hdfs k8s kube kubernetes docker registry harbor nexus repo
maven npm pypi mirror mirrors monitor monitoring zabbix grafana prometheus
kibana elk log logs nagios cacti backup bak old new v1 v2 v3 internal
intranet extranet office lync exch exchange owa autodiscover mailgw spam
antivirus edr soc siem itsm help helpdesk support service services ticket
kf callcenter cc survey activity act campaign market marketing mp wechat
weixin wx mini miniprogram uc sso auth login oauth id idp cas ldap ad dc dc1
dc2 print printer scan tftp ntp syslog relay edge origin pub public private
secure devops sre ops operation system core base common infra cloud azure
aws aliyun tencent huawei zentao jira confluence sonar sonarqube rabbitmq mq
activemq nacos consul etcd apollo config cmdb oss s3 cos obs minio ceph nfs
smb nas vcenter esxi vsphere kvm xen hyperv master node1 node2 worker mysql2
pg postgres oracle mssql sqlserver o365 office365 okta mfa otp sms msg
message push notify notification email edm newsletter subscribe assets asset
res resource resources video vod live stream rtmp hls player tv radio music
podcast forum bbs community social union open test-api dev-api api-dev
api-test api-prod uat-api prod-api api-gateway apigw gw2 mail3 ns4 cdn1 cdn2
static1 static2 img1 img2 file1 file2 oss1 oss2 nas1 backup1 db3 db4 test4
test5 host host1 host2 web1 web2 app1 app2 app3 api4 api5 vip lb lb1 nginx
haproxy kong traefik istio linkerd jaeger zipkin skywalking sentry
"""

HOST_RE = re.compile(
    r"^(?=.{3,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"
)


# --------------------------------------------------------------------------
# 小工具
# --------------------------------------------------------------------------
def normalize_domain(raw: str) -> str | None:
    """把 URL / 带通配符 / 大小写的输入归一化为根域名。"""
    s = (raw or "").strip().lower()
    if not s or s.startswith("#"):
        return None
    if "://" in s:
        s = urlparse(s).hostname or ""
    s = s.split("/")[0].split("?")[0]
    if s.startswith("*."):
        s = s[2:]
    if s.count(":") == 1:
        s = s.split(":")[0]
    s = s.strip(".")
    if not s or "." not in s:
        return None
    try:
        s = s.encode("idna").decode()
    except Exception:
        return None
    return s


def normalize_names(raw_names, root: str) -> set[str]:
    """清洗源返回的主机名，只保留 root 及其子域。"""
    out: set[str] = set()
    for raw in raw_names:
        for n in str(raw).replace(",", "\n").splitlines():
            n = n.strip().lower().strip(".")
            n = n.lstrip("*.")
            if not n or " " in n or "\t" in n:
                continue
            if n == root or n.endswith("." + root):
                if HOST_RE.match(n):
                    out.add(n)
    return out


def parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            lo, hi = int(a), int(b)
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(max(1, lo), min(65535, hi) + 1))
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    if not ports:
        raise argparse.ArgumentTypeError("端口范围为空")
    return sorted(ports)


def load_wordlist(path: str | None) -> list[str]:
    if path:
        p = Path(path)
        if not p.is_file():
            raise SystemExit(f"[x] 字典不存在: {path}")
        words = {ln.strip().lower() for ln in p.read_text(errors="ignore").splitlines()
                 if ln.strip() and not ln.startswith("#")}
    else:
        words = set(DEFAULT_WORDS.split())
    return sorted(w for w in words if re.fullmatch(r"[a-z0-9_-]{1,63}", w))


def ip_allowed(ip: str, args) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and not args.ipv6:
        return False
    if args.scan_private:
        return True
    return not (a.is_private or a.is_loopback or a.is_link_local or
                a.is_reserved or a.is_multicast or a.is_unspecified)


def is_cdn(cnames: set[str]) -> bool:
    for c in cnames:
        c = c.lower().rstrip(".")
        if any(c.endswith(sfx) for sfx in CDN_SUFFIXES):
            return True
    return False


class RateLimiter:
    """全局连接速率限制（每秒 N 次）。"""

    def __init__(self, rate: float):
        self.rate = float(rate)
        self.allowance = float(rate)
        self.last = time.monotonic()
        self.lock = asyncio.Lock()

    async def acquire(self) -> None:
        while True:
            async with self.lock:
                now = time.monotonic()
                self.allowance = min(self.rate,
                                     self.allowance + (now - self.last) * self.rate)
                self.last = now
                if self.allowance >= 1.0:
                    self.allowance -= 1.0
                    return
                wait = (1.0 - self.allowance) / self.rate
            await asyncio.sleep(wait)


# --------------------------------------------------------------------------
# HTTP 工具（被动源）
# --------------------------------------------------------------------------
def _fetch_sync(url: str, timeout: float, proxy: str | None) -> str:
    if requests is None:
        raise RuntimeError("未安装 requests")
    headers = {
        "User-Agent": UA,
        "Accept": "*/*",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.7",
        "Connection": "close",
    }
    proxies = {"http": proxy, "https": proxy} if proxy else None
    last = "unknown"
    for attempt in range(2):
        try:
            r = requests.get(url, headers=headers, timeout=(min(10, timeout), timeout),
                             proxies=proxies, verify=False)
            if r.status_code == 200:
                return r.text
            if r.status_code in (404, 410):
                return ""
            if r.status_code == 429:
                raise RuntimeError("HTTP 429 限流")
            last = f"HTTP {r.status_code}"
        except Exception as exc:  # noqa: BLE001
            last = f"{type(exc).__name__}: {str(exc)[:80]}"
        if attempt == 0:
            time.sleep(1.2)
    raise RuntimeError(last)


async def fetch_text(url: str, timeout: float, ctx: "Ctx") -> str:
    async with ctx.api_sem:
        return await asyncio.to_thread(_fetch_sync, url, timeout, ctx.args.proxy)


# --------------------------------------------------------------------------
# 被动枚举源
# --------------------------------------------------------------------------
SOURCES: dict[str, object] = {}


def source(name: str):
    def deco(fn):
        SOURCES[name] = fn
        return fn
    return deco


@source("crtsh")
async def _src_crtsh(root: str, ctx: "Ctx") -> set[str]:
    url = f"https://crt.sh/?q=%25.{quote(root)}&output=json"
    txt = await fetch_text(url, ctx.args.source_timeout, ctx)
    if not txt:
        return set()
    data = json.loads(txt)
    names: set[str] = set()
    for row in data:
        for key in ("name_value", "common_name"):
            v = row.get(key) or ""
            names.update(str(v).splitlines())
    return normalize_names(names, root)


@source("certspotter")
async def _src_certspotter(root: str, ctx: "Ctx") -> set[str]:
    url = ("https://api.certspotter.com/v1/issuances"
           f"?domain={quote(root)}&include_subdomains=true&expand=dns_names")
    txt = await fetch_text(url, ctx.args.source_timeout, ctx)
    if not txt:
        return set()
    data = json.loads(txt)
    names: set[str] = set()
    for row in data:
        names.update(row.get("dns_names") or [])
    return normalize_names(names, root)


@source("rapiddns")
async def _src_rapiddns(root: str, ctx: "Ctx") -> set[str]:
    url = f"https://rapiddns.io/subdomain/{quote(root)}?full=1"
    txt = await fetch_text(url, ctx.args.source_timeout, ctx)
    if not txt:
        return set()
    found = re.findall(r"<td>\s*([a-zA-Z0-9*._-]{3,253})\s*</td>", txt)
    return normalize_names(found, root)


@source("hackertarget")
async def _src_hackertarget(root: str, ctx: "Ctx") -> set[str]:
    url = f"https://api.hackertarget.com/hostsearch/?q={quote(root)}"
    txt = await fetch_text(url, ctx.args.source_timeout, ctx)
    if not txt or "API count exceeded" in txt or txt.startswith("error"):
        return set()
    names = [line.split(",")[0] for line in txt.splitlines() if "," in line]
    return normalize_names(names, root)


@source("otx")
async def _src_otx(root: str, ctx: "Ctx") -> set[str]:
    url = (f"https://otx.alienvault.com/api/v1/indicators/domain/"
           f"{quote(root)}/passive_dns")
    txt = await fetch_text(url, ctx.args.source_timeout, ctx)
    if not txt:
        return set()
    data = json.loads(txt)
    names = [row.get("hostname", "") for row in data.get("passive_dns", [])]
    return normalize_names(names, root)


@source("urlscan")
async def _src_urlscan(root: str, ctx: "Ctx") -> set[str]:
    url = (f"https://urlscan.io/api/v1/search/?q=domain:{quote(root)}"
           f"&size=1000")
    txt = await fetch_text(url, ctx.args.source_timeout, ctx)
    if not txt:
        return set()
    data = json.loads(txt)
    names: set[str] = set()
    for row in data.get("results", []):
        page = row.get("page") or {}
        if page.get("domain"):
            names.add(page["domain"])
        task = row.get("task") or {}
        if task.get("url"):
            names.add(urlparse(task["url"]).hostname or "")
    return normalize_names(names, root)


@source("threatminer")
async def _src_threatminer(root: str, ctx: "Ctx") -> set[str]:
    url = f"https://api.threatminer.org/v2/domain.php?q={quote(root)}&rt=5"
    txt = await fetch_text(url, ctx.args.source_timeout, ctx)
    if not txt:
        return set()
    data = json.loads(txt)
    return normalize_names(data.get("results") or [], root)


@source("anubis")
async def _src_anubis(root: str, ctx: "Ctx") -> set[str]:
    url = f"https://jldc.me/anubis/subdomains/{quote(root)}"
    txt = await fetch_text(url, ctx.args.source_timeout, ctx)
    if not txt:
        return set()
    data = json.loads(txt)
    return normalize_names(data if isinstance(data, list) else [], root)


@source("wayback")
async def _src_wayback(root: str, ctx: "Ctx") -> set[str]:
    url = (f"http://web.archive.org/cdx/search/cdx?url=*.{quote(root)}"
           f"&output=json&fl=original&collapse=urlkey&limit=50000")
    txt = await fetch_text(url, ctx.args.source_timeout, ctx)
    if not txt or "No Captures found" in txt:
        return set()
    rows = json.loads(txt)
    names = []
    for row in rows[1:]:
        if row:
            names.append(urlparse(row[0]).hostname or "")
    return normalize_names(names, root)


async def _run_source(name: str, fn, root: str, ctx: "Ctx") -> set[str]:
    t0 = time.time()
    try:
        hosts = await asyncio.wait_for(fn(root, ctx),
                                       timeout=ctx.args.source_timeout + 10)
        log(root, f"源 {name:<12} +{len(hosts):>4} ({time.time() - t0:.1f}s)", "ok")
        return hosts
    except asyncio.TimeoutError:
        log(root, f"源 {name:<12} 超时", "warn")
        return set()
    except Exception as exc:  # noqa: BLE001
        log(root, f"源 {name:<12} {type(exc).__name__}: {str(exc)[:60]}", "warn")
        return set()


async def gather_passive(root: str, ctx: "Ctx") -> set[str]:
    if requests is None:
        log(root, "未安装 requests，跳过被动枚举", "warn")
        return set()
    wanted = ctx.args.sources
    if "all" in wanted:
        wanted = list(SOURCES)
    tasks = []
    for name in wanted:
        fn = SOURCES.get(name)
        if fn is None:
            log(root, f"未知源: {name}", "warn")
            continue
        tasks.append(asyncio.create_task(_run_source(name, fn, root, ctx)))
    if not tasks:
        return set()
    results = await asyncio.gather(*tasks, return_exceptions=True)
    names: set[str] = set()
    for r in results:
        if isinstance(r, set):
            names |= r
    return names


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------
@dataclass
class Resolved:
    host: str
    ips: set[str] = field(default_factory=set)
    cnames: set[str] = field(default_factory=set)
    status: str = "ok"       # ok / nx / err
    wildcard: bool = False


async def _query(host: str, rtype: str, ctx: "Ctx") -> tuple[list[str], str]:
    try:
        ans = await asyncio.wait_for(
            ctx.resolver.resolve(host, rtype, lifetime=ctx.args.dns_timeout,
                                 raise_on_no_answer=False),
            timeout=ctx.args.dns_timeout + 1.5,
        )
    except dns.resolver.NXDOMAIN:
        return [], "nx"
    except asyncio.TimeoutError:
        return [], "err"
    except dns.exception.DNSException:
        return [], "err"
    except Exception:  # noqa: BLE001
        return [], "err"
    if ans.rrset is None:
        return [], "ok"
    vals: list[str] = []
    try:
        for rd in ans:
            if rtype in ("A", "AAAA"):
                vals.append(rd.address)
            elif rtype == "CNAME":
                vals.append(str(rd.target).rstrip("."))
    except Exception:  # noqa: BLE001
        return [], "err"
    return vals, "ok"


async def _resolve_gai(host: str) -> tuple[list[str], str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, family=socket.AF_UNSPEC,
                                       type=socket.SOCK_STREAM)
    except socket.gaierror:
        return [], "nx"
    except Exception:  # noqa: BLE001
        return [], "err"
    ips = {i[4][0].split("%")[0] for i in infos if i[4]}
    return sorted(ips), "ok"


async def _resolve_one(host: str, ctx: "Ctx") -> Resolved:
    r = Resolved(host)
    async with ctx.dns_sem:
        if not HAVE_DNS:
            ips, st = await _resolve_gai(host)
            r.ips, r.status = set(ips), st
            return r
        a, sa = await _query(host, "A", ctx)
        aaaa, sb = await _query(host, "AAAA", ctx)
        if sa == "err" and sb == "err":
            await asyncio.sleep(0.3)
            a, sa = await _query(host, "A", ctx)
            aaaa, sb = await _query(host, "AAAA", ctx)
        cn, _ = await _query(host, "CNAME", ctx)
        r.ips = set(a) | set(aaaa)
        r.cnames = set(cn)
        if r.ips:
            r.status = "ok"
        elif sa == "nx" and sb in ("nx", "ok"):
            r.status = "nx"
        else:
            r.status = "err"
    return r


async def resolve_all(hosts: set[str], ctx: "Ctx") -> dict[str, Resolved]:
    if not hosts:
        return {}
    tasks = [asyncio.create_task(_resolve_one(h, ctx)) for h in sorted(hosts)]
    out: dict[str, Resolved] = {}
    for fut in asyncio.as_completed(tasks):
        r = await fut
        out[r.host] = r
    return out


async def detect_wildcard(root: str, ctx: "Ctx") -> set[str]:
    labels = ["".join(random.choices(string.ascii_lowercase + string.digits, k=14))
              for _ in range(3)]
    results = await asyncio.gather(*[_resolve_one(f"{x}.{root}", ctx) for x in labels])
    ips: set[str] = set()
    for r in results:
        ips |= r.ips
    return ips


# --------------------------------------------------------------------------
# 端口扫描
# --------------------------------------------------------------------------
async def scan_one(ip: str, port: int, ctx: "Ctx") -> tuple[int, bool]:
    async with ctx.scan_sem:
        if ctx.limiter is not None:
            await ctx.limiter.acquire()
        for attempt in range(ctx.args.scan_retries + 1):
            writer = None
            try:
                fut = asyncio.open_connection(ip, port)
                _reader, writer = await asyncio.wait_for(fut, ctx.args.scan_timeout)
                return port, True
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                if attempt >= ctx.args.scan_retries:
                    return port, False
            finally:
                if writer is not None:
                    try:
                        writer.close()
                    except Exception:  # noqa: BLE001
                        pass
    return port, False


async def scan_ports(ip: str, ports: list[int], ctx: "Ctx", label: str) -> list[int]:
    open_ports: list[int] = []
    total = len(ports)
    chunk = ctx.args.scan_chunk
    t0 = time.monotonic()
    last_log = 0.0
    for start in range(0, total, chunk):
        batch = ports[start:start + chunk]
        results = await asyncio.gather(*[scan_one(ip, p, ctx) for p in batch])
        for port, ok in results:
            if not ok:
                continue
            open_ports.append(port)
            if len(open_ports) <= 30:
                log(label, f"OPEN {ip}:{port}", "ok")
        done = min(start + chunk, total)
        now = time.monotonic()
        if now - last_log > 5 or done == total:
            last_log = now
            pct = done * 100 // total
            log(label, f"scan {ip} {done}/{total} ({pct}%) "
                       f"open={len(open_ports)} {time.monotonic() - t0:.0f}s", "scan")
    return sorted(open_ports)


async def scan_ports_cached(ip: str, ports: list[int], port_key: str,
                            ctx: "Ctx", label: str) -> list[int]:
    key = (ip, port_key)
    task = ctx.scan_cache.get(key)
    if task is None:
        task = asyncio.create_task(scan_ports(ip, ports, ctx, label))
        ctx.scan_cache[key] = task
    return await task


# --------------------------------------------------------------------------
# HTTP / TLS 指纹
# --------------------------------------------------------------------------
def parse_sans(der: bytes) -> list[str]:
    if not HAVE_X509 or not der:
        return []
    try:
        cert = x509.load_der_x509_certificate(der)
        try:
            ext = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName)
            names = ext.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            names = []
        if not names:
            for attr in cert.subject.get_attributes_for_oid(
                    x509.oid.NameOID.COMMON_NAME):
                if attr.value:
                    names.append(attr.value)
        return sorted({str(n).lower().rstrip(".") for n in names if n})
    except Exception:  # noqa: BLE001
        return []


def _decompress(body: bytes, headers: dict[str, str]) -> bytes:
    enc = (headers.get("content-encoding") or "").lower()
    if "gzip" in enc:
        try:
            return gzip.decompress(body)
        except Exception:  # noqa: BLE001
            return body
    if "deflate" in enc:
        try:
            return zlib.decompress(body)
        except Exception:  # noqa: BLE001
            try:
                return zlib.decompress(body, -zlib.MAX_WBITS)
            except Exception:  # noqa: BLE001
                return body
    return body


def _extract_title(body: bytes, ctype: str) -> str:
    m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if not m:
        return ""
    data = m.group(1).strip()
    encs: list[str] = []
    cm = re.search(r"charset=([\w-]+)", ctype or "", re.I)
    if cm:
        encs.append(cm.group(1))
    encs += ["utf-8", "gb18030", "latin1"]
    for enc in encs:
        try:
            text = data.decode(enc, errors="ignore")
        except LookupError:
            continue
        text = re.sub(r"\s+", " ", text).strip()
        if text:
            return text[:150]
    return ""


def _parse_http(raw: bytes) -> tuple[int, dict[str, str], bytes]:
    idx = raw.find(b"\r\n\r\n")
    head = raw[:idx] if idx >= 0 else raw
    body = raw[idx + 4:] if idx >= 0 else b""
    lines = head.split(b"\r\n")
    status = 0
    if lines:
        m = re.match(rb"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0])
        if m:
            status = int(m.group(1))
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.strip().lower().decode("latin1", "replace")] = \
                v.strip().decode("latin1", "replace")
    return status, headers, _decompress(body, headers)


def build_service(host: str, ip: str, port: int, scheme: str,
                  raw: bytes, sans: list[str]) -> dict:
    rec = {
        "host": host, "ip": ip, "port": port, "scheme": scheme,
        "status": 0, "title": "", "server": "", "powered_by": "",
        "content_type": "", "location": "", "tls_sans": sans, "banner": "",
    }
    if not raw:
        rec["banner"] = "tls-only" if scheme == "https" else "no-response"
        return rec
    if raw.startswith(b"HTTP/"):
        status, headers, body = _parse_http(raw)
        rec["status"] = status
        rec["server"] = headers.get("server", "")[:200]
        rec["powered_by"] = headers.get("x-powered-by", "")[:200]
        rec["content_type"] = headers.get("content-type", "")[:120]
        rec["location"] = headers.get("location", "")[:300]
        rec["title"] = _extract_title(body, headers.get("content-type", ""))
        return rec
    line = raw.split(b"\n", 1)[0][:160]
    rec["banner"] = line.decode("latin1", "replace").strip()
    return rec


async def _probe_once(host: str, ip: str, port: int, scheme: str,
                      ctx: "Ctx") -> dict | None:
    sslctx = None
    if scheme == "https":
        sslctx = ssl.create_default_context()
        sslctx.check_hostname = False
        sslctx.verify_mode = ssl.CERT_NONE
        try:
            sslctx.set_alpn_protocols(["http/1.1"])
        except NotImplementedError:
            pass
    writer = None
    try:
        fut = asyncio.open_connection(ip, port, ssl=sslctx,
                                      server_hostname=host if sslctx else None)
        _reader, writer = await asyncio.wait_for(fut, ctx.args.probe_timeout)
    except Exception:  # noqa: BLE001
        return None

    try:
        sans: list[str] = []
        if sslctx:
            sslobj = writer.get_extra_info("ssl_object")
            if sslobj is not None:
                der = sslobj.getpeercert(binary_form=True)
                sans = parse_sans(der)

        host_header = host if port in (80, 443) else f"{host}:{port}"
        req = (f"GET / HTTP/1.1\r\nHost: {host_header}\r\n"
               f"User-Agent: {UA}\r\nAccept: */*\r\n"
               f"Accept-Language: zh-CN,zh;q=0.9,en;q=0.7\r\n"
               f"Connection: close\r\n\r\n")
        try:
            writer.write(req.encode("latin1", "replace"))
            await asyncio.wait_for(writer.drain(), 3)
        except Exception:  # noqa: BLE001
            pass

        raw = b""
        try:
            raw = await asyncio.wait_for(
                _reader.read(ctx.args.max_body), ctx.args.probe_timeout)
            if raw and len(raw) < ctx.args.max_body:
                extra = await asyncio.wait_for(
                    _reader.read(ctx.args.max_body - len(raw)),
                    min(2.0, ctx.args.probe_timeout))
                raw += extra
        except Exception:  # noqa: BLE001
            pass

        if raw and not raw.startswith(b"HTTP/") and scheme == "http":
            head = raw[:64]
            printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
            if printable < len(head) * 0.85:
                return None  # 疑似 TLS 服务，交给 https 再试
        return build_service(host, ip, port, scheme, raw, sans)
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001
            pass


async def probe_service(host: str, ip: str, port: int, ctx: "Ctx") -> dict | None:
    order = ("https", "http") if port in TLS_HINT_PORTS else ("http", "https")
    async with ctx.probe_sem:
        for scheme in order:
            rec = await _probe_once(host, ip, port, scheme, ctx)
            if rec is not None:
                return rec
    return None


# --------------------------------------------------------------------------
# 每个域名的结果与落盘
# --------------------------------------------------------------------------
class DomainResult:
    def __init__(self, root: str, outdir: Path):
        self.root = root
        self.dir = Path(outdir) / root
        self.dir.mkdir(parents=True, exist_ok=True)
        self.subs: set[str] = set()
        self.resolved: dict[str, Resolved] = {}
        self.ports: list[tuple[str, str, int]] = []
        self.services: list[dict] = []
        self._port_seen: set[tuple[str, str, int]] = set()
        self._svc_seen: set[tuple[str, str, int, str]] = set()

        self._ports_f = open(self.dir / "ports.csv", "w", newline="",
                             encoding="utf-8-sig")
        self._ports_w = csv.writer(self._ports_f)
        self._ports_w.writerow(["host", "ip", "port"])
        self._ports_f.flush()

        self._svc_f = open(self.dir / "services.csv", "w", newline="",
                           encoding="utf-8-sig")
        self._svc_w = csv.writer(self._svc_f)
        self._svc_w.writerow(["host", "ip", "port", "scheme", "status", "title",
                              "server", "powered_by", "content_type",
                              "location", "tls_sans", "banner"])
        self._svc_f.flush()

    def add_port(self, host: str, ip: str, port: int) -> None:
        key = (host, ip, port)
        if key in self._port_seen:
            return
        self._port_seen.add(key)
        self.ports.append(key)
        self._ports_w.writerow(key)
        self._ports_f.flush()

    def add_service(self, rec: dict) -> None:
        key = (rec["host"], rec["ip"], rec["port"], rec["scheme"])
        if key in self._svc_seen:
            return
        self._svc_seen.add(key)
        self.services.append(rec)
        self._svc_w.writerow([
            rec["host"], rec["ip"], rec["port"], rec["scheme"], rec["status"],
            rec["title"], rec["server"], rec["powered_by"],
            rec["content_type"], rec["location"],
            ";".join(rec.get("tls_sans") or []), rec["banner"],
        ])
        self._svc_f.flush()

    def write_final(self) -> None:
        live = sorted(h for h, r in self.resolved.items() if r.ips)
        dead = sorted(h for h, r in self.resolved.items() if not r.ips)
        (self.dir / "subdomains.txt").write_text(
            "\n".join(live) + ("\n" if live else ""), encoding="utf-8")
        (self.dir / "unresolved.txt").write_text(
            "\n".join(dead) + ("\n" if dead else ""), encoding="utf-8")
        with open(self.dir / "resolved.csv", "w", newline="",
                  encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["host", "ip", "family", "cname", "status", "wildcard"])
            for host in sorted(self.resolved):
                r = self.resolved[host]
                if not r.ips:
                    w.writerow([host, "", "", ";".join(sorted(r.cnames)),
                                r.status, "1" if r.wildcard else "0"])
                    continue
                for ip in sorted(r.ips):
                    fam = ipaddress.ip_address(ip).version if _is_ip(ip) else ""
                    w.writerow([host, ip, fam, ";".join(sorted(r.cnames)),
                                r.status, "1" if r.wildcard else "0"])

    def close(self) -> None:
        for f in (self._ports_f, self._svc_f):
            try:
                f.flush()
                f.close()
            except Exception:  # noqa: BLE001
                pass

    def stats(self) -> dict:
        return {
            "subdomains": sum(1 for r in self.resolved.values() if r.ips),
            "unresolved": sum(1 for r in self.resolved.values() if not r.ips),
            "resolved_hosts": sum(1 for r in self.resolved.values() if r.ips),
            "unique_ips": len({ip for r in self.resolved.values() for ip in r.ips}),
            "open_ports": len(self.ports),
            "services": len(self.services),
        }


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------
# 运行时上下文
# --------------------------------------------------------------------------
class Ctx:
    def __init__(self, args):
        self.args = args
        self.outdir = Path(args.out).expanduser().resolve()
        self.outdir.mkdir(parents=True, exist_ok=True)
        self.results: dict[str, DomainResult] = {}
        self.api_sem = asyncio.Semaphore(max(1, args.api_concurrency))
        self.dns_sem = asyncio.Semaphore(max(1, args.dns_concurrency))
        self.scan_sem = asyncio.Semaphore(max(1, args.scan_concurrency))
        self.probe_sem = asyncio.Semaphore(max(1, args.probe_concurrency))
        self.limiter = RateLimiter(args.rate) if args.rate > 0 else None
        self.scan_cache: dict[tuple[str, str], asyncio.Task] = {}
        self.ports = parse_ports(args.ports)
        self.pivot_ports = parse_ports(args.pivot_ports)
        self.wildcard: dict[str, set[str]] = {}
        self.resolver = None
        if HAVE_DNS:
            r = dns.asyncresolver.Resolver(configure=False)
            r.nameservers = list(args.resolvers)
            r.timeout = min(3.0, args.dns_timeout)
            r.lifetime = args.dns_timeout
            self.resolver = r


# --------------------------------------------------------------------------
# 扫描 + 指纹（单个 IP）
# --------------------------------------------------------------------------
async def probe_guarded(host: str, ip: str, port: int, ctx: "Ctx"):
    try:
        return await probe_service(host, ip, port, ctx)
    except asyncio.CancelledError:
        raise
    except Exception:  # noqa: BLE001
        return None


async def scan_ip_and_probe(ip: str, hosts: list[str], ports: list[int],
                            port_key: str, ctx: "Ctx",
                            res: DomainResult) -> None:
    open_ports = await scan_ports_cached(ip, ports, port_key, ctx, hosts[0])
    if not open_ports:
        return
    for port in open_ports:
        for host in hosts:
            res.add_port(host, ip, port)
    if ctx.args.no_http_probe:
        return

    pairs = [(h, p) for h in hosts for p in open_ports]
    if len(pairs) > ctx.args.probe_max_per_ip:
        log(hosts[0], f"{ip} 探测组合 {len(pairs)} 超过上限 "
                      f"{ctx.args.probe_max_per_ip}，截断", "warn")
        pairs = pairs[:ctx.args.probe_max_per_ip]
    results = await asyncio.gather(
        *[probe_guarded(h, ip, p, ctx) for h, p in pairs],
        return_exceptions=True)
    for rec in results:
        if isinstance(rec, dict):
            res.add_service(rec)


def build_ip_hosts(resolved: dict[str, Resolved], ctx: "Ctx",
                   skip_cdn: bool) -> tuple[dict[str, set[str]], int, int, int]:
    ip_hosts: dict[str, set[str]] = {}
    skipped_ipv6 = 0
    skipped_private = 0
    skipped_cdn = 0
    for host, r in resolved.items():
        if not r.ips:
            continue
        cdn = is_cdn(r.cnames)
        for ip in r.ips:
            try:
                is_v6 = ipaddress.ip_address(ip).version == 6
            except ValueError:
                continue
            if is_v6 and not ctx.args.ipv6:
                skipped_ipv6 += 1
                continue
            if not ip_allowed(ip, ctx.args):
                skipped_private += 1
                continue
            if cdn and not ctx.args.cdn_scan:
                skipped_cdn += 1
                continue
            ip_hosts.setdefault(ip, set()).add(host)
    return ip_hosts, skipped_ipv6, skipped_private, skipped_cdn


async def gather_checked(tasks: list, root: str) -> None:
    """等待一批扫描任务；单个任务异常只记录，不中断整个域名。"""
    results = await asyncio.gather(*tasks, return_exceptions=True)
    for r in results:
        if isinstance(r, BaseException) and not isinstance(r, asyncio.CancelledError):
            log(root, f"扫描任务异常：{type(r).__name__}: {r}", "warn")


# --------------------------------------------------------------------------
# 单域名流水线
# --------------------------------------------------------------------------
async def run_domain(root: str, ctx: "Ctx") -> None:
    t0 = time.time()
    res = DomainResult(root, ctx.outdir)
    ctx.results[root] = res
    args = ctx.args
    try:
        log(root, "阶段 1/4 被动枚举")
        names: set[str] = set()
        if not args.no_passive:
            names |= await gather_passive(root, ctx)
        names.add(root)
        names.add("www." + root)

        brute_hosts: set[str] = set()
        if args.brute:
            words = load_wordlist(args.wordlist)
            brute_hosts = {f"{w}.{root}" for w in words}
            names |= brute_hosts
            log(root, f"字典爆破候选 {len(brute_hosts)}")

        log(root, f"阶段 2/4 DNS 解析（候选 {len(names)}）")
        wildcard: set[str] = set()
        if args.brute:
            wildcard = await detect_wildcard(root, ctx)
            ctx.wildcard[root] = wildcard
            if wildcard:
                sample = ", ".join(sorted(wildcard)[:3])
                log(root, f"检测到泛解析：{sample}（爆破结果按泛解析过滤）", "warn")

        resolved = await resolve_all(names, ctx)
        filtered: set[str] = set()
        for host, r in resolved.items():
            if host in brute_hosts and wildcard and r.ips and \
                    set(r.ips) <= wildcard:
                r.wildcard = True
                filtered.add(host)
        res.resolved = {h: r for h, r in resolved.items() if h not in filtered}
        res.subs = set(res.resolved) | (names - brute_hosts)
        res.write_final()

        live_n = sum(1 for r in res.resolved.values() if r.ips)
        unresolved = sum(1 for r in res.resolved.values() if not r.ips)
        log(root, f"解析完成：{live_n} 个有记录，{unresolved} 个无记录，"
                  f"过滤泛解析 {len(filtered)}")

        if args.no_scan:
            log(root, "已禁用端口扫描（--no-scan）", "warn")
            return

        log(root, f"阶段 3/4 全端口联动：{len(ctx.ports)} 端口/IP")
        ip_hosts, skipped_ipv6, skipped_private, skipped_cdn = \
            build_ip_hosts(res.resolved, ctx, skip_cdn=True)
        if skipped_ipv6:
            log(root, f"跳过 IPv6 记录 {skipped_ipv6} 条（--ipv6 可启用）", "scan")
        if skipped_private:
            log(root, f"跳过私网/保留地址记录 {skipped_private} 条"
                      f"（--scan-private 可放开）", "warn")
        if skipped_cdn:
            log(root, f"跳过 CDN IP 记录 {skipped_cdn} 条（--cdn-scan 可强制）",
                "scan")
        if args.max_ips and len(ip_hosts) > args.max_ips:
            keep = dict(sorted(ip_hosts.items(),
                               key=lambda kv: -len(kv[1]))[:args.max_ips])
            log(root, f"IP 数 {len(ip_hosts)} 超过 --max-ips {args.max_ips}，"
                      f"仅扫描前 {args.max_ips} 个（按主机数排序）", "warn")
            ip_hosts = keep
        if not ip_hosts:
            log(root, "没有可扫描的 IP", "warn")
            return
        log(root, f"开始扫描 {len(ip_hosts)} 个 IP，并发 "
                  f"{args.scan_concurrency}，超时 {args.scan_timeout}s")
        await gather_checked([
            asyncio.create_task(scan_ip_and_probe(
                ip, sorted(hosts), ctx.ports, "full", ctx, res))
            for ip, hosts in ip_hosts.items()
        ], root)

        log(root, "阶段 4/4 TLS/跳转联动")
        if not args.no_tls_pivot:
            await run_pivot(root, ctx, res, set(res.resolved))
        else:
            log(root, "TLS 联动已关闭", "scan")

        st = res.stats()
        log(root, f"完成：{st['subdomains']} 子域 / {st['resolved_hosts']} 解析 / "
                  f"{st['unique_ips']} IP / {st['open_ports']} 开放端口 / "
                  f"{st['services']} 服务，{time.time() - t0:.0f}s", "ok")
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001
        log(root, f"处理失败：{type(exc).__name__}: {exc}", "err")
    finally:
        try:
            res.write_final()
        except Exception:  # noqa: BLE001
            pass
        res.close()


async def run_pivot(root: str, ctx: "Ctx", res: DomainResult,
                    known: set[str]) -> None:
    candidates: set[str] = set()
    for svc in res.services:
        for name in svc.get("tls_sans") or []:
            name = str(name).lower().strip(".")
            if "*" in name:          # 通配符证书不是具体主机
                continue
            if name == root or name.endswith("." + root):
                candidates.add(name)
        loc = svc.get("location") or ""
        if loc:
            try:
                h = (urlparse(loc).hostname or "").lower()
            except Exception:  # noqa: BLE001
                h = ""
            if h and (h == root or h.endswith("." + root)):
                candidates.add(h)
    new_hosts = sorted(candidates - known)[:ctx.args.pivot_max]
    if not new_hosts:
        log(root, "TLS 联动无新增主机", "scan")
        return
    preview = ", ".join(new_hosts[:5]) + (" ..." if len(new_hosts) > 5 else "")
    log(root, f"联动新增 {len(new_hosts)} 个主机：{preview}", "ok")

    resolved = await resolve_all(set(new_hosts), ctx)
    fresh = {h: r for h, r in resolved.items() if r.ips}
    res.subs |= set(new_hosts)
    res.resolved.update(resolved)
    res.write_final()

    ip_hosts, _, _, _ = build_ip_hosts(fresh, ctx, skip_cdn=True)
    if not ip_hosts:
        log(root, "联动主机均无可扫描 IP", "scan")
        return
    log(root, f"联动探测 {len(ip_hosts)} 个 IP × {len(ctx.pivot_ports)} 端口")
    await gather_checked([
        asyncio.create_task(scan_ip_and_probe(
            ip, sorted(hosts), ctx.pivot_ports, "pivot", ctx, res))
        for ip, hosts in ip_hosts.items()
    ], root)


# --------------------------------------------------------------------------
# 汇总
# --------------------------------------------------------------------------
def write_aggregate(ctx: "Ctx") -> None:
    out: Path = ctx.outdir
    all_subs: set[str] = set()
    all_unresolved: set[str] = set()
    all_ports: set[tuple[str, str, int]] = set()
    all_svcs: set[tuple] = set()
    summary: dict = {"version": VERSION, "elapsed_s": round(time.time() - START, 1),
                     "domains": {}, "total": {}}
    for root, res in sorted(ctx.results.items()):
        st = res.stats()
        summary["domains"][root] = st
        for host, r in res.resolved.items():
            if r.ips:
                all_subs.add(host)
            else:
                all_unresolved.add(host)
        all_ports |= set(res.ports)
        for svc in res.services:
            all_svcs.add((svc["host"], svc["ip"], svc["port"], svc["scheme"]))
    totals = {
        "domains": len(ctx.results),
        "subdomains": len(all_subs),
        "unresolved": len(all_unresolved),
        "open_port_rows": len(all_ports),
        "services": len(all_svcs),
    }
    summary["total"] = totals

    (out / "all_subdomains.txt").write_text(
        "\n".join(sorted(all_subs)) + ("\n" if all_subs else ""), encoding="utf-8")
    (out / "all_unresolved.txt").write_text(
        "\n".join(sorted(all_unresolved)) + ("\n" if all_unresolved else ""),
        encoding="utf-8")

    with open(out / "all_ports.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["host", "ip", "port"])
        for row in sorted(all_ports):
            w.writerow(row)

    with open(out / "all_services.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["host", "ip", "port", "scheme", "status", "title", "server",
                    "powered_by", "content_type", "location", "tls_sans",
                    "banner"])
        for root in sorted(ctx.results):
            for svc in ctx.results[root].services:
                w.writerow([svc["host"], svc["ip"], svc["port"], svc["scheme"],
                            svc["status"], svc["title"], svc["server"],
                            svc["powered_by"], svc["content_type"],
                            svc["location"], ";".join(svc.get("tls_sans") or []),
                            svc["banner"]])

    (out / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    log("summary", f"输出目录 {out}", "ok")
    log("summary", f"{totals['domains']} 域名 / {totals['subdomains']} 子域 / "
                   f"{totals['open_port_rows']} 开放端口记录 / "
                   f"{totals['services']} 服务", "ok")


# --------------------------------------------------------------------------
# 入口
# --------------------------------------------------------------------------
def collect_domains(args) -> list[str]:
    raw: list[str] = list(args.domains) + list(args.domain)
    if args.domains_file:
        p = Path(args.domains_file)
        if not p.is_file():
            raise SystemExit(f"[x] 域名文件不存在: {args.domains_file}")
        raw += p.read_text(errors="ignore").splitlines()
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        d = normalize_domain(item)
        if d and d not in seen:
            seen.add(d)
            out.append(d)
    return out


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="subenum.py",
        description="并行子域名枚举 + 全端口联动扫描（纯 Python，自包含）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""示例:
  python subenum.py example.com
  python subenum.py -d a.com -d b.com -f domains.txt
  python subenum.py example.com --ports 80,443,8000-9000
  python subenum.py example.com --brute --wordlist sub.txt
  python subenum.py example.com --no-passive --brute
  python subenum.py example.com --scan-concurrency 4000 --scan-timeout 0.8
  python subenum.py example.com --no-scan --no-tls-pivot
""")
    p.add_argument("domains", nargs="*", help="根域名，可多个")
    p.add_argument("-d", "--domain", action="append", default=[],
                   metavar="DOMAIN", help="根域名（可重复）")
    p.add_argument("-f", "--domains-file", metavar="FILE",
                   help="域名列表文件，每行一个")

    g = p.add_argument_group("枚举")
    g.add_argument("--sources", default="all",
                   help="逗号分隔的被动源，all=全部: " + ",".join(SOURCES))
    g.add_argument("--no-passive", action="store_true", help="跳过被动枚举")
    g.add_argument("--brute", action="store_true", help="启用字典爆破")
    g.add_argument("--wordlist", metavar="FILE",
                   help="爆破字典（默认内置约 230 词）")
    g.add_argument("--source-timeout", type=float, default=30.0,
                   help="单个被动源超时秒数（默认 30）")
    g.add_argument("--api-concurrency", type=int, default=10,
                   help="被动源并发（默认 10）")

    g = p.add_argument_group("DNS")
    g.add_argument("--resolvers", default="223.5.5.5,119.29.29.29,8.8.8.8,1.1.1.1",
                   help="DNS 服务器，逗号分隔")
    g.add_argument("--dns-timeout", type=float, default=4.0,
                   help="DNS 查询超时秒数（默认 4）")
    g.add_argument("--dns-concurrency", type=int, default=256,
                   help="DNS 并发（默认 256）")

    g = p.add_argument_group("端口扫描（默认全端口联动）")
    g.add_argument("--ports", default="1-65535",
                   help="端口范围，如 1-65535 / 80,443,8000-9000（默认全端口）")
    g.add_argument("--no-scan", action="store_true", help="只枚举，不扫端口")
    g.add_argument("--scan-concurrency", type=int, default=2000,
                   help="全局 TCP 连接并发（默认 2000）")
    g.add_argument("--scan-timeout", type=float, default=1.2,
                   help="单端口连接超时秒数（默认 1.2）")
    g.add_argument("--scan-retries", type=int, default=0,
                   help="超时重试次数（默认 0）")
    g.add_argument("--scan-chunk", type=int, default=8192,
                   help="每批连接数（默认 8192）")
    g.add_argument("--rate", type=float, default=0,
                   help="全局每秒连接上限，0=不限（默认 0）")
    g.add_argument("--max-ips", type=int, default=0,
                   help="最多扫描 IP 数，0=不限（默认 0）")
    g.add_argument("--cdn-scan", action="store_true", help="不跳过 CDN IP")
    g.add_argument("--scan-private", action="store_true",
                   help="允许扫描私网/保留地址（默认跳过）")
    g.add_argument("--ipv6", action="store_true", help="同时扫描 AAAA 地址")

    g = p.add_argument_group("HTTP 指纹与联动")
    g.add_argument("--no-http-probe", action="store_true", help="不做 HTTP 指纹")
    g.add_argument("--probe-timeout", type=float, default=6.0,
                   help="HTTP 探测超时秒数（默认 6）")
    g.add_argument("--probe-concurrency", type=int, default=96,
                   help="HTTP 探测并发（默认 96）")
    g.add_argument("--probe-max-per-ip", type=int, default=512,
                   help="单 IP 最多探测的 (host,port) 组合数（默认 512）")
    g.add_argument("--max-body", type=int, default=65536,
                   help=argparse.SUPPRESS)
    g.add_argument("--no-tls-pivot", action="store_true",
                   help="关闭 TLS 证书 SAN / 跳转联动")
    g.add_argument("--pivot-ports", default="80,443,8080,8443,8000,8888,3000,"
                                            "5000,9000,10443,9443,81,82,88,"
                                            "8001,8008,8081,8082,8090,9001,"
                                            "9090,10000",
                   help="联动主机探测端口（默认常见 Web 端口）")
    g.add_argument("--pivot-max", type=int, default=30,
                   help="每域名最多联动新增主机数（默认 30）")

    p.add_argument("--proxy", metavar="URL", help="HTTP(S) 代理，如 http://127.0.0.1:8080")
    p.add_argument("-o", "--out", default="subenum-out", help="输出目录")
    p.add_argument("--quiet", action="store_true", help="只输出关键信息")
    p.add_argument("--no-color", action="store_true", help="禁用彩色输出")
    p.add_argument("--version", action="version", version=f"subenum {VERSION}")
    ns = p.parse_args(argv)
    ns.sources = [s.strip().lower() for s in ns.sources.split(",") if s.strip()]
    ns.resolvers = [s.strip() for s in re.split(r"[,\s]+", ns.resolvers)
                    if s.strip()]
    if not ns.sources:
        ns.sources = ["all"]
    if not ns.resolvers:
        ns.resolvers = ["223.5.5.5"]
    try:
        parse_ports(ns.ports)
        parse_ports(ns.pivot_ports)
    except Exception as exc:  # noqa: BLE001
        p.error(f"端口范围无效: {exc}")
    return ns


async def run(domains: list[str], args) -> None:
    loop = asyncio.get_running_loop()

    def _quiet_proactor_noise(loop, context):
        # Windows Proactor 关闭已重置的探测套接字时会抛 WinError 10022，
        # 属于 asyncio 内部噪声，不影响扫描结果。
        exc = context.get("exception")
        if isinstance(exc, OSError) and getattr(exc, "winerror", None) == 10022:
            return
        loop.default_exception_handler(context)

    loop.set_exception_handler(_quiet_proactor_noise)
    ctx = Ctx(args)
    log("main", f"目标 {len(domains)} 个域名，并行流水线启动", "ok")
    log("main", f"端口 {'全端口 1-65535' if args.ports == '1-65535' else args.ports}"
                f" / 并发 {args.scan_concurrency} / 超时 {args.scan_timeout}s",
        "info")
    tasks = [asyncio.create_task(run_domain(d, ctx)) for d in domains]
    try:
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for d, r in zip(domains, results):
            if isinstance(r, BaseException) and not isinstance(r, asyncio.CancelledError):
                log(d, f"失败：{type(r).__name__}: {r}", "err")
    finally:
        try:
            write_aggregate(ctx)
        except Exception as exc:  # noqa: BLE001
            log("summary", f"汇总写入失败：{type(exc).__name__}: {exc}", "err")


def main(argv: list[str] | None = None) -> int:
    global QUIET, COLOR
    args = parse_args(sys.argv[1:] if argv is None else argv)
    QUIET = args.quiet
    if args.no_color:
        COLOR = False
    domains = collect_domains(args)
    if not domains:
        print("[x] 未提供有效域名", file=sys.stderr)
        return 2
    if args.no_passive and not args.brute:
        print("[x] --no-passive 时必须配合 --brute，否则无主机来源", file=sys.stderr)
        return 2
    if not HAVE_DNS:
        log("main", "未安装 dnspython，回退系统解析器（无 CNAME）", "warn")
    if not HAVE_X509:
        log("main", "未安装 cryptography，无法提取 TLS SAN", "warn")

    try:
        asyncio.run(run(domains, args))
    except KeyboardInterrupt:
        print()
        log("main", "已中断，已完成的部分已写入输出目录", "warn")
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
