# -*- coding: utf-8 -*-
"""01_crawl.py —— 多站点安全公告抓取

把各站点页面原样存到 data/raw/<key>/，并生成 list.json 作为索引。
两种抓取模式：
    detail  列表页抽条目 -> 逐条抓详情页（Debian / Ubuntu）
    page    整页保存，解析放到 02_parse.py（Arch / Nginx / Apache / PG / OpenSSL）
    api     直接存 JSON 响应（Red Hat）

增量：详情页已存在则跳过；传 --force 强制重抓。
"""

import json
import os
import re
import ssl
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "data", "raw")
FORCE = "--force" in sys.argv

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

DSA_RE = re.compile(
    r"\[(\d{2} \w{3} \d{4})\]</tt>\s*<strong>\s*<a[^>]*tracker/(DSA-\d+-\d+)[^>]*>"
    r".*?<a[^>]*>([^<]+)</a>", re.S)
USN_RE = re.compile(
    r'<a href="/security/notices/(USN-\d+-\d+)">([^<]+)</a>'
    r'.*?u-text--muted[^>]*>\s*(\d{1,2} \w+ \d{4})\s*<', re.S)

SITES = [
    {"key": "dsa", "name": "Debian DSA", "mode": "detail", "limit": 120,
     "list_url": "https://www.debian.org/security/",
     "detail_url": "https://security-tracker.debian.org/tracker/%s", "delay": 1.0},
    {"key": "usn", "name": "Ubuntu USN", "mode": "detail", "limit": 30, "pages": 3,
     "list_url": "https://ubuntu.com/security/notices",
     "detail_url": "https://ubuntu.com/security/notices/%s", "delay": 2.0},
    {"key": "redhat", "name": "Red Hat", "mode": "api",
     "list_url": "https://access.redhat.com/hydra/rest/securitydata/cve.json?per_page=500"},
    {"key": "arch", "name": "Arch Linux", "mode": "page",
     "list_url": "https://security.archlinux.org/"},
    {"key": "nginx", "name": "Nginx", "mode": "page",
     "list_url": "https://nginx.org/en/security_advisories.html"},
    {"key": "apache", "name": "Apache httpd", "mode": "page",
     "list_url": "https://httpd.apache.org/security/vulnerabilities_24.html"},
    {"key": "pg", "name": "PostgreSQL", "mode": "page",
     "list_url": "https://www.postgresql.org/support/security/"},
    {"key": "openssl", "name": "OpenSSL", "mode": "page",
     "list_url": "https://www.openssl.org/news/vulnerabilities.html"},
]


def get(url, tries=3):
    """在超时或临时性网关错误时重试指定次数。"""
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=30, context=CTX) as resp:
                return resp.read()
        except OSError as e:
            last = e
            print("        ! 第 %d 次失败，重试" % (i + 1))
            time.sleep(2)
    raise last


def write(path, body):
    with open(path, "wb") as f:
        f.write(body)


def dump_index(out, entries):
    """累积式索引：新旧条目合并，不覆盖历史。

    列表页只展示最近 N 条，直接覆盖会让翻出首页的旧公告丢失——
    即使详情页 HTML 还在磁盘上，02_parse 也读不到。定时运行时尤其致命。
    """
    path = os.path.join(out, "list.json")
    merged, seen = [], set()
    if os.path.exists(path):
        try:
            for e in json.load(open(path, encoding="utf-8")):
                if e.get("id") in seen:
                    continue
                # 只保留详情页仍在的旧条目
                f = e.get("file", e["id"] + ".html")
                if os.path.exists(os.path.join(out, f)):
                    seen.add(e["id"])
                    merged.append(e)
        except Exception:
            pass
    for e in entries:
        if e["id"] in seen:
            continue
        seen.add(e["id"])
        merged.append(e)
    json.dump(merged, open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    return len(merged)


def crawl_detail(site):
    """列表页 -> 抽编号/日期/标题 -> 逐条抓详情页。"""
    out = os.path.join(RAW, site["key"])
    os.makedirs(out, exist_ok=True)

    print("[%s] 抓列表页" % site["name"])
    pages = site.get("pages", 1)
    html = get(site["list_url"]).decode("utf-8", "ignore")
    write(os.path.join(out, "list.html"), html.encode("utf-8"))

    # 汇总所有页的 HTML 再抽条目（Ubuntu 用 ?offset=N 分页，每页 10 条）
    all_html = html
    for p in range(1, pages):
        url = site["list_url"] + "?offset=%d" % (p * 10)
        try:
            more = get(url).decode("utf-8", "ignore")
            all_html += more
            write(os.path.join(out, "list_page%d.html" % p), more.encode("utf-8"))
            print("      第 %d 页 +%d 条" % (p + 1, len(set(re.findall(r'USN-\d+-\d+', more)))))
            time.sleep(1)
        except Exception as e:
            print("      ! 第 %d 页失败：%s" % (p + 1, str(e)[:60]))

    if site["key"] == "dsa":
        raw = [(d, i, t.strip()) for d, i, t in DSA_RE.findall(all_html)]
    else:
        raw = [(d, i, t.strip()) for i, t, d in USN_RE.findall(all_html)]

    seen, entries = set(), []
    for date, aid, title in raw:
        if aid in seen:
            continue
        seen.add(aid)
        entries.append({"id": aid, "date": date, "title": title})
    entries = entries[: site["limit"]]
    print("      列表里共 %d 条，取前 %d 条" % (len(seen), len(entries)))

    for n, e in enumerate(entries, 1):
        url = site["detail_url"] % e["id"]
        name = e["id"] + ".html"
        path = os.path.join(out, name)
        e["url"], e["file"] = url, name
        if os.path.exists(path) and not FORCE:
            print("  [%d/%d] %s 已存在，跳过" % (n, len(entries), e["id"]))
            continue
        print("  [%d/%d] %s  %s" % (n, len(entries), e["id"], e["title"]))
        body = get(url)
        write(path, body)
        print("        %.1f KB" % (len(body) / 1024))
        time.sleep(site.get("delay", 1.0))

    dump_index(out, entries)
    print("      落盘 -> data/raw/%s/" % site["key"])


def crawl_page(site):
    """整页保存，一个页面里含多条公告，解析时再拆。"""
    out = os.path.join(RAW, site["key"])
    os.makedirs(out, exist_ok=True)
    print("[%s] 抓公告页" % site["name"])
    body = get(site["list_url"])
    write(os.path.join(out, "index.html"), body)
    print("        %.1f KB -> index.html" % (len(body) / 1024))
    dump_index(out, [{"id": "index", "date": "", "title": site["name"] + " 公告页",
                      "url": site["list_url"], "file": "index.html"}])


def crawl_api(site):
    """Red Hat securitydata API，直接返回 JSON。"""
    out = os.path.join(RAW, site["key"])
    os.makedirs(out, exist_ok=True)
    print("[%s] 抓 JSON API" % site["name"])
    body = get(site["list_url"])
    write(os.path.join(out, "index.json"), body)
    data = json.loads(body.decode("utf-8", "ignore"))
    print("        %d 条 CVE" % len(data))
    dump_index(out, [{"id": "index", "date": "", "title": site["name"] + " CVE 列表",
                      "url": site["list_url"], "file": "index.json"}])


CRAWLERS = {"detail": crawl_detail, "page": crawl_page, "api": crawl_api}

if __name__ == "__main__":
    for s in SITES:
        try:
            CRAWLERS[s["mode"]](s)
        except Exception as e:
            print("  !! %s 抓取失败：%s" % (s["name"], str(e)[:150]))
