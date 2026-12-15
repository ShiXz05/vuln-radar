# -*- coding: utf-8 -*-
"""02_parse.py —— 把 data/raw/ 的页面清洗成两张 CSV（纯标准库，无第三方依赖）

每个站点一个解析函数，返回 [(公告元数据, CVE列表), ...]。
统一字段：site / advisory_id / package / title / published / cve_count / url
"""

import csv
import json
import os
import re
from datetime import datetime
from html import unescape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "data", "raw")
CLEAN = os.path.join(ROOT, "data", "clean")

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
ROW_RE = re.compile(r"<tr><td><b>(.*?)</b></td><td>(.*?)</td></tr>", re.S)

FIELDS_ADV = ["site", "advisory_id", "package", "title", "published", "cve_count", "url"]
FIELDS_REL = ["site", "advisory_id", "cve_id"]


def clean_text(x):
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", x))).strip()


def norm_date(s):
    s = (s or "").strip()
    for fmt in ("%d %b %Y", "%d %B %Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt).strftime("%Y-%m-%d")
        except ValueError:
            pass
    return s or "-"


def pack(site, aid, package, title, published, url, cves):
    cves = sorted(set(cves))
    meta = {
        "site": site,
        "advisory_id": aid,
        "package": clean_text(package)[:80] or "-",
        "title": clean_text(title)[:300],
        "published": norm_date(published),
        "cve_count": len(cves),
        "url": url,
    }
    return meta, cves


def parse_dsa(text, entry):
    """Debian security-tracker 的 DSA 详情页。"""
    fields = {k.strip(): clean_text(v) for k, v in ROW_RE.findall(text)}
    cves = CVE_RE.findall(fields.get("References", ""))
    title = entry["title"]
    package = title.replace(entry["id"], "").strip()
    return [pack("Debian DSA", fields.get("Name", entry["id"]), package,
                 fields.get("Description", title), entry["date"], entry["url"], cves)]


def parse_usn(text, entry):
    """Ubuntu USN 详情页：只取 /security/CVE-xxx 链接，避免侧栏噪声。"""
    cves = re.findall(r'href="/security/(CVE-\d{4}-\d{4,7})"', text)
    title = entry["title"]
    package = title.split(":", 1)[-1].strip() if ":" in title else title
    return [pack("Ubuntu USN", entry["id"], package, title, entry["date"], entry["url"], cves)]


def parse_redhat(text, entry):
    """Red Hat securitydata API：每条 CVE 一条记录，有 RHSA 号则优先用。"""
    out = []
    for r in json.loads(text):
        cve = r.get("CVE", "")
        if not cve:
            continue
        advisories = r.get("advisories") or []
        aid = advisories[0] if advisories else cve
        desc = r.get("bugzilla_description") or cve
        package = desc.split(":")[0].strip()
        pub = (r.get("public_date") or "")[:10]
        url = r.get("resource_url") or entry["url"]
        out.append(pack("Red Hat", aid, package, desc, pub, url, [cve]))
    return out


def parse_arch(text, entry):
    """Arch Linux 列表页：一个 AVG 组可能跨多个 <tr>，遇到新 AVG 开新组。"""
    groups, cur = [], None
    for row in re.findall(r"<tr>(.*?)</tr>", text, re.S):
        m = re.search(r'href="/(AVG-\d+)"', row)
        cves = re.findall(r'href="/(CVE-\d{4}-\d{4,7})"', row)
        cols = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
        if m:
            cur = {"aid": m.group(1), "cves": set(cves), "pkgs": []}
            groups.append(cur)
        elif cur:
            cur["cves"].update(cves)
        if cur and len(cols) >= 3:
            pkg = clean_text(cols[2])
            if pkg and pkg not in cur["pkgs"]:
                cur["pkgs"].append(pkg)
    out = []
    for g in groups:
        url = "https://security.archlinux.org/" + g["aid"]
        pkg = ", ".join(g["pkgs"][:4]) if g["pkgs"] else "-"
        out.append(pack("Arch Linux", g["aid"], pkg, "Arch Linux " + g["aid"],
                        "-", url, g["cves"]))
    return out


def parse_nginx(text, entry):
    """Nginx 公告页：每个 <li><p> 一条漏洞，CVE 链接单独一行。"""
    out = []
    for block in re.findall(r"<li><p>(.*?)</p></li>", text, re.S):
        cves = CVE_RE.findall(block)
        if not cves:
            continue
        desc = clean_text(block).split("Severity:")[0].strip()
        aid = cves[0]
        out.append(pack("Nginx", aid, "nginx", desc, "-", entry["url"], cves))
    return out


def parse_apache(text, entry):
    """Apache httpd 漏洞页：按 <time datetime> 把 CVE 归到发布日期下。"""
    out = []
    for part in re.split(r'(?=<time datetime=")', text):
        m = re.search(r'<time datetime="([\d-]+)"', part)
        if not m:
            continue
        cves = CVE_RE.findall(part)
        if not cves:
            continue
        pub = m.group(1)
        aid = "httpd-" + pub
        out.append(pack("Apache httpd", aid, "httpd", "Apache HTTP Server 安全公告",
                        pub, entry["url"] + "#" + pub, cves))
    return out


def parse_pg(text, entry):
    """PostgreSQL 安全页：表格每行一个 CVE。"""
    out = []
    for row in re.findall(r"<tr>(.*?)</tr>", text, re.S):
        m = re.search(r'href="/support/security/(CVE-\d{4}-\d{4,7})/"', row)
        if not m:
            continue
        cve = m.group(1)
        cols = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
        desc = clean_text(cols[-1])[:200] if cols else cve
        url = "https://www.postgresql.org/support/security/" + cve + "/"
        out.append(pack("PostgreSQL", cve, "postgresql", desc, "-", url, [cve]))
    return out


def parse_openssl(text, entry):
    """OpenSSL 漏洞页：按 <h3 id=CVE-...> 分块。"""
    out = []
    pat = r'<h3 id="(CVE-\d{4}-\d{4,7})">(.*?)</h3>(.*?)(?=<h3 id="CVE-|<h2 |$)'
    for m in re.finditer(pat, text, re.S):
        cve = m.group(1)
        desc = clean_text(m.group(2)) or clean_text(m.group(3))[:200]
        url = "https://www.openssl.org/news/vulnerabilities.html#" + cve
        out.append(pack("OpenSSL", cve, "openssl", desc, "-", url, [cve]))
    return out


PARSERS = {
    "dsa": parse_dsa, "usn": parse_usn, "redhat": parse_redhat, "arch": parse_arch,
    "nginx": parse_nginx, "apache": parse_apache, "pg": parse_pg, "openssl": parse_openssl,
}


def main():
    os.makedirs(CLEAN, exist_ok=True)
    rows, links, seen_adv = [], [], set()

    for key, parser in PARSERS.items():
        d = os.path.join(RAW, key)
        idx = os.path.join(d, "list.json")
        if not os.path.exists(idx):
            continue
        entries = json.load(open(idx, encoding="utf-8"))
        n = 0
        for e in entries:
            path = os.path.join(d, e.get("file", e["id"] + ".html"))
            if not os.path.exists(path):
                continue
            text = open(path, encoding="utf-8", errors="ignore").read()
            for meta, cves in parser(text, e):
                k = (meta["site"], meta["advisory_id"])
                if k in seen_adv:
                    continue
                seen_adv.add(k)
                rows.append(meta)
                links += [{"site": meta["site"], "advisory_id": meta["advisory_id"],
                           "cve_id": c} for c in cves]
                n += 1
        print("[%-9s] %4d 条公告" % (key, n))

    with open(os.path.join(CLEAN, "advisories.csv"), "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS_ADV)
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(CLEAN, "advisory_cve.csv"), "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS_REL)
        w.writeheader()
        w.writerows(links)

    by_cve = {}
    for r in links:
        by_cve.setdefault(r["cve_id"], set()).add(r["site"])
    multi = {c: s for c, s in by_cve.items() if len(s) >= 2}
    print("\n公告 %d 条，CVE 关联 %d 条，涉及 CVE %d 个" % (len(rows), len(links), len(by_cve)))
    print("多站通告 CVE：%d 个" % len(multi))
    print("  示例：%s" % (", ".join(sorted(multi)[:8]) if multi else "无"))
    print("表 -> data/clean/advisories.csv, data/clean/advisory_cve.csv")


if __name__ == "__main__":
    main()
