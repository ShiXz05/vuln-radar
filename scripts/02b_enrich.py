# -*- coding: utf-8 -*-
"""02b_enrich.py —— CVE 多维危害富化与危险分计算

在 02_parse.py 之后运行。读取两张 clean CSV，补齐四个危害维度：
    1. CISA KEV     已在野利用（事实）        30 分
    2. EPSS 百分位  未来 30 天被利用概率排名  25 分
    3. CVSS 严重度  固有危害                  25 分
    4. 多家提及     通告方数量                20 分
四维线性相加，总分 100。不混乘、不做概率化。

数据源与降级策略：
    KEV  全量 JSON，一次下载，按日期缓存
    EPSS 批量 100 个 CVE 一次，按日期缓存
    CVSS 优先 Red Hat 原始数据；
         设了 NVD_API_KEY 环境变量时，再对 TOP N 补拉 NVD 的 CVSS + 英文描述 + CPE

用法：
    python scripts/02b_enrich.py                       # 无 key，用 Red Hat CVSS
    NVD_API_KEY=xxx python scripts/02b_enrich.py       # 有 key，补拉 NVD
    NVD_TOP_N=500 python scripts/02b_enrich.py         # 指定补拉条数（默认 300）
"""

import csv
import json
import os
import time
from collections import defaultdict
from datetime import date

from common import CLEAN, RAW, get_json as _get_json

CACHE = os.path.join(RAW, "enrich")

EPSS_URL = "https://api.first.org/data/v1/epss?cve={cves}"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"

W_KEV, W_EPSS, W_CVSS, W_SITE = 30, 25, 25, 20
TODAY = date.today().isoformat()

FIELDS_REL = ["site", "advisory_id", "cve_id"]


def read_csv(name, fields):
    path = os.path.join(CLEAN, name)
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8-sig") as f:
        return [r for r in csv.DictReader(f) if all(k in r for k in fields)]


def get_json(url, tries=3, timeout=40):
    return _get_json(url, tries=tries, timeout=timeout, delay=3, verbose=True)


def cached_json(name, url):
    """按日期缓存原始响应，避免重复请求公共服务。"""
    os.makedirs(CACHE, exist_ok=True)
    path = os.path.join(CACHE, name)
    if os.path.exists(path):
        mtime = date.fromtimestamp(os.path.getmtime(path)).isoformat()
        if mtime == TODAY:
            print("      缓存命中 %s" % name)
            return json.load(open(path, encoding="utf-8"))
    print("      下载 %s" % name)
    data = get_json(url)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    return data


def fetch_epss(cves):
    """EPSS 批量查询，100 个一批。"""
    out = {}
    for i in range(0, len(cves), 100):
        batch = cves[i:i + 100]
        data = cached_json("epss_%03d.json" % (i // 100), EPSS_URL.format(cves=",".join(batch)))
        for row in data.get("data", []):
            out[row["cve"]] = {
                "epss": float(row.get("epss", 0) or 0),
                "percentile": float(row.get("percentile", 0) or 0),
            }
        if i + 100 < len(cves):
            time.sleep(1)
    return out


def fetch_kev():
    """CISA KEV 全量目录。"""
    data = cached_json("kev.json", KEV_URL)
    return {v["cveID"]: v for v in data.get("vulnerabilities", [])}


def fetch_nvd(cve, api_key):
    """单个 CVE 的 NVD 详情。"""
    body = _get_json(NVD_URL.format(cve=cve),
                     headers={"apiKey": api_key}, timeout=30, tries=2)
    items = body.get("vulnerabilities", [])
    if not items:
        return None
    c = items[0]["cve"]
    desc = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), "")
    cvss, severity = None, ""
    metrics = c.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            m = metrics[key][0]
            cvss = m["cvssData"].get("baseScore")
            severity = m["cvssData"].get("baseSeverity", "")
            break
    cwe = ""
    for w in c.get("weaknesses", []):
        for d in w.get("description", []):
            if d.get("lang") == "en" and d.get("value", "").startswith("CWE-"):
                cwe = d["value"]
                break
        if cwe:
            break
    cpe = []
    for cfg in items[0].get("configurations", []):
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if m.get("vulnerable"):
                    cpe.append(m.get("criteria", ""))
    return {"desc": desc, "cvss": cvss, "severity": severity, "cwe": cwe, "cpe": cpe[:8]}


def score_one(kev, epss_pct, cvss, site_count):
    s_kev = W_KEV if kev else 0
    s_epss = round(W_EPSS * epss_pct, 1)
    s_cvss = round(W_CVSS * (cvss or 0) / 10.0, 1)
    s_site = round(W_SITE * min(site_count, 5) / 5.0, 1)
    return {
        "kev": s_kev, "epss": s_epss, "cvss": s_cvss, "site": s_site,
        "total": round(s_kev + s_epss + s_cvss + s_site, 1),
    }


def main():
    rel = read_csv("advisory_cve.csv", FIELDS_REL)
    if not rel:
        print("没有 clean 数据，请先运行 02_parse.py")
        return

    # CVE -> 通告方 / 公告号
    by_cve = defaultdict(lambda: {"sites": [], "advisories": {}})
    for r in rel:
        d = by_cve[r["cve_id"]]
        if r["site"] not in d["sites"]:
            d["sites"].append(r["site"])
        d["advisories"][r["site"]] = r["advisory_id"]

    cves = sorted(by_cve.keys())
    print("[1/4] CVE 池 %d 个，拉取 EPSS" % len(cves))
    epss = fetch_epss(cves)
    print("      EPSS 命中 %d 个" % len(epss))

    print("[2/4] 拉取 CISA KEV 目录")
    kev = fetch_kev()
    print("      KEV 共 %d 条，与本地交集 %d 个" % (len(kev), len(set(kev) & set(cves))))

    # Red Hat 自带 CVSS 作为兜底
    rh_cvss = {}
    rh_path = os.path.join(RAW, "redhat", "index.json")
    if os.path.exists(rh_path):
        for r in json.load(open(rh_path, encoding="utf-8")):
            try:
                rh_cvss[r["CVE"]] = {
                    "cvss": float(r.get("cvss3_score") or 0) or None,
                    "severity": r.get("severity", ""),
                    "cwe": r.get("CWE", ""),
                    "desc": r.get("bugzilla_description", ""),
                }
            except (ValueError, TypeError):
                pass
    print("[3/4] Red Hat 自带 CVSS %d 条" % len(rh_cvss))

    # 预排序，决定 NVD 补拉哪些
    prelim = []
    for c in cves:
        d = by_cve[c]
        p = epss.get(c, {}).get("percentile", 0)
        prelim.append((score_one(c in kev, p, (rh_cvss.get(c) or {}).get("cvss"), len(d["sites"]))["total"], c))
    prelim.sort(reverse=True)

    # NVD 结果本地缓存：同一 CVE 的 CVSS/英文描述/CPE 不因重跑而丢失，
    # 也避免重复请求 NVD API；新 CVE 仅在配置 key 时补拉。
    nvd_cache_path = os.path.join(CACHE, "nvd_cache.json")
    nvd_cache = {}
    if os.path.exists(nvd_cache_path):
        try:
            nvd_cache = json.load(open(nvd_cache_path, encoding="utf-8"))
        except Exception:
            nvd_cache = {}
    nvd_data = {c: nvd_cache[c] for c in cves if c in nvd_cache}
    nvd_cached = len(nvd_data)
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    top_n = int(os.environ.get("NVD_TOP_N", "300"))
    if api_key:
        targets = [c for _, c in prelim[:top_n] if c not in nvd_data]
        print("[4/4] NVD key 已配置，补拉 TOP %d 中缺失的 %d 个 CVE" % (top_n, len(targets)))
        for i, c in enumerate(targets, 1):
            try:
                v = fetch_nvd(c, api_key)
                if v:
                    nvd_data[c] = v
                    nvd_cache[c] = v
            except Exception as e:
                print("        ! NVD %s 失败: %s" % (c, str(e)[:50]))
            if i % 20 == 0:
                print("        已处理 %d/%d" % (i, len(targets)))
            time.sleep(0.7)  # 有 key 50 次/30 秒，保守节流
        with open(nvd_cache_path, "w", encoding="utf-8") as f:
            json.dump(nvd_cache, f, ensure_ascii=False, separators=(",", ":"))
        print("      NVD 命中 %d 条（沿用缓存 %d 条，新拉 %d 条）"
              % (len(nvd_data), nvd_cached, len(nvd_data) - nvd_cached))
    else:
        print("[4/4] 未设 NVD_API_KEY，沿用本地 NVD 缓存 %d 条；其余 CVSS 用 Red Hat 数据" % len(nvd_data))
        print("      注册地址：https://nvd.nist.gov/developers/request-an-api-key")

    # 组装最终记录
    records = []
    for c in cves:
        d = by_cve[c]
        e = epss.get(c, {})
        rh = rh_cvss.get(c, {})
        nv = nvd_data.get(c, {})
        cvss = nv.get("cvss") or rh.get("cvss")
        desc = nv.get("desc") or rh.get("desc") or ""
        cpe = nv.get("cpe", [])
        k = kev.get(c)
        s = score_one(bool(k), e.get("percentile", 0), cvss, len(d["sites"]))
        records.append({
            "cve_id": c,
            "score": s,
            "sites": d["sites"],
            "advisories": d["advisories"],
            "kev": bool(k),
            "kev_date_added": k.get("dateAdded", "") if k else "",
            "kev_ransomware": k.get("knownRansomwareCampaignUse", "") if k else "",
            "epss": round(e.get("epss", 0), 6),
            "epss_percentile": round(e.get("percentile", 0), 4),
            "cvss": cvss,
            "severity": nv.get("severity") or rh.get("severity", ""),
            "cwe": nv.get("cwe") or rh.get("cwe", ""),
            "desc": desc[:600],
            "desc_from": "NVD" if nv.get("desc") else ("Red Hat" if rh.get("desc") else "-"),
            "cpe": cpe,
            "source": "NVD+Red Hat" if nv else ("Red Hat" if rh else "EPSS+KEV"),
        })

    records.sort(key=lambda r: (-r["score"]["total"], r["cve_id"]))
    out = {
        "generated": time.strftime("%Y-%m-%d %H:%M", time.localtime()),
        "weights": {"kev": W_KEV, "epss": W_EPSS, "cvss": W_CVSS, "site": W_SITE},
        "sources": {
            "epss": "https://www.first.org/epss/",
            "kev": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "nvd": "https://nvd.nist.gov/",
            "nvd_key_used": bool(api_key),
        },
        "counts": {
            "cves": len(records),
            "kev_hits": sum(1 for r in records if r["kev"]),
            "multi_site": sum(1 for r in records if len(r["sites"]) >= 2),
            "with_cvss": sum(1 for r in records if r["cvss"]),
            "with_desc": sum(1 for r in records if r["desc"]),
        },
        "cves": records,
    }
    path = os.path.join(CLEAN, "cve_enriched.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, separators=(",", ":"))

    print("\n产出 -> data/clean/cve_enriched.json  (%.1f KB)" % (os.path.getsize(path) / 1024))
    print("统计：KEV 命中 %d / 多站 %d / 有 CVSS %d / 有描述 %d"
          % (out["counts"]["kev_hits"], out["counts"]["multi_site"],
             out["counts"]["with_cvss"], out["counts"]["with_desc"]))
    print("TOP 10 危险分：")
    for r in records[:10]:
        s = r["score"]
        print("  %-18s %5.1f  KEV=%d EPSS=%4.1f CVSS=%4.1f 站点=%3.1f  [%s]"
              % (r["cve_id"], s["total"], s["kev"], s["epss"], s["cvss"],
                 s["site"], ",".join(r["sites"][:3])))


if __name__ == "__main__":
    main()
