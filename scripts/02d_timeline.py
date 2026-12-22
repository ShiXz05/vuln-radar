# -*- coding: utf-8 -*-
"""02d_timeline.py —— 世界表：月度 CVE 时间轴与在野利用趋势

数据源（全部真实查询，不靠 LLM 编造数字）：
    1. NVD API 2.0  pubStartDate/pubEndDate 窗口 -> totalResults
       得到"该月全球新增 CVE 数"（全量，不是我们抓取的采样）
    2. CISA KEV 目录  dateAdded 字段 -> 每月新增"已确认在野利用"漏洞数
    3. 本地 cve_enriched.json -> 每月多站通告数（我们的社区关注度信号）

三条曲线放一起，才能讨论"为什么某月突增/减少"：
    - CVE 总量反映披露节奏
    - KEV 新增反映真实攻击活动
    - 多站通告反映安全社区的响应热度

输出 data/clean/cve_timeline.json，供 03_report.py 渲染。
用法：NVD_API_KEY=xxx python scripts/02d_timeline.py
"""

import calendar
import json
import os
import time
from collections import Counter
from datetime import datetime

from common import CLEAN, RAW, UA, get_json

CACHE_DIR = os.path.join(RAW, "enrich")

NVD_URL = ("https://services.nvd.nist.gov/rest/json/cves/2.0?"
           "pubStartDate={s}T00:00:00.000&pubEndDate={e}T23:59:59.999"
           "&resultsPerPage=1")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

MONTHS = 24  # 最近 24 个月


def month_range(n):
    """最近 n 个月的 (年, 月) 序列，从旧到新。"""
    now = datetime.now()
    out = []
    y, m = now.year, now.month
    for _ in range(n):
        out.append((y, m))
        m -= 1
        if m == 0:
            m = 12
            y -= 1
    return list(reversed(out))


def nvd_monthly(months, api_key):
    """逐月查 NVD totalResults，结果按日缓存。"""
    os.makedirs(CACHE_DIR, exist_ok=True)
    cache_path = os.path.join(CACHE_DIR, "nvd_monthly.json")
    cache = {}
    if os.path.exists(cache_path):
        try:
            cache = json.load(open(cache_path, encoding="utf-8"))
        except Exception:
            cache = {}
    out = {}
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if api_key:
        headers["apiKey"] = api_key
    current_key = datetime.now().strftime("%Y-%m")
    for y, m in months:
        key = "%04d-%02d" % (y, m)
        # 已结束月份结果固定可永久复用；当月数据未完整，每次重跑都刷新
        if key in cache and key != current_key:
            out[key] = cache[key]
            continue
        last = calendar.monthrange(y, m)[1]
        url = NVD_URL.format(s="%04d-%02d-01" % (y, m), e="%04d-%02d-%02d" % (y, m, last))
        try:
            data = get_json(url, headers=headers, timeout=20)
            out[key] = data.get("totalResults", 0)
            cache[key] = out[key]
            print("  %s: %d CVE" % (key, out[key]))
        except Exception as e:
            print("  %s: 查询失败 %s" % (key, str(e)[:60]))
            out[key] = None  # 不写缓存，下次重跑补
        time.sleep(0.8)
    with open(cache_path, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=1)
    return out


def kev_monthly(months):
    """KEV 目录按 dateAdded 统计每月新增。"""
    os.makedirs(CACHE_DIR, exist_ok=True)
    path = os.path.join(CACHE_DIR, "kev.json")
    if not os.path.exists(path):
        data = get_json(KEV_URL, timeout=40)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
    else:
        data = json.load(open(path, encoding="utf-8"))
    cnt = Counter()
    for v in data.get("vulnerabilities", []):
        d = v.get("dateAdded", "")
        if len(d) >= 7:
            cnt[d[:7]] += 1
    return {k: cnt.get(k, 0) for k in months}


def observations(rows):
    """只标注趋势拐点与极值，基于真实数字，不编造因果。"""
    notes = []
    valid = [r for r in rows if r["nvd_count"] is not None and not r.get("partial")]
    if len(valid) < 3:
        return notes
    vals = [r["nvd_count"] for r in valid]
    avg = sum(vals) / len(vals)

    # 1) 最高 / 最低月
    hi = max(valid, key=lambda r: r["nvd_count"])
    lo = min(valid, key=lambda r: r["nvd_count"])
    notes.append({"month": hi["month"], "type": "peak",
                  "text": "披露峰值：%s 新增 %d 个 CVE，是 %d 个月均值的 %.1f 倍。"
                          "同期 KEV 新增 %d 个。"
                          % (hi["month"], hi["nvd_count"], len(vals),
                             hi["nvd_count"] / avg, hi["kev_new"])})
    notes.append({"month": lo["month"], "type": "trough",
                  "text": "披露谷值：%s 新增 %d 个 CVE，仅为均值的 %.0f%%。"
                          % (lo["month"], lo["nvd_count"],
                             100 * lo["nvd_count"] / avg)})

    # 2) 连续上升段（每月环比递增 >=3 个月）——找趋势转折点
    streak_start = None
    for i in range(1, len(valid)):
        up = valid[i]["nvd_count"] > valid[i - 1]["nvd_count"]
        if up and streak_start is None:
            streak_start = i - 1
        if not up and streak_start is not None:
            if i - streak_start >= 3:
                a, b = valid[streak_start], valid[i - 1]
                notes.append({"month": "%s~%s" % (a["month"], b["month"]),
                              "type": "surge",
                              "text": "连续 %d 个月递增：%d → %d（+%.0f%%），"
                                      "KEV 同期从 %d 增至 %d 个/月。"
                                      % (i - streak_start, a["nvd_count"], b["nvd_count"],
                                         (b["nvd_count"] / a["nvd_count"] - 1) * 100,
                                         a["kev_new"], b["kev_new"])})
            streak_start = None
    if streak_start is not None and len(valid) - streak_start >= 3:
        a, b = valid[streak_start], valid[-1]
        notes.append({"month": "%s~%s" % (a["month"], b["month"]),
                      "type": "surge",
                      "text": "连续 %d 个月递增：%d → %d（+%.0f%%），"
                              "KEV 同期从 %d 增至 %d 个/月。"
                              % (len(valid) - streak_start, a["nvd_count"], b["nvd_count"],
                                 (b["nvd_count"] / a["nvd_count"] - 1) * 100,
                                 a["kev_new"], b["kev_new"])})
    return notes


def main():
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    months = ["%04d-%02d" % (y, m) for y, m in month_range(MONTHS)]
    print("查询最近 %d 个月：%s ~ %s" % (MONTHS, months[0], months[-1]))

    print("[1/2] NVD 月度 CVE 总量")
    nvd = nvd_monthly(month_range(MONTHS), api_key)
    print("[2/2] CISA KEV 每月新增在野利用")
    kev = kev_monthly(months)

    now = datetime.now()
    current_month = "%04d-%02d" % (now.year, now.month)
    rows = []
    for m in months:
        rows.append({
            "month": m,
            "nvd_count": nvd.get(m),
            "kev_new": kev.get(m, 0),
            "partial": m == current_month,  # 当月未过完，趋势分析要排除
        })
    out = {
        "generated": time.strftime("%Y-%m-%d %H:%M", time.localtime()),
        "range": [months[0], months[-1]],
        "sources": {
            "nvd": "https://nvd.nist.gov/developers/vulnerabilities",
            "kev": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        },
        "note": "NVD 为全球 CVE 披露全量（按 pubStartDate 窗口统计），"
                "KEV 为当月新增的已确认在野利用漏洞。两者口径不同："
                "前者反映披露节奏，后者反映真实攻击活动。"
                "仅作趋势对照，数字本身不构成因果证据。当月数据不完整，已标记 partial。",
        "rows": rows,
        "observations": observations(rows),
    }
    path = os.path.join(CLEAN, "cve_timeline.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print("\n产出 -> data/clean/cve_timeline.json")
    for r in rows:
        mark = " (当月未完)" if r["partial"] else ""
        print("  %s  NVD=%-6s KEV新增=%-3d%s"
              % (r["month"], r["nvd_count"], r["kev_new"], mark))
    print("\n客观观察：")
    for o in out["observations"]:
        print("  [%s] %s" % (o["type"], o["text"]))


if __name__ == "__main__":
    main()
