# -*- coding: utf-8 -*-
"""03_report.py —— 安全运维主报告：以四维危险分排定漏洞处置优先级

与 03b_newspaper.py 的分工：
    本文件 = 面向安全运维的主报告，按危险分给出处置优先级，并呈现统计图、公告清单与 CVE×站点矩阵
    03b     = 互动增强层，报纸式拖拽排版 + 出版

读 data/clean/ 的两张 CSV 与 cve_enriched.json，输出单文件 report.html。
统计图用纯 SVG 手绘，无 JS 库、无 CDN，可离线打开。
有富化数据则展示危险分图表；没有则自动跳过该部分，不影响基础报告。

用法：python 03_report.py
"""

import json
import os
import time
from collections import defaultdict

from common import CLEAN, RAW, ROOT, esc, read_csv as load

CSS = """
* { box-sizing:border-box; }
body { margin:0; padding:32px 24px; font-family:-apple-system,"Microsoft YaHei",sans-serif;
       background:#FAFAF8; color:#2C2C2A; line-height:1.6; }
.wrap { max-width:1180px; margin:0 auto; }
h1 { font-size:22px; font-weight:500; margin:0 0 4px; }
.sub { color:#888780; font-size:13px; margin-bottom:20px; }
h2 { font-size:15px; font-weight:500; margin:30px 0 12px; }
.cards { display:flex; gap:12px; margin-bottom:24px; flex-wrap:wrap; }
.card { flex:1; min-width:140px; background:#fff; border:1px solid #E8E6DF;
        border-radius:10px; padding:14px 16px; }
.card .num { font-size:26px; font-weight:500; color:#185FA5; }
.card .lbl { font-size:12px; color:#888780; }
.charts { display:grid; grid-template-columns:1fr 1fr; gap:14px; }
.chart { background:#fff; border:1px solid #E8E6DF; border-radius:10px; padding:16px 18px; }
.chart.wide { grid-column:span 2; }
.chart h3 { font-size:13px; font-weight:500; margin:0 0 2px; }
.chart .cap { font-size:11px; color:#888780; margin-bottom:10px; }
.chart svg { width:100%; height:auto; display:block; }
.legend { display:flex; gap:14px; flex-wrap:wrap; font-size:11px; color:#5F5E5A; margin-top:8px; }
.legend i { display:inline-block; width:10px; height:10px; border-radius:2px; margin-right:4px;
            vertical-align:middle; }
.scroll { max-height:520px; overflow:auto; border-radius:10px; border:1px solid #E8E6DF; }
table { width:100%; border-collapse:collapse; background:#fff; font-size:13px; }
th { text-align:left; font-weight:500; background:#F4F3EE; padding:9px 12px;
     border-bottom:1px solid #E8E6DF; color:#5F5E5A; font-size:12px; position:sticky; top:0; z-index:1; }
td { padding:9px 12px; border-bottom:1px solid #F0EFE9; vertical-align:top; }
tr:last-child td { border-bottom:none; }
tr:hover td { background:#FCFCFA; }
.multi { background:#FCEBEB !important; }
.multi td:first-child { border-left:2px solid #A32D2D; }
.tag { display:inline-block; padding:1px 7px; border-radius:4px; font-size:11px; }
.tag.red { background:#FCEBEB; color:#A32D2D; }
.tag.gray { background:#F1EFE8; color:#888780; }
.tag.blue { background:#E6F1FB; color:#185FA5; }
a { color:#185FA5; text-decoration:none; }
a:hover { text-decoration:underline; }
.cve { font-family:Consolas,Monaco,monospace; font-size:12px; }
.site { font-weight:500; }
.empty { color:#B4B2A9; font-size:12px; }
.hint { color:#888780; font-size:12px; margin:6px 0 0; }
.tools { display:flex; gap:12px; align-items:center; margin:10px 0 12px; font-size:13px; }
.tools input[type=text] { padding:7px 10px; border:1px solid #E8E6DF; border-radius:6px;
       font-size:13px; width:240px; background:#fff; }
.note { margin-top:26px; padding:14px 16px; background:#F4F3EE; border-radius:8px;
        font-size:12px; color:#5F5E5A; line-height:1.7; }
.note b { font-weight:500; color:#2C2C2A; }
"""


COLORS = {"kev": "#A32D2D", "epss": "#185FA5", "cvss": "#BA7517", "site": "#534AB7"}


def hbar(items, max_val, width=440, row_h=26, fmt=None):
    """横向条形图：items = [(label, value, parts)]，parts 可选四维堆叠。"""
    label_w = 150
    bar_max = width - label_w - 60
    h = len(items) * row_h + 8
    out = ['<svg viewBox="0 0 %d %d" xmlns="http://www.w3.org/2000/svg">' % (width, h)]
    for i, item in enumerate(items):
        label, val = item[0], item[1]
        parts = item[2] if len(item) > 2 else None
        y = i * row_h + 4
        out.append('<text x="0" y="%d" font-size="11" fill="#5F5E5A" font-family="Consolas,monospace">%s</text>'
                   % (y + 12, esc(label)[:24]))
        x = label_w
        if parts:
            for key, v in parts:
                w = bar_max * (v / max_val) if max_val else 0
                if w > 0:
                    out.append('<rect x="%.1f" y="%d" width="%.1f" height="14" fill="%s"/>'
                               % (x, y + 1, w, COLORS.get(key, "#888")))
                x += w
        else:
            w = bar_max * (val / max_val) if max_val else 0
            out.append('<rect x="%d" y="%d" width="%.1f" height="14" fill="#185FA5" opacity="0.85"/>'
                       % (label_w, y + 1, w))
        txt = fmt(val) if fmt else str(val)
        out.append('<text x="%.1f" y="%d" font-size="11" fill="#2C2C2A">%s</text>'
                   % (x + 5, y + 12, esc(txt)))
    out.append('</svg>')
    return "".join(out)


def vbar(items, width=440, height=170, color="#185FA5"):
    """纵向柱状图：items = [(label, value)]。"""
    n = len(items)
    if not n:
        return ""
    max_val = max(v for _, v in items) or 1
    slot = width / n
    bar_w = min(slot * 0.6, 56)
    base = height - 26
    out = ['<svg viewBox="0 0 %d %d" xmlns="http://www.w3.org/2000/svg">' % (width, height)]
    out.append('<line x1="0" y1="%d" x2="%d" y2="%d" stroke="#D6D2C7" stroke-width="1"/>' % (base, width, base))
    for i, (label, val) in enumerate(items):
        x = i * slot + (slot - bar_w) / 2
        bh = (base - 12) * val / max_val
        out.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="%s" opacity="0.85" rx="2"/>'
                   % (x, base - bh, bar_w, bh, color))
        out.append('<text x="%.1f" y="%.1f" font-size="11" fill="#2C2C2A" text-anchor="middle">%d</text>'
                   % (x + bar_w / 2, base - bh - 4, val))
        out.append('<text x="%.1f" y="%d" font-size="11" fill="#5F5E5A" text-anchor="middle">%s</text>'
                   % (x + bar_w / 2, height - 6, esc(label)))
    out.append('</svg>')
    return "".join(out)


def combo_chart(rows, width=1040, height=260):
    """世界表组合图：柱=NVD月度CVE数，折线=KEV月度新增在野利用。"""
    valid = [r for r in rows if r.get("nvd_count") is not None]
    if not valid:
        return ""
    max_nvd = max(r["nvd_count"] for r in valid) or 1
    max_kev = max(r["kev_new"] for r in valid) or 1
    n = len(rows)
    slot = width / n
    bar_w = slot * 0.55
    base = height - 34
    top = 16
    out = ['<svg viewBox="0 0 %d %d" xmlns="http://www.w3.org/2000/svg">' % (width, height)]
    out.append('<line x1="0" y1="%d" x2="%d" y2="%d" stroke="#D6D2C7" stroke-width="1"/>' % (base, width, base))
    pts = []
    for i, r in enumerate(rows):
        x = i * slot + (slot - bar_w) / 2
        if r.get("nvd_count") is not None:
            bh = (base - top) * r["nvd_count"] / max_nvd
            op = "0.45" if r.get("partial") else "0.85"
            out.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="#185FA5" opacity="%s" rx="1"/>'
                       % (x, base - bh, bar_w, bh, op))
        ky = base - (base - top) * r["kev_new"] / max_kev * 0.8
        pts.append((x + bar_w / 2, ky))
        if i % 3 == 0 or i == n - 1:
            out.append('<text x="%.1f" y="%d" font-size="10" fill="#888780" text-anchor="middle">%s</text>'
                       % (x + bar_w / 2, height - 16, r["month"][2:]))
    # KEV 折线
    path = " ".join(("M" if i == 0 else "L") + "%.1f,%.1f" % p for i, p in enumerate(pts))
    out.append('<path d="%s" fill="none" stroke="#A32D2D" stroke-width="2"/>' % path)
    for x, y in pts:
        out.append('<circle cx="%.1f" cy="%.1f" r="2.5" fill="#A32D2D"/>' % (x, y))
    out.append('</svg>')
    return "".join(out)


def main():
    from crypto_util import load_enriched, load_advisories
    adv = load_advisories()
    rel = load(os.path.join(CLEAN, "advisory_cve.csv"))
    enriched = load_enriched()

    sites = sorted(set(r["site"] for r in adv))
    cve_map = defaultdict(dict)
    for r in rel:
        cve_map[r["cve_id"]].setdefault(r["site"], r["advisory_id"])

    fetched_at = ""
    if os.path.isdir(RAW):
        idx_files = [os.path.join(RAW, k, "list.json") for k in os.listdir(RAW)
                     if os.path.exists(os.path.join(RAW, k, "list.json"))]
        if idx_files:
            newest = max(idx_files, key=os.path.getmtime)
            fetched_at = time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(newest)))

    multi = sum(1 for v in cve_map.values() if len(v) >= 2)
    h = ['<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">',
         '<title>安全运维 · 漏洞处置优先级研判报告</title><style>', CSS, '</style></head><body><div class="wrap">']
    h.append('<h1>安全运维 · 漏洞处置优先级研判报告</h1>')
    h.append('<div class="sub">采集时间 %s ｜ 数据源 %d 个站点 ｜ '
             '面向安全运维：用四维危险分排定漏洞处置优先级（报纸版见 newspaper.html）</div>'
             % (fetched_at, len(sites)))

    h.append('<div class="cards">')
    cards = [(len(sites), "通告站点"), (len(adv), "公告数"), (len(cve_map), "涉及 CVE"), (multi, "多站通告")]
    if enriched:
        cards += [(enriched["counts"]["kev_hits"], "KEV 在野利用"),
                  (enriched["counts"]["with_cvss"], "有 CVSS 评分")]
    for num, lbl in cards:
        h.append('<div class="card"><div class="num">%d</div><div class="lbl">%s</div></div>' % (num, lbl))
    h.append('</div>')

    # ---------- 统计图表 ----------
    h.append('<h2>数据概览</h2><div class="charts">')

    # 图1：各站点公告数
    site_counts = sorted(((s, sum(1 for r in adv if r["site"] == s)) for s in sites),
                         key=lambda x: -x[1])
    h.append('<div class="chart"><h3>各站点公告数</h3><div class="cap">数据采集覆盖广度</div>')
    h.append(hbar([(s, c) for s, c in site_counts], max(c for _, c in site_counts)))
    h.append('</div>')

    # 图2：多站通告分布
    dist = defaultdict(int)
    for v in cve_map.values():
        dist[min(len(v), 4)] += 1
    h.append('<div class="chart"><h3>多站通告分布</h3>'
             '<div class="cap">被 1 / 2 / 3 / 4+ 家同时通告的 CVE 数</div>')
    h.append(vbar([(("%d家" % k) if k < 4 else "4+家", dist[k]) for k in range(1, 5)], color="#A32D2D"))
    h.append('</div>')

    if enriched:
        cves = enriched["cves"]

        # 图3：危险分 TOP 15，四维堆叠
        top = cves[:15]
        items = []
        for r in top:
            s = r["score"]
            parts = [("kev", s["kev"]), ("epss", s["epss"]), ("cvss", s["cvss"]), ("site", s["site"])]
            items.append((r["cve_id"], s["total"], parts))
        h.append('<div class="chart wide"><h3>危险分 TOP 15（四维堆叠）</h3>'
                 '<div class="cap">KEV 在野利用 30 + EPSS 25 + CVSS 25 + 多家提及 20</div>')
        h.append(hbar(items, 100, width=1000, row_h=24, fmt=lambda v: "%.1f" % v))
        h.append('<div class="legend">'
                 '<span><i style="background:%s"></i>KEV 在野利用</span>'
                 '<span><i style="background:%s"></i>EPSS 百分位</span>'
                 '<span><i style="background:%s"></i>CVSS 严重度</span>'
                 '<span><i style="background:%s"></i>多家提及</span></div>'
                 % (COLORS["kev"], COLORS["epss"], COLORS["cvss"], COLORS["site"]))
        h.append('</div>')

        # 图4：四维平均分构成
        dims = ["kev", "epss", "cvss", "site"]
        labels = {"kev": "KEV", "epss": "EPSS", "cvss": "CVSS", "site": "多家提及"}
        avgs = [(labels[d], sum(r["score"][d] for r in cves) / len(cves)) for d in dims]
        h.append('<div class="chart"><h3>四维平均得分</h3>'
                 '<div class="cap">全部 %d 个 CVE 的平均贡献（满分见标签）</div>' % len(cves))
        h.append(hbar([(lbl, v) for lbl, v in avgs], 30, fmt=lambda v: "%.1f" % v))
        h.append('</div>')

        # 图5：EPSS 百分位分布直方图
        bins = [0] * 5
        for r in cves:
            p = r.get("epss_percentile") or 0
            bins[min(int(p * 5), 4)] += 1
        h.append('<div class="chart"><h3>EPSS 百分位分布</h3>'
                 '<div class="cap">越高越可能在未来 30 天被利用</div>')
        h.append(vbar([("0-20%", bins[0]), ("20-40%", bins[1]), ("40-60%", bins[2]),
                       ("60-80%", bins[3]), ("80-100%", bins[4])], color="#185FA5"))
        h.append('</div>')
    h.append('</div>')

    # ---------- 世界表：月度 CVE 时间轴 ----------
    timeline_path = os.path.join(CLEAN, "cve_timeline.json")
    if os.path.exists(timeline_path):
        tl = json.load(open(timeline_path, encoding="utf-8"))
        h.append('<h2>世界表 · 月度 CVE 披露与在野利用趋势</h2>')
        h.append('<div class="chart wide">')
        h.append('<h3>近 %d 个月全球 CVE 披露量 vs 已在野利用新增</h3>'
                 '<div class="cap">蓝柱 = 当月 NVD 新增 CVE 数（全球全量）；'
                 '红线 = 当月 CISA KEV 新增已确认在野利用漏洞数（右轴缩放）。'
                 '当月未过完，柱体半透明表示数据不完整。</div>'
                 % len(tl["rows"]))
        h.append(combo_chart(tl["rows"]))
        h.append('<div class="legend">'
                 '<span><i style="background:#185FA5"></i>NVD 当月新增 CVE</span>'
                 '<span><i style="background:#A32D2D"></i>KEV 新增在野利用</span></div>')

        # 趋势观察（基于真实数字，不编造因果）
        if tl.get("observations"):
            h.append('<div style="margin-top:14px;border-top:1px solid #E8E6DF;padding-top:10px">'
                     '<div style="font-size:12px;font-weight:500;margin-bottom:6px">趋势观察</div>')
            for o in tl["observations"]:
                cls = {"surge": "#A32D2D", "peak": "#A32D2D",
                       "trough": "#5F5E5A", "fall": "#5F5E5A"}.get(o["type"], "#5F5E5A")
                h.append('<div style="font-size:12px;color:%s;margin:4px 0">'
                         '<b>%s</b> %s</div>'
                         % (cls, esc(o["month"] or "全期"), esc(o["text"])))
            h.append('</div>')

        # 月度明细表
        h.append('<div class="scroll" style="margin-top:12px;max-height:280px">'
                 '<table><tr><th>月份</th><th>NVD 新增 CVE</th><th>KEV 新增在野利用</th>'
                 '<th>环比</th></tr>')
        rows = tl["rows"]
        for i, r in enumerate(rows):
            v = r.get("nvd_count")
            if v is None:
                chg = "—"
            elif i == 0 or rows[i - 1].get("nvd_count") in (None, 0):
                chg = "—"
            else:
                prev = rows[i - 1]["nvd_count"]
                d = (v / prev - 1) * 100
                chg = '<span class="tag %s">%+.0f%%</span>' % (
                    "red" if d > 0 else "gray", d)
            mark = " （当月未完）" if r.get("partial") else ""
            h.append('<tr><td class="cve">%s%s</td><td>%s</td><td>%d</td><td>%s</td></tr>'
                     % (esc(r["month"]), mark, v if v is not None else "—", r["kev_new"], chg))
        h.append('</table></div>')
        h.append('<p class="hint">%s</p>' % esc(tl.get("note", "")))
        h.append('</div>')

    # 公告清单
    h.append('<h2>公告清单</h2>')
    h.append('<div class="scroll"><table><tr>'
             '<th style="width:130px">通告方</th><th style="width:190px">公告编号</th>'
             '<th>包名</th><th style="width:110px">发布日期</th><th style="width:80px">CVE 数</th></tr>')
    for r in sorted(adv, key=lambda x: (x["site"], -int(x["cve_count"] or 0))):
        name = '<a href="%s" target="_blank">%s</a>' % (esc(r["url"] or "#"), esc(r["advisory_id"]))
        h.append('<tr><td class="site">%s</td><td class="cve">%s</td><td>%s</td>'
                 '<td>%s</td><td>%s</td></tr>'
                 % (esc(r["site"]), name, esc(r["package"]), esc(r["published"]), esc(r["cve_count"])))
    h.append('</table></div>')
    h.append('<p class="hint">共 %d 条公告</p>' % len(adv))

    # CVE × 站点矩阵：有危险分时按危险分从高到低排，直接对应运维处置顺序
    h.append('<h2>CVE × 通告方</h2>')
    if enriched:
        h.append('<p class="hint">按危险分从高到低排序：越靠前越应优先处置；'
                 '红色标签为危险分 ≥ 60 的高优先级条目。</p>')
    h.append('<div class="tools"><input type="text" id="q" placeholder="搜索 CVE 编号 / 公告号">'
             '<label><input type="checkbox" id="onlyMulti"> 只看多站通告</label>'
             '<span class="hint" id="shown"></span></div>')
    h.append('<div class="scroll"><table id="mtx"><tr><th style="width:190px">CVE 编号</th>')
    for s in sites:
        h.append('<th>%s</th>' % esc(s))
    if enriched:
        h.append('<th style="width:80px">危险分</th>')
    h.append('<th style="width:90px">通告站点数</th></tr>')

    score_map = {r["cve_id"]: r["score"]["total"] for r in enriched["cves"]} if enriched else {}
    if enriched:
        ordered = sorted(cve_map, key=lambda c: (-(score_map.get(c) or 0), -len(cve_map[c]), c))
    else:
        ordered = sorted(cve_map, key=lambda c: (-len(cve_map[c]), c))
    for cve in ordered:
        by_site = cve_map[cve]
        n = len(by_site)
        h.append('<tr%s data-multi="%d" data-cve="%s">'
                 % (' class="multi"' if n >= 2 else '', n, esc(cve)))
        h.append('<td class="cve">%s</td>' % esc(cve))
        for s in sites:
            if s in by_site:
                h.append('<td><span class="tag blue">%s</span></td>' % esc(by_site[s]))
            else:
                h.append('<td><span class="empty">—</span></td>')
        if enriched:
            sc = score_map.get(cve)
            h.append('<td>%s</td>' % ('<span class="tag red">%.1f</span>' % sc if sc and sc >= 60 else
                                      ('<span class="tag gray">%.1f</span>' % sc if sc else '<span class="empty">—</span>')))
        mark = ('<span class="tag red">%d 家</span>' % n) if n >= 2 else \
               ('<span class="tag gray">%d 家</span>' % n)
        h.append('<td>%s</td></tr>' % mark)
    h.append('</table></div>')

    h.append('<div class="note"><b>运维怎么看这份报告：</b>先用危险分从高到低排定处置优先级，'
             '再结合“危险分 TOP 15”“CVE × 通告方”里的在野利用、EPSS 与多站通告信号决定先修哪一个；'
             '<a href="newspaper.html">newspaper.html</a> 是配套的互动报纸版，可拖拽 CVE 卡片排版并出版。<br><br>'
             '<b>危险分口径：</b>KEV 在野利用 30 + EPSS 百分位 25 + CVSS 25 + 多家提及 20，'
             '四维线性相加不混乘。KEV 是事实信号，EPSS 是预测，两者独立呈现。<br><br>'
             '<b>数据源：</b>EPSS 来自 FIRST，KEV 来自 CISA，CVSS 来自 NVD / Red Hat，'
             '公告来自 8 个安全公告站点。研判中文由 LLM 基于 NVD 原文改写，未编造复现步骤。</div>')

    h.append("""
<script>
var q=document.getElementById('q'), only=document.getElementById('onlyMulti');
var rows=[].slice.call(document.querySelectorAll('#mtx tr[data-multi]'));
var shown=document.getElementById('shown');
function apply(){
  var kw=q.value.trim().toLowerCase(), n=0;
  rows.forEach(function(r){
    var ok=(!only.checked||r.dataset.multi>=2) &&
           (!kw||r.dataset.cve.toLowerCase().indexOf(kw)>=0||r.textContent.toLowerCase().indexOf(kw)>=0);
    r.style.display=ok?'':'none'; if(ok)n++;
  });
  shown.textContent='显示 '+n+' / '+rows.length+' 条';
}
q.addEventListener('input',apply); only.addEventListener('change',apply); apply();
</script>
""")
    h.append('</div></body></html>')

    out = os.path.join(ROOT, "report.html")
    open(out, "w", encoding="utf-8").write("\n".join(h))
    print("页面 -> report.html（%d 站点 / %d 公告 / %d CVE / %d 多站 / 富化:%s）"
          % (len(sites), len(adv), len(cve_map), multi, bool(enriched)))


if __name__ == "__main__":
    main()
