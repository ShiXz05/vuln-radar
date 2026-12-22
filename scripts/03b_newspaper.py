# -*- coding: utf-8 -*-
"""03b_newspaper.py —— 生成可拖拽排版的报纸式漏洞情报页面

在 02b_enrich.py 之后运行。读取 data/clean/cve_enriched.json，生成一个单文件 HTML：
    上部：固定模块报纸网格（报头 / 头条 / 要闻×2 / 专栏×3 / 深度解读）
    下部：按危险分横向排列的 CVE 卡带，可拖入上方任意格子
    出版：锁定版面 + 导出快照 HTML + 浏览器打印为 PDF

打开时按危险分自动预填，用户可直接拖拽替换。无第三方依赖。

用法：python scripts/03b_newspaper.py
"""

import json
import os
import time

from common import ROOT, esc

EMBED_N = 300  # 卡带里可拖拽的 CVE 数量

CSS = """
* { box-sizing:border-box; }
body { margin:0; padding:30px 22px 60px; background:#EFEDE7; color:#22201D;
       font-family:"Songti SC","SimSun",Georgia,serif; }
.paper { max-width:1240px; margin:0 auto; background:#FBFAF6; padding:30px 34px 34px;
         border:1px solid #C9C6BC; box-shadow:0 2px 10px rgba(0,0,0,.05); }
.masthead { border-bottom:3px double #22201D; padding-bottom:14px; margin-bottom:18px; }
.masthead .kicker { text-align:center; font-size:12px; letter-spacing:6px; color:#7A766C; }
.masthead h1 { text-align:center; font-size:42px; font-weight:500; margin:8px 0 4px; letter-spacing:12px; }
.masthead .meta { display:flex; justify-content:space-between; font-size:12px; color:#7A766C;
                  border-top:1px solid #C9C6BC; padding-top:8px; margin-top:8px; }
.stats { display:flex; gap:22px; justify-content:center; font-size:14px; color:#44413B; margin-top:8px; }
.stats b { font-weight:500; color:#A32D2D; }
.grid { display:grid; grid-template-columns:repeat(4,1fr);
        grid-auto-rows:auto; align-items:stretch; gap:14px; margin-bottom:18px; }
.cell { border:1px solid #D6D2C7; background:#FFF; padding:16px 18px;
        position:relative; transition:background .15s,border-color .15s; }
.cell.dragover { background:#F3F0E6; border-color:#A32D2D; border-style:dashed; }
.cell.lead { grid-column:span 2; border-top:4px solid #A32D2D; }
.cell.news { border-top:3px solid #185FA5; }
.cell.col-a { border-top:3px solid #993556; }
.cell.col-b { border-top:3px solid #534AB7; }
.cell.col-c { border-top:3px solid #854F0B; }
.cell.deep { border-top:3px solid #0F6E56; }
.cell .label { font-size:11.5px; letter-spacing:0.5px; color:#8B877C; border-bottom:1px solid #E6E2D8;
               padding-bottom:6px; margin-bottom:10px; display:flex; justify-content:space-between; gap:6px; }
.cell .label span:last-child { font-family:Consolas,monospace; font-size:11px; white-space:nowrap; }
.cell .empty-hint { color:#B4B0A5; font-size:14px; text-align:center; padding-top:48px; }
.rcve { font-family:Consolas,monospace; font-size:18px; color:#22201D; margin:0 0 6px; line-height:1.25; }
.lead .rcve { font-size:28px; color:#A32D2D; }
.rscore { display:inline-block; font:13px -apple-system,sans-serif; background:#F1EFE8;
          color:#44413B; padding:2px 9px; border-radius:4px; margin-left:8px; vertical-align:middle; }
.lead .rscore { background:#FCEBEB; color:#A32D2D; font-size:15px; }
.rtags { display:flex; flex-wrap:wrap; gap:6px; margin:6px 0 9px; }
.rtag { font:12px -apple-system,sans-serif; padding:2px 8px; border-radius:4px; }
.rtag.kev { background:#FCEBEB; color:#A32D2D; }
.rtag.epss { background:#E6F1FB; color:#185FA5; }
.rtag.cvss { background:#FAEEDA; color:#854F0B; }
.rtag.site { background:#EEEDFE; color:#534AB7; }
.rdesc { font-size:15px; line-height:1.75; color:#3A3731; margin:6px 0; }
.lead .rdesc { font-size:17px; line-height:1.8; }
.rverdict { font:15px/1.65 -apple-system,"Microsoft YaHei",sans-serif; color:#A32D2D;
            margin:7px 0; }
.rraw { font:12px/1.55 -apple-system,"Microsoft YaHei",sans-serif; color:#8B877C; margin:5px 0;
        word-break:break-all; }
.rsrc { font:12px -apple-system,sans-serif; color:#185FA5; margin-top:8px; }
.rsrc a { color:#185FA5; text-decoration:none; margin-right:8px; }
.rsrc a:hover { text-decoration:underline; }
.clear { position:absolute; top:8px; right:10px; font:14px -apple-system,sans-serif;
         color:#B4B0A5; cursor:pointer; display:none; }
.cell.filled:hover .clear { display:block; }
.clear:hover { color:#A32D2D; }
.desk { border-top:3px double #22201D; padding-top:16px; }
.desk h2 { font-size:20px; font-weight:500; margin:0 0 4px; }
.desk .hint { font:13px -apple-system,sans-serif; color:#8B877C; margin-bottom:12px; }
.strip { display:flex; gap:12px; overflow-x:auto; padding-bottom:12px; }
.tile { min-width:200px; max-width:200px; flex:0 0 200px; border:1px solid #D6D2C7;
        background:#FFF; padding:12px; cursor:grab; position:relative; }
.tile:hover { border-color:#A32D2D; }
.tile:active { cursor:grabbing; }
.tile.picked { border:2px solid #A32D2D; background:#FCF4F4; }
.tile .n { font:12px -apple-system,sans-serif; color:#8B877C; }
.tile .c { font-family:Consolas,monospace; font-size:16px; margin:5px 0; }
.tile .s { font:600 22px -apple-system,sans-serif; color:#A32D2D; }
.tile .d { font:12px -apple-system,sans-serif; color:#7A766C; margin-top:6px; }
.bar { display:flex; gap:12px; align-items:center; margin-top:18px;
       font:14px -apple-system,sans-serif; }
button { font:14px -apple-system,sans-serif; padding:9px 20px; border:1px solid #88847A;
         background:#FFF; color:#33302B; cursor:pointer; }
button:hover { background:#F4F2EA; }
button.primary { background:#A32D2D; color:#FFF; border-color:#A32D2D; }
button.primary:hover { background:#8A2424; }
.stamp { position:absolute; top:20px; right:40px; border:3px double #A32D2D; color:#A32D2D;
         font-size:26px; letter-spacing:6px; padding:8px 18px; transform:rotate(-8deg);
         display:none; opacity:.8; }
body.published .stamp { display:block; }
body.published .desk, body.published .editbar, body.published .issuebar, body.published .libbox { display:none; }
body.published .cell { border-style:solid; }
body.published .clear { display:none !important; }
.publishbar { display:none; gap:12px; margin-top:16px; font:14px -apple-system,sans-serif; }
body.published .publishbar { display:flex; }
.issuebar { display:flex; gap:10px; align-items:center; margin-top:14px;
            font:14px -apple-system,sans-serif; flex-wrap:wrap; }
.issuebar input { padding:7px 11px; border:1px solid #D6D2C7; font:14px -apple-system,sans-serif;
                  width:210px; background:#FFF; }
.libbox { margin-top:12px; padding:12px 14px; background:#F4F2EA; border:1px solid #E2DED3;
          font:13px -apple-system,sans-serif; }
.libbox .lbl { color:#7A766C; margin-right:8px; }
.note { font:13px/1.85 -apple-system,sans-serif; color:#7A766C; margin-top:20px;
        border-top:1px solid #D6D2C7; padding-top:12px; }
.note b { font-weight:500; color:#44413B; }
@media (max-width:900px) {
  body { padding:14px 10px 36px; }
  .paper { padding:18px 16px 20px; }
  .grid { grid-template-columns:repeat(2,1fr); }
  .masthead h1 { font-size:30px; letter-spacing:6px; }
}
@page { size:A4 portrait; margin:12mm 14mm; }
@media print {
  body { background:#FFF; padding:0; }
  .paper { border:none; box-shadow:none; padding:0; max-width:none; }
  .desk, .bar, .stamp, .issuebar, .libbox { display:none !important; }
  .publishbar { display:none !important; }
  .grid { gap:12px; }
  .cell { break-inside:avoid; }
  .note { margin-top:18px; }
}
"""

JS_TPL = r"""
const DATA = __DATA__;
const URLMAP = __URLMAP__;
const byId = {};
DATA.forEach(function(r){ byId[r.cve_id] = r; });

var SLOTS = {
  lead:'头条 · 危险分第一', news1:'要闻一', news2:'要闻二',
  colA:'专栏 A · 在野利用', colB:'专栏 B · 跨平台通告', colC:'专栏 C · 高危预警',
  deep:'深度解读 · 研判'
};
var filled = {};

function esc(s){ return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
function pct(p){ var v=(1-(p||0))*100; return v<0.1 && v>0 ? '<0.1' : Math.round(v*10)/10; }

function verdict(r){
  if(r.llm && r.llm.summary) return r.llm.summary;
  var out=[];
  if(r.kev) out.push('已确认在野利用');
  if((r.epss_percentile||0)>=0.9) out.push('未来30天被利用概率处于全库前'+pct(r.epss_percentile)+'%');
  if((r.cvss||0)>=9) out.push('CVSS '+r.cvss+' 严重');
  else if((r.cvss||0)>=7) out.push('CVSS '+r.cvss+' 高危');
  if(r.sites.length>=2) out.push('被'+r.sites.length+'家同时通告');
  if(!out.length) out.push('多源收录，暂无在野利用证据');
  return '研判：'+out.join('，')+'。';
}

function tags(r){
  var h='<div class="rtags">';
  if(r.kev) h+='<span class="rtag kev">KEV 在野利用</span>';
  if((r.epss_percentile||0)>=0.8) h+='<span class="rtag epss">EPSS 前'+pct(r.epss_percentile)+'%</span>';
  if(r.cvss) h+='<span class="rtag cvss">CVSS '+r.cvss+'</span>';
  if(r.sites.length>=2) h+='<span class="rtag site">'+r.sites.length+' 家通告</span>';
  return h+'</div>';
}

function sources(r){
  var h='<div class="rsrc">原文：';
  r.sites.forEach(function(s){
    var id=r.advisories[s]||'';
    var u=URLMAP[s+'|'+id];
    h+= u ? '<a href="'+esc(u)+'" target="_blank">'+esc(s)+'</a>' : '<span>'+esc(s)+'</span>';
  });
  h+='<a href="https://nvd.nist.gov/vuln/detail/'+esc(r.cve_id)+'" target="_blank">NVD</a></div>';
  return h;
}

function renderCard(r, slot){
  var compact = (slot==='colA'||slot==='colB'||slot==='colC');
  var h='<div class="rcve">'+esc(r.cve_id)+
        '<span class="rscore">危险 '+r.score.total+'</span></div>';
  h+=tags(r);
  h+='<div class="rverdict">'+esc(verdict(r))+'</div>';
  var desc = (r.llm && r.llm.impact) ? r.llm.impact : r.desc;
  if(desc) h+='<div class="rdesc">'+esc(desc)+'</div>';
  if(r.cpe && r.cpe.length && !compact) h+='<div class="rraw">影响：'+esc(r.cpe.slice(0,2).join(' / '))+'</div>';
  h+=sources(r);
  return h;
}

var LS_KEY='lq_newspaper_v2';       // 当前编辑中的版面（自动保存）
var LS_LIB='lq_newspaper_lib_v1';   // 多期档案库
var LAYOUT_SIG='7slot-300cve-v4';   // 版面结构签名，变了就重预填

function save(){
  try{ localStorage.setItem(LS_KEY, JSON.stringify({
    filled:filled, issue:document.getElementById('issue-name').value,
    sig:LAYOUT_SIG, savedAt:new Date().toISOString()
  })); }catch(e){}
}
function load(){
  try{
    var s=localStorage.getItem(LS_KEY);
    if(!s) return null;
    var o=JSON.parse(s);
    if(!o.filled) return null;
    if(o.sig!==LAYOUT_SIG) return null;  // 结构变了，丢弃旧版面
    return o;
  }catch(e){ return null; }
}

function fill(slot, cve, quiet){
  var r=byId[cve]; if(!r) return;
  filled[slot]=cve;
  var el=document.getElementById('slot-'+slot);
  el.classList.add('filled');
  el.innerHTML='<div class="clear" title="清空">×</div>'+
               '<div class="label"><span>'+SLOTS[slot]+'</span><span>'+r.cve_id+'</span></div>'+
               renderCard(r, slot);
  el.querySelector('.clear').onclick=function(e){ e.stopPropagation(); clear(slot); };
  if(!quiet) save();
}

function clear(slot, quiet){
  filled[slot]=null;
  var el=document.getElementById('slot-'+slot);
  el.classList.remove('filled');
  el.innerHTML='<div class="label"><span>'+SLOTS[slot]+'</span></div>'+
               '<div class="empty-hint">拖入 CVE 卡片填充</div>';
  if(!quiet) save();
}

function applyLayout(o){
  Object.keys(SLOTS).forEach(function(s){ clear(s, true); });
  var f=o.filled||{};
  Object.keys(f).forEach(function(s){ if(f[s] && byId[f[s]] && SLOTS[s]) fill(s, f[s], true); });
  if(o.issue) document.getElementById('issue-name').value=o.issue;
  save();
}

function renderLib(){
  var lib=[]; try{ lib=JSON.parse(localStorage.getItem(LS_LIB)||'[]'); }catch(e){}
  var box=document.getElementById('lib-list');
  box.innerHTML='';
  if(!lib.length){ box.innerHTML='<span style="color:#B4B0A5">暂无存档期号</span>'; return; }
  lib.forEach(function(item, idx){
    var s=document.createElement('span');
    s.style.cssText='display:inline-block;margin:2px 6px 2px 0;padding:3px 8px;border:1px solid #D6D2C7;background:#FFF;cursor:pointer;font:11px -apple-system,sans-serif';
    s.textContent=item.name+' ('+item.savedAt.slice(5,10)+')';
    s.title='点击载入这期';
    s.onclick=function(){ applyLayout(item.layout); };
    var del=document.createElement('span');
    del.textContent='×'; del.title='删除这期';
    del.style.cssText='color:#A32D2D;margin-left:5px';
    del.onclick=function(e){ e.stopPropagation();
      if(confirm('删除期号「'+item.name+'」？')){
        lib.splice(idx,1); localStorage.setItem(LS_LIB,JSON.stringify(lib)); renderLib();
      }
    };
    s.appendChild(del); box.appendChild(s);
  });
}

function saveIssue(){
  var name=document.getElementById('issue-name').value.trim()||('第'+(new Date().getMonth()+1)+'期');
  var lib=[]; try{ lib=JSON.parse(localStorage.getItem(LS_LIB)||'[]'); }catch(e){}
  lib=lib.filter(function(x){ return x.name!==name; });
  lib.unshift({name:name, savedAt:new Date().toISOString(), layout:{filled:JSON.parse(JSON.stringify(filled))}});
  localStorage.setItem(LS_LIB, JSON.stringify(lib.slice(0,20)));
  document.getElementById('issue-name').value=name;
  renderLib();
  alert('已存档：'+name+'（共 '+Math.min(lib.length,20)+' 期）');
}

function prefills(){
  var used={};
  function pick(r){ if(!r) return null; used[r.cve_id]=1; return r.cve_id; }
  function fresh(list){ return list.filter(function(r){return !used[r.cve_id];}); }
  var top=DATA.slice();
  function nextWhere(fn){ var r=fresh(top.filter(fn))[0]; return pick(r)||pick(fresh(top)[0]); }
  fill('lead', pick(top[0]));
  fill('news1', pick(fresh(top)[0]));
  fill('news2', pick(fresh(top)[0]));
  fill('colA', nextWhere(function(r){return r.kev;}));
  fill('colB', nextWhere(function(r){return r.sites.length>=2;}));
  fill('colC', nextWhere(function(r){return (r.cvss||0)>=7;}));
  fill('deep', pick(fresh(top)[0]));
}

function buildStrip(){
  var strip=document.getElementById('strip');
  DATA.slice(0,__EMBED_N__).forEach(function(r,i){
    var t=document.createElement('div');
    t.className='tile'; t.draggable=true;
    t.setAttribute('data-cve', r.cve_id);
    t.innerHTML='<div class="n">#'+(i+1)+'</div>'+
                '<div class="c">'+esc(r.cve_id)+'</div>'+
                '<div class="s">'+r.score.total+'</div>'+
                '<div class="d">'+r.sites.length+' 家'+(r.kev?' · KEV':'')+
                (r.cvss?' · '+r.cvss:'')+'</div>';
    strip.appendChild(t);
  });
  strip.addEventListener('dragstart', function(e){
    var t=e.target.closest('.tile'); if(!t) return;
    e.dataTransfer.setData('text/plain', t.getAttribute('data-cve'));
    e.dataTransfer.effectAllowed='copy';
  });
  strip.addEventListener('click', function(e){
    var t=e.target.closest('.tile'); if(!t) return;
    document.querySelectorAll('.tile.picked').forEach(function(n){n.classList.remove('picked');});
    t.classList.add('picked');
    window.__picked = t.getAttribute('data-cve');
    var hint=document.getElementById('pickhint');
    if(hint) hint.textContent='已选 '+window.__picked+'，点击上方任意格子即可放入';
  });
}

function bindCells(){
  Object.keys(SLOTS).forEach(function(slot){
    var el=document.getElementById('slot-'+slot);
    el.addEventListener('dragover', function(e){ e.preventDefault(); el.classList.add('dragover'); });
    el.addEventListener('dragleave', function(){ el.classList.remove('dragover'); });
    el.addEventListener('drop', function(e){
      e.preventDefault(); el.classList.remove('dragover');
      var cve=e.dataTransfer.getData('text/plain');
      if(byId[cve]) fill(slot, cve);
    });
    el.addEventListener('click', function(e){
      if(e.target.classList.contains('clear')) return;
      if(window.__picked && byId[window.__picked]){
        fill(slot, window.__picked);
        var t=document.querySelector('.tile[data-cve="'+window.__picked+'"]');
        if(t) t.classList.remove('picked');
        window.__picked=null;
        var hint=document.getElementById('pickhint');
        if(hint) hint.textContent='';
      }
    });
  });
}

function publish(){
  if(!filled.lead){ alert('请先拖入至少一条 CVE 到头条'); return; }
  save();
  document.body.classList.add('published');
  var d=new Date();
  document.getElementById('pubtime').textContent=
    d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0')+
    ' '+String(d.getHours()).padStart(2,'0')+':'+String(d.getMinutes()).padStart(2,'0');
}

function unpublish(){
  document.body.classList.remove('published');
  save();
}

function snapshot(){
  var clone=document.documentElement.cloneNode(true);
  clone.querySelectorAll('.desk,.bar,.publishbar,.clear,.issuebar,.libbox').forEach(function(n){n.remove();});
  clone.querySelector('body').classList.add('published');
  var html='<!DOCTYPE html>\n'+clone.outerHTML;
  var blob=new Blob([html],{type:'text/html;charset=utf-8'});
  var a=document.createElement('a');
  a.href=URL.createObjectURL(blob);
  a.download='漏洞情报日报-已出版.html';
  a.click();
  setTimeout(function(){URL.revokeObjectURL(a.href);},1000);
}

document.addEventListener('DOMContentLoaded', function(){
  buildStrip(); bindCells();
  var saved=load();
  if(saved){ applyLayout(saved); }
  else{ prefills(); }
  renderLib();
  document.getElementById('btn-pub').onclick=publish;
  document.getElementById('btn-unpub').onclick=unpublish;
  document.getElementById('btn-reset').onclick=function(){
    if(!confirm('清空当前版面？（已存档的期号不受影响）')) return;
    document.body.classList.remove('published');
    Object.keys(SLOTS).forEach(clear);
  };
  document.getElementById('btn-save-issue').onclick=saveIssue;
  document.getElementById('issue-name').addEventListener('change', save);
  document.getElementById('btn-snap').onclick=snapshot;
  document.getElementById('btn-print').onclick=function(){window.print();};
});
"""


def main():
    from crypto_util import load_enriched, load_advisories
    data = load_enriched()
    if not data:
        print("没有富化数据，请先运行 02b_enrich.py")
        return
    records = data["cves"]

    # 公告 URL 映射（密文优先，自动降级）
    urlmap = {r["site"] + "|" + r["advisory_id"]: r["url"]
              for r in load_advisories()}

    embed = records[:EMBED_N]
    slim = [{
        "cve_id": r["cve_id"], "score": r["score"], "sites": r["sites"],
        "advisories": r["advisories"], "kev": r["kev"], "cvss": r["cvss"],
        "epss_percentile": r["epss_percentile"], "desc": r["desc"], "cpe": r["cpe"],
        "llm": r.get("llm"),
    } for r in embed]

    # 只转义注入的 JSON（防止数据里的 </script> 提前闭合 script 标签），
    # 不能对整段 JS 做替换，否则会污染 esc() 等函数里的正则。
    data_json = json.dumps(slim, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    urlmap_json = json.dumps(urlmap, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    js = (JS_TPL.replace("__DATA__", data_json)
          .replace("__URLMAP__", urlmap_json)
          .replace("__EMBED_N__", str(len(slim))))

    c = data["counts"]
    w = data["weights"]
    site_count = len({k.split("|", 1)[0] for k in urlmap})
    h = ['<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">',
         '<title>漏洞情报日报 · 可拖拽排版</title><style>', CSS, '</style></head><body>',
         '<div class="stamp">已出版</div>',
         '<div class="paper">']
    h.append('<div class="masthead">'
             '<div class="kicker">MULTI-SOURCE SECURITY INTELLIGENCE</div>'
             '<h1>漏洞情报日报</h1>'
             '<div class="stats"><span>通告站点 <b>%d</b></span><span>收录 CVE <b>%d</b></span>'
             '<span>在野利用 <b>%d</b></span><span>多站通告 <b>%d</b></span></div>'
             '<div class="meta"><span>第 1 期 · 生成于 %s</span>'
             '<span>危险分 = KEV %d + EPSS %d + CVSS %d + 站点 %d</span></div>'
             '</div>' % (site_count, c["cves"], c["kev_hits"], c["multi_site"], data["generated"],
                         w["kev"], w["epss"], w["cvss"], w["site"]))

    h.append('<div class="grid">')
    cells = [("lead", "头条 · 危险分第一"), ("news1", "要闻一"), ("news2", "要闻二"),
             ("colA", "专栏 A · 在野利用"), ("colB", "专栏 B · 跨平台通告"),
             ("colC", "专栏 C · 高危预警"), ("deep", "深度解读 · 研判")]
    for key, label in cells:
        h.append('<div class="cell %s" id="slot-%s">'
                 '<div class="label"><span>%s</span></div>'
                 '<div class="empty-hint">拖入 CVE 卡片填充</div></div>'
                 % ({"lead": "lead", "news1": "news", "news2": "news",
                     "colA": "col-a", "colB": "col-b", "colC": "col-c", "deep": "deep"}[key],
                    key, esc(label)))
    h.append('</div>')

    h.append('<div class="desk"><h2>CVE 卡带 · 按危险分横向排列</h2>'
             '<div class="hint">拖动卡片到上方格子，或点选卡片再点格子；每格独立可替换。共 %d 条可选。'
             '<span id="pickhint" style="color:#A32D2D"></span></div>'
             '<div class="strip" id="strip"></div></div>' % len(slim))

    h.append('<div class="issuebar">'
             '<span>期号：</span><input id="issue-name" placeholder="如 第3期-在野利用专题">'
             '<button id="btn-save-issue">存档这期</button>'
             '<button id="btn-reset">清空当前版面</button>'
             '<span style="color:#8B877C">每次改动自动保存，刷新不丢</span></div>')
    h.append('<div class="libbox"><span class="lbl">期号库（点击载入 / × 删除）：</span>'
             '<span id="lib-list"></span></div>')
    h.append('<div class="bar editbar">'
             '<button class="primary" id="btn-pub">出版</button>'
             '<span style="color:#8B877C">出版后锁定排版，可导出快照或打印为 PDF；随时可返回编辑</span></div>')
    h.append('<div class="publishbar">'
             '<button id="btn-unpub">返回编辑</button>'
             '<button class="primary" id="btn-snap">导出已出版 HTML</button>'
             '<button id="btn-print">打印 / 存为 PDF</button>'
             '<span style="color:#8B877C">出版时间：<span id="pubtime"></span></span></div>')

    h.append('<div class="note">'
             '<b>口径说明：</b>危险分四个维度线性相加、不混乘——在野利用是已发生的事实，'
             'EPSS 是未来 30 天的预测，两者独立计分，避免把概率当严重度。'
             '研判文字优先取 LLM 基于 NVD 原文的中文改写，未配置 LLM 时用真实字段按模板生成，'
             '均不编造复现步骤。英文原文来自 NVD 或 Red Hat 公告，点原文链接可核对。'
             'EPSS 数据来自 FIRST，KEV 来自 CISA，CVSS 来自 NVD / Red Hat。</div>')
    h.append('</div><script>' + js + '</script></body></html>')

    out = os.path.join(ROOT, "newspaper.html")
    open(out, "w", encoding="utf-8").write("\n".join(h))
    print("页面 -> newspaper.html (%.1f KB, %d 条可拖拽 CVE)"
          % (os.path.getsize(out) / 1024, len(slim)))
    print("自动预填：头条/要闻×2/专栏×3/深度解读 共 7 格")


if __name__ == "__main__":
    main()
