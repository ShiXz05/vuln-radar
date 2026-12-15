# -*- coding: utf-8 -*-
"""02c_narrative.py —— 用 LLM 把 NVD 英文原文改写成中文研判（受约束，不创作）

读取项目根目录 key.txt，格式单行三字段：
    base_url,model_name,key

对 cve_enriched.json 里 TOP N 的 CVE，把英文 desc 改写成中文危害解读。
硬约束（写进 prompt）：
    1. 只能基于给定原文改写，不得引入原文没有的事实
    2. 不得编写复现步骤、PoC、攻击命令
    3. 原文为空则明确输出"公告未提供技术细节"
    4. 输出固定 JSON：{"summary":"...","impact":"...","audience":"..."}

结果写回 cve_enriched.json 的 llm 字段，并另存一份 data/clean/llm_cache.json 便于复用。
无 key.txt 或配置无效时，脚本安全退出，不影响后续报纸生成。

用法：python scripts/02c_narrative.py
"""

import json
import os
import sys
import time
import urllib.request

from common import CLEAN, CTX

CACHE = os.path.join(CLEAN, "llm_cache.json")
TOP_N = int(os.environ.get("LLM_TOP_N", "120"))

SYSTEM = (
    "你是安全公告编辑。把给定英文漏洞描述改写成简体中文，供报纸版面使用。\n"
    "严格规则：\n"
    "1. 只改写给定原文，不得引入原文没有的技术细节、数字、版本、影响。\n"
    "2. 禁止编写复现步骤、PoC、攻击命令、利用代码。\n"
    "3. 原文为空或为占位文本时，summary 输出“公告未提供技术细节”。\n"
    "4. 只输出 JSON，不要 Markdown、不要解释、不要多余文字。\n"
    "输出格式：{\"summary\":\"一句话危害，不超过50字\",\"impact\":\"影响与场景，不超过80字\","
    "\"audience\":\"需要关注的人群，不超过30字\"}"
)


def read_config():
    from crypto_util import load_llm_config
    line = load_llm_config()
    if not line:
        return None
    parts = [p.strip() for p in line.split(",")]
    if len(parts) != 3 or "your-" in line:
        return None
    return {"base_url": parts[0].rstrip("/"), "model": parts[1], "key": parts[2]}


def call_llm(cfg, desc, cve, cwe, cvss):
    """兼容 OpenAI Chat Completions 格式。"""
    user = ("CVE: %s\nCWE: %s\nCVSS: %s\n英文原文: %s"
            % (cve, cwe or "-", cvss or "-", desc or "[空]"))
    url = cfg["base_url"] + "/chat/completions"
    body = {
        "model": cfg["model"],
        "messages": [{"role": "system", "content": SYSTEM},
                     {"role": "user", "content": user}],
        "temperature": 0.2,
        "max_tokens": 300,
    }
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + cfg["key"]})
    with urllib.request.urlopen(req, timeout=60, context=CTX) as resp:
        out = json.loads(resp.read().decode("utf-8", "ignore"))
    text = out["choices"][0]["message"]["content"].strip()
    if text.startswith("```"):
        text = text.split("```")[1].lstrip("json").strip()
    # 有些模型会在 JSON 前后带解释文字，截取第一个 {...} 块
    start, end = text.find("{"), text.rfind("}")
    if start >= 0 and end > start:
        text = text[start:end + 1]
    result = json.loads(text)
    for k in ("summary", "impact", "audience"):
        if not isinstance(result.get(k), str):
            raise ValueError("字段 %s 缺失或非字符串" % k)
    return result


def main():
    cfg = read_config()
    if not cfg:
        print("key.txt 未配置或格式不对。请写成单行：base_url,model_name,key")
        print("示例见 key.example.txt（复制为 key.txt 后填入你自己的配置）")
        return

    from crypto_util import load_enriched
    data = load_enriched()
    if not data:
        print("没有富化数据，请先运行 02b_enrich.py")
        return
    path = os.path.join(CLEAN, "cve_enriched.json")
    cache = json.load(open(CACHE, encoding="utf-8")) if os.path.exists(CACHE) else {}

    targets = [r for r in data["cves"][:TOP_N] if r.get("desc")]
    print("配置 OK：%s / %s，改写 TOP %d 条（有描述 %d 条）"
          % (cfg["base_url"], cfg["model"], TOP_N, len(targets)))

    ok = 0
    for i, r in enumerate(targets, 1):
        cve = r["cve_id"]
        if cve in cache:
            r["llm"] = cache[cve]
            continue
        try:
            result = call_llm(cfg, r["desc"], cve, r.get("cwe", ""), r.get("cvss"))
            cache[cve] = result
            r["llm"] = result
            ok += 1
        except Exception as e:
            print("  ! %s 失败: %s" % (cve, str(e)[:80]))
        if i % 10 == 0:
            print("  已处理 %d/%d" % (i, len(targets)))
        time.sleep(0.4)

    with open(CACHE, "w", encoding="utf-8") as f:
        json.dump(cache, f, ensure_ascii=False, indent=1)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    # 密文存在则同步更新，保证两种数据形态一致
    import subprocess
    enc_path = os.path.join(os.path.dirname(CLEAN), "secure", "cve_enriched.enc.json")
    if os.path.exists(enc_path):
        subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "04_secure.py")], check=False, capture_output=True)
        print("  密文已同步更新")
    print("\nLLM 改写完成：新增 %d 条，缓存共 %d 条" % (ok, len(cache)))
    for r in data["cves"][:3]:
        if r.get("llm"):
            print("  %s -> %s" % (r["cve_id"], r["llm"].get("summary", "")[:50]))


if __name__ == "__main__":
    main()
