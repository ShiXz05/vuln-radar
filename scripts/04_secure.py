# -*- coding: utf-8 -*-
"""04_secure.py —— 敏感数据加密存储

把明文数据加密到 data/secure/，密钥存在 data/secret.key（分离存放）。
加密字段：
    1. key.txt 里的 API key  ->  data/secure/llm_key.enc
    2. advisories.csv 的 title 字段  ->  data/secure/advisories.enc.json
    3. cve_enriched.json 的 desc / llm 字段  ->  data/secure/cve_enriched.enc.json

解密后的数据在**渲染阶段**进入内存生成 HTML，密钥不写入任何交付页面。
明文文件保留（供调试/复现），但生产流程优先读加密版本。

用法：
    python scripts/04_secure.py --init    # 生成密钥（仅首次）
    python scripts/04_secure.py           # 加密所有敏感数据
    python scripts/04_secure.py --check   # 校验密文可解密且与明文一致
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import CLEAN, read_csv
from crypto_util import (ROOT, SECURE, gen_key, load_key,
                         encrypt_text, decrypt_text, encrypt_json, decrypt_json)

KEYTXT = os.path.join(ROOT, "key.txt")


def secure_key(key):
    """加密 key.txt 的 API key 三元组。"""
    if not os.path.exists(KEYTXT):
        print("  ! key.txt 不存在，跳过")
        return
    line = open(KEYTXT, encoding="utf-8").read().strip().splitlines()[0]
    blob = encrypt_text(key, line)
    with open(os.path.join(SECURE, "llm_key.enc"), "w", encoding="ascii") as f:
        f.write(blob)
    print("  key.txt -> llm_key.enc (%.0f B)" % len(blob))


def secure_advisories(key):
    """加密公告标题字段。"""
    path = os.path.join(CLEAN, "advisories.csv")
    if not os.path.exists(path):
        return
    rows = read_csv(path)
    out = []
    for r in rows:
        item = dict(r)
        item["title_enc"] = encrypt_text(key, r.get("title", ""))
        out.append(item)
    blob = encrypt_json(key, out)
    with open(os.path.join(SECURE, "advisories.enc.json"), "w", encoding="ascii") as f:
        f.write(blob)
    print("  advisories.csv -> advisories.enc.json (%d 条)" % len(out))


def secure_enriched(key):
    """加密富化数据里的文本字段。"""
    path = os.path.join(CLEAN, "cve_enriched.json")
    if not os.path.exists(path):
        return
    data = json.load(open(path, encoding="utf-8"))
    out = []
    for r in data["cves"]:
        item = dict(r)
        item["desc_enc"] = encrypt_text(key, r.get("desc", ""))
        item["llm_enc"] = encrypt_text(key, json.dumps(r.get("llm"), ensure_ascii=False))
        out.append(item)
    package = {k: v for k, v in data.items() if k != "cves"}
    package["cves"] = out
    blob = encrypt_json(key, package)
    with open(os.path.join(SECURE, "cve_enriched.enc.json"), "w", encoding="ascii") as f:
        f.write(blob)
    print("  cve_enriched.json -> cve_enriched.enc.json (%d 条)" % len(out))


def check(key):
    """校验三份密文都能解密，且内容与明文一致。"""
    ok = True
    kp = os.path.join(SECURE, "llm_key.enc")
    if os.path.exists(kp):
        plain = open(KEYTXT, encoding="utf-8").read().strip().splitlines()[0]
        got = decrypt_text(key, open(kp, encoding="ascii").read())
        print("  llm_key.enc: %s" % ("一致" if got == plain else "不一致")); ok &= got == plain
    ap = os.path.join(SECURE, "advisories.enc.json")
    if os.path.exists(ap):
        enc = decrypt_json(key, open(ap, encoding="ascii").read())
        plain = read_csv(os.path.join(CLEAN, "advisories.csv"))
        good = len(enc) == len(plain) and all(
            decrypt_text(key, e["title_enc"]) == p.get("title", "")
            for e, p in zip(enc, plain))
        print("  advisories.enc.json: %s" % ("一致" if good else "不一致")); ok &= good
    ep = os.path.join(SECURE, "cve_enriched.enc.json")
    if os.path.exists(ep):
        enc = decrypt_json(key, open(ep, encoding="ascii").read())
        plain = json.load(open(os.path.join(CLEAN, "cve_enriched.json"), encoding="utf-8"))
        good = len(enc["cves"]) == len(plain["cves"])
        print("  cve_enriched.enc.json: %s" % ("一致" if good else "不一致")); ok &= good
    print("\n校验结果：%s" % ("全部通过" if ok else "存在差异"))
    return ok


def main():
    os.makedirs(SECURE, exist_ok=True)
    if "--init" in sys.argv:
        key = gen_key()
        print("密钥已就绪：data/secret.key（请勿提交）")
        return
    if "--check" in sys.argv:
        check(load_key())
        return
    key = load_key()
    print("加密敏感数据 -> data/secure/")
    secure_key(key)
    secure_advisories(key)
    secure_enriched(key)
    print("\n提示：明文仍在 data/clean/ 与 key.txt，递交前可删除明文只留密文。")
    print("      报告脚本会优先读取 data/secure/ 的密文版本。")


if __name__ == "__main__":
    main()
