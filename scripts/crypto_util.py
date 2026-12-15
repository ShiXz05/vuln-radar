# -*- coding: utf-8 -*-
"""crypto_util.py —— 加密工具（基于 cryptography.fernet，AES-128-CBC + HMAC-SHA256）

依赖：cryptography（见项目根目录 requirements.txt）
任何装有该依赖的 Python 3 解释器均可运行，无路径硬编码。

密钥管理：
    data/secret.key   Fernet 密钥（base64，32 字节），与数据分离
    data/secure/      加密后的数据文件
    两者都不要提交到版本库。

用法：
    from crypto_util import load_key, encrypt_text, decrypt_text, encrypt_json, decrypt_json
"""

import json
import os

from cryptography.fernet import Fernet, InvalidToken

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
KEYFILE = os.path.join(DATA, "secret.key")
SECURE = os.path.join(DATA, "secure")


def gen_key(path=KEYFILE):
    """生成密钥并写入文件（hex 文本），已存在则直接返回。"""
    if os.path.exists(path):
        return load_key(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    key = Fernet.generate_key()
    with open(path, "w", encoding="ascii") as f:
        f.write(key.decode("ascii"))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def load_key(path=KEYFILE):
    if not os.path.exists(path):
        raise FileNotFoundError(
            "密钥不存在，请先运行：python scripts/04_secure.py --init")
    with open(path, encoding="ascii") as f:
        key = f.read().strip().encode("ascii")
    # 校验密钥格式（Fernet 会校验，这里提前给出清晰报错）
    Fernet(key)
    return key


def encrypt_text(key, text):
    """加密字符串，返回 base64 密文字符串。"""
    return Fernet(key).encrypt(text.encode("utf-8")).decode("ascii")


def decrypt_text(key, blob):
    """解密字符串；密钥错误或数据被篡改时抛 ValueError。"""
    try:
        return Fernet(key).decrypt(blob.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError) as e:
        raise ValueError("解密失败：密钥错误或数据被篡改") from e


def encrypt_json(key, obj, pretty=False):
    text = json.dumps(obj, ensure_ascii=False,
                      indent=1 if pretty else None,
                      separators=None if pretty else (",", ":"))
    return encrypt_text(key, text)


def decrypt_json(key, blob):
    return json.loads(decrypt_text(key, blob))


# ---- 统一数据读取：优先密文，自动降级明文 ----
CLEAN = os.path.join(DATA, "clean")


def _restored_cves(obj):
    """把加密版本里被加密的字段还原成明文值。"""
    from copy import deepcopy
    out = deepcopy(obj)
    key = load_key()
    for r in out.get("cves", []):
        if "desc_enc" in r:
            r["desc"] = decrypt_text(key, r.pop("desc_enc"))
        if "llm_enc" in r:
            llm = decrypt_text(key, r.pop("llm_enc"))
            r["llm"] = json.loads(llm) if llm and llm != "null" else None
    return out


def load_enriched():
    """读 cve_enriched：优先 data/secure/ 密文，不存在则读明文。"""
    enc_path = os.path.join(SECURE, "cve_enriched.enc.json")
    if os.path.exists(enc_path):
        try:
            return _restored_cves(decrypt_json(load_key(), open(enc_path, encoding="ascii").read()))
        except Exception as e:
            print("  ! 密文读取失败（%s），回退明文" % str(e)[:50])
    path = os.path.join(CLEAN, "cve_enriched.json")
    return json.load(open(path, encoding="utf-8")) if os.path.exists(path) else None


def load_advisories():
    """读 advisories：优先密文还原，不存在则读明文 CSV。"""
    import csv
    enc_path = os.path.join(SECURE, "advisories.enc.json")
    if os.path.exists(enc_path):
        try:
            rows = decrypt_json(load_key(), open(enc_path, encoding="ascii").read())
            key = load_key()
            for r in rows:
                if "title_enc" in r:
                    r["title"] = decrypt_text(key, r.pop("title_enc"))
            return rows
        except Exception as e:
            print("  ! 密文读取失败（%s），回退明文" % str(e)[:50])
    path = os.path.join(CLEAN, "advisories.csv")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def load_llm_config():
    """读 LLM 配置：优先密文，回退 key.txt 明文。"""
    enc_path = os.path.join(SECURE, "llm_key.enc")
    if os.path.exists(enc_path):
        try:
            return decrypt_text(load_key(), open(enc_path, encoding="ascii").read())
        except Exception:
            pass
    if os.path.exists(os.path.join(ROOT, "key.txt")):
        return open(os.path.join(ROOT, "key.txt"), encoding="utf-8").read().strip().splitlines()[0].strip()
    return None
