# -*- coding: utf-8 -*-
"""common.py —— 跨脚本共享工具（消除重复实现）

提供：HTML 转义、带重试的 JSON 请求、共享 SSL 上下文、CSV 读取、项目路径。
各脚本统一 import，不再各自复制一份。
"""

import csv
import json
import os
import ssl
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "data", "raw")
CLEAN = os.path.join(ROOT, "data", "clean")

UA = "LargemodelQ-course-project/1.0 (security advisory aggregation)"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def esc(s):
    """HTML 文本转义。"""
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def get_json(url, headers=None, tries=3, timeout=30, delay=2, verbose=False):
    """带重试的 JSON GET。headers 缺省带 UA。"""
    hdr = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        hdr.update(headers)
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers=hdr)
            with urllib.request.urlopen(req, timeout=timeout, context=CTX) as resp:
                return json.loads(resp.read().decode("utf-8", "ignore"))
        except Exception as e:
            last = e
            if verbose:
                print("        ! 请求失败，重试 %d: %s" % (i + 1, str(e)[:60]))
            if i < tries - 1:
                time.sleep(delay)
    raise last


def read_csv(path):
    """读 CSV，自动处理 BOM。"""
    with open(path, encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))
