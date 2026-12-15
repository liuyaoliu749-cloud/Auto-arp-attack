#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Auto arp attack 运行环境自检。

检查 Python 版本、Python 依赖、Nmap、Wireshark/tshark/capinfos、Npcap、
管理员权限和 OUI 数据库。只做本机检查，不发起网络请求。
"""

from __future__ import annotations

import ctypes
import importlib.metadata
import importlib.util
import os
import platform
import shutil
import sys
from pathlib import Path

MIN_PYTHON = (3, 11)
REQUIRED = []
OPTIONAL = []
WARNINGS = []


def find_tool(name: str) -> str | None:
    """与 saomiao.py 的查找顺序保持一致，避免自检结果和主程序不一致。"""
    exe = name + (".exe" if os.name == "nt" else "")
    found = shutil.which(name) or shutil.which(exe)
    if found:
        return found
    dirs = []
    custom = os.environ.get("WIRESHARK_DIR", "").strip()
    if custom:
        dirs.append(custom)
    for env_name in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        base = os.environ.get(env_name)
        if base:
            dirs.append(os.path.join(base, "Wireshark"))
            dirs.append(os.path.join(base, "Programs", "Wireshark"))
    dirs += [
        r"C:\Program Files\Wireshark",
        r"C:\Program Files (x86)\Wireshark",
        r"C:\Program Files (x86)\Nmap",
        r"C:\Program Files\Nmap",
        "/usr/bin",
        "/usr/local/bin",
        "/opt/homebrew/bin",
    ]
    for folder in dirs:
        path = os.path.join(folder, exe)
        if os.path.isfile(path):
            return path
    return None


def is_admin() -> bool | None:
    if os.name != "nt":
        return None
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return None


def dist_version(dist_name: str) -> str:
    try:
        return importlib.metadata.version(dist_name)
    except Exception:
        return "已安装"


def record(bucket: list, status: str, name: str, detail: str):
    bucket.append((status, name, detail))
    print(f"[{status}] {name}: {detail}")


def main() -> int:
    print("=" * 72)
    print("Auto arp attack 环境自检")
    print("=" * 72)
    print(f"操作系统 : {platform.platform()}")
    print(f"Python   : {sys.version.split()[0]} ({sys.executable})")
    print(f"脚本目录 : {Path(__file__).resolve().parent}")
    print("-" * 72)

    # Python 版本
    if sys.version_info >= MIN_PYTHON:
        record(REQUIRED, "OK", "Python 3.11+", f"{sys.version.split()[0]}")
    else:
        record(REQUIRED, "FAIL", "Python 3.11+", f"当前 {sys.version.split()[0]}，需要升级 Python")

    # 必需 Python 包
    if importlib.util.find_spec("openpyxl"):
        record(REQUIRED, "OK", "openpyxl", dist_version("openpyxl"))
    else:
        record(REQUIRED, "FAIL", "openpyxl", "未安装；执行 python -m pip install -r requirements.txt")

    # 可选 Python 包
    if importlib.util.find_spec("paramiko"):
        record(OPTIONAL, "OK", "paramiko（可选）", dist_version("paramiko"))
    else:
        record(OPTIONAL, "WARN", "paramiko（可选）", "未安装；SSH 将回退到 nmap ssh-brute")

    if importlib.util.find_spec("nmap"):
        record(OPTIONAL, "OK", "python-nmap（可选）", dist_version("python-nmap"))
    else:
        record(OPTIONAL, "WARN", "python-nmap（可选）", "未安装；-e nmap 引擎不可用，默认 ARP 扫描不受影响")

    # Nmap
    nmap = find_tool("nmap")
    if nmap:
        record(REQUIRED, "OK", "Nmap", nmap)
    else:
        record(REQUIRED, "FAIL", "Nmap", "未找到；安装后重启终端，或加入 PATH 并检查 scripts 目录")

    # Wireshark 套件
    for tool, required in (("tshark", False), ("capinfos", False), ("wireshark", False)):
        path = find_tool(tool)
        label = f"{tool}（抓包辅助）"
        if path:
            record(OPTIONAL, "OK", label, path)
        else:
            record(OPTIONAL, "WARN", label, "未找到；相关抓包/分析功能跳过或报错，不影响 ARP 扫描")

    # Npcap
    npcap_candidates = [
        Path(r"C:\Windows\System32\Npcap\wpcap.dll"),
        Path(r"C:\Windows\System32\Npcap\Packet.dll"),
    ]
    npcap_found = any(p.is_file() for p in npcap_candidates)
    if os.name == "nt":
        if npcap_found:
            record(OPTIONAL, "OK", "Npcap", str(next(p for p in npcap_candidates if p.is_file()).parent))
        else:
            record(OPTIONAL, "WARN", "Npcap", "未检测到 Npcap 驱动文件；Wireshark/tshark 抓包可能失败")

    # 管理员权限
    admin = is_admin()
    if admin is None:
        record(OPTIONAL, "INFO", "管理员权限", "非 Windows 系统，跳过")
    elif admin:
        record(OPTIONAL, "OK", "管理员权限", "当前终端具有管理员权限")
    else:
        record(OPTIONAL, "WARN", "管理员权限", "当前为普通权限；抓包/Nmap 原始套接字建议使用管理员终端")

    # OUI 数据库
    base = Path(__file__).resolve().parent
    oui_candidates = [base / name for name in
                      ("oui.csv", "oui.txt", "manuf", "manuf.txt", "nmap-mac-prefixes")]
    oui_candidates += [
        Path(r"C:\Program Files (x86)\Nmap\nmap-mac-prefixes"),
        Path(r"C:\Program Files\Nmap\nmap-mac-prefixes"),
        Path(r"C:\Program Files\Wireshark\manuf"),
        Path(r"C:\Program Files (x86)\Wireshark\manuf"),
        Path("/usr/share/nmap/nmap-mac-prefixes"),
        Path("/usr/share/wireshark/manuf"),
    ]
    found_oui = next((p for p in oui_candidates if p.is_file()), None)
    if found_oui:
        record(OPTIONAL, "OK", "OUI 数据库", str(found_oui))
    else:
        record(OPTIONAL, "INFO", "OUI 数据库", "未找到外部 OUI 库，将使用内置精简表；可运行 --update-oui")

    # 汇总
    failed_required = [item for item in REQUIRED if item[0] == "FAIL"]
    warnings = [item for item in OPTIONAL if item[0] == "WARN"]
    passed_required = len(REQUIRED) - len(failed_required)
    print("-" * 72)
    print(f"必需项：{passed_required}/{len(REQUIRED)} 通过，{len(failed_required)} 项未通过")
    print(f"可选项提醒：{len(warnings)} 项")
    print("=" * 72)

    if failed_required:
        print("结论：必需环境尚未就绪，请先处理标记为 FAIL 的项目。")
        print("Python 依赖安装：python -m pip install -r requirements.txt")
        print("工具下载：")
        print("  Python   https://www.python.org/downloads/")
        print("  Nmap     https://nmap.org/download.html")
        print("  Wireshark https://www.wireshark.org/download.html")
        return 1

    print("结论：必需环境已就绪。")
    if warnings:
        print("提示：有可选功能提醒，扫描/攻击时可查看主程序输出并根据提示安装对应工具。")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] 用户中断")
        sys.exit(130)
