# Auto arp attack — 内网 IP-MAC 扫描、设备识别与自动攻击验证

仓库地址：<https://github.com/liuyaoliu749-cloud/Auto-arp-attack>

项目名称为 **Auto arp attack**，主程序文件名保持为 `saomiao.py`，兼容之前的运行命令。`saomiao.py` 是一个 Windows 优先的内网资产测绘与安全验证脚本：它通过 ARP 发现同网段主机，识别厂商、品牌和设备类型，做多轮 MAC 变化初筛并生成 Excel 报告；扫描结束后可把带有已知攻击面的主机编号列出，按编号执行自动攻击验证，并用 Wireshark/tshark 抓包保存、解析攻击过程的流量证据。

仓库公开，任何人都可以查看、Fork、提交 Issue 和 Pull Request。许可证为 MIT。

> 扫描边界：本机能连接网络，不代表脚本能扫描该网络，也不代表已获得扫描许可。`auto` 模式默认只根据本机物理网卡的 IPv4 地址和掩码推算本地广播域网段；手动 `-s` 网段未完整落在本机二层广播域时默认停止，跨三层探测需要显式使用 `--allow-offlink`。ARP 本身只适用于本机二层网络；跨路由目标能否响应取决于路由、防火墙和网络策略。

> 项目定位：内网资产盘点 + 安全验证/研究。自动攻击部分用于验证目标是否暴露了未授权访问、默认弱口令、匿名访问或已知漏洞检测面，并不等同于完整的渗透利用框架。

## 目录

- [功能](#功能)
- [工作流程](#工作流程)
- [扫描范围与安全边界](#扫描范围与安全边界)
- [环境要求](#环境要求)
- [安装工具与官方下载地址](#安装工具与官方下载地址)
- [获取代码与安装依赖](#获取代码与安装依赖)
- [发布到自己的 GitHub 仓库](#发布到自己的-github-仓库)
- [快速开始](#快速开始)
- [自动攻击说明](#自动攻击说明)
- [配置说明](#配置说明)
- [命令行参数](#命令行参数)
- [Wireshark 抓包辅助](#wireshark-抓包辅助)
- [输出文件](#输出文件)
- [注意事项与限制](#注意事项与限制)
- [常见问题](#常见问题)
- [项目结构](#项目结构)
- [参与贡献](#参与贡献)
- [许可证](#许可证)

## 功能

### 扫描与识别

- **自动识别扫描范围**：解析 `ipconfig /all`，将本机物理网卡的 IPv4 广播域网段自动纳入扫描，默认跳过 VMware、VirtualBox、Hyper-V、VPN 等虚拟网卡。
- **范围校验与确认**：
  - 手动 `-s` 指定的网段必须完整落在本机 on-link 广播域内；不完全覆盖时默认停止，`--allow-offlink` 可以显式放行。
  - 交互终端扫描前显示边界提醒并要求输入 `yes`；`--yes` 用于确认已获授权后跳过交互确认；非交互终端需要 `--yes`。
  - 端口指纹限制主机并发和每主机端口并发，默认 8 台主机 × 4 个端口。
- **多引擎存活扫描**：
  - Windows 原生 `SendARP`（`iphlpapi.dll`），无需安装 Nmap 或 Npcap。
  - 系统 ARP 缓存 + ping 探测。
  - 可选 Nmap 存活扫描。
- **多轮采集**：记录 `IP → MAC → 在线轮次`，用于发现：
  - MAC 变化
  - 同一 MAC 对应多个 IP
  - 间歇在线
  - ARP 欺骗或地址冲突迹象
- **品牌与设备类型识别**：
  - 优先使用 IEEE 全量 OUI 库（`oui.csv`）。
  - 也支持 Nmap 的 `nmap-mac-prefixes` 和 Wireshark 的 `manuf`。
  - 通过端口指纹细化手机、Windows 电脑、打印机、摄像头、Unix 服务器等类型。
- **异常设备过滤**：通过“全端口应答”检测识别疑似代理、NAC、蜜罐或透明网关设备，避免把它们误判为可攻击靶机。
- **Excel 报告**：包含扫描汇总、品牌统计、MAC 明细、异常清单、扫描参数五张工作表。

### 自动攻击验证

扫描结果会生成“可攻击靶机”编号列表，选择编号后自动执行：

- 未授权访问验证：Redis、Memcached、Elasticsearch、Docker API、MongoDB、VNC、ADB
- 匿名访问验证：FTP、SMB 共享
- 默认口令/弱口令探测：SSH、Telnet、FTP、MySQL、MSSQL、PostgreSQL、WinRM
- 已知漏洞/默认账号脚本：SMB、RDP、HTTP(S)、MongoDB
- 每个端口对应独立的攻击处理函数，结果写入控制台和 `内网_自动攻击报告_*.txt`

### Wireshark 抓包辅助

- 自动定位 `tshark.exe`、`capinfos.exe`、`Wireshark.exe`。
- 根据目标 IP 所在网段自动匹配抓包网卡，也支持手动指定接口。
- 使用 BPF 过滤器仅捕获目标主机流量，生成 `.pcapng` 文件。
- 攻击结束后用 `tshark` 统计协议层级、TCP 会话、报文样本，并提取 HTTP Basic、HTTP Authorization、FTP 用户名/密码、Telnet 明文等线索。
- 交互终端下默认自动用 Wireshark 图形界面打开抓包文件。

## 工作流程

```text
┌──────────────────────────── 扫描链 ────────────────────────────┐
│ 读取 CONFIG / CLI 参数                                          │
│        │                                                        │
│        ▼                                                        │
│ 解析网卡与扫描目标（ipconfig /all、CIDR、排除项、本机 IP）       │
│        │                                                        │
│        ▼                                                        │
│ 多轮 ARP/nmap 存活扫描                                          │
│ history[ip][mac] = [轮次1, 轮次2, ...]                          │
│        │                                                        │
│        ▼                                                        │
│ 端口指纹 + 全端口应答检测                                       │
│        │                                                        │
│        ▼                                                        │
│ analyze()：品牌、设备类型、风险标记、异常判断                    │
│        │                                                        │
│        ├──────────────► 写入 Excel 结果                         │
│        │                                                        │
│        ▼                                                        │
│ 按开放端口和指纹挑选“可攻击靶机”并编号                          │
└────────────────────────────┬────────────────────────────────────┘
                             │ 选择编号
                             ▼
┌──────────────────────────── 攻击链 ────────────────────────────┐
│ 启动 Wireshark/tshark 抓包（可关闭）                             │
│        │                                                        │
│        ▼                                                        │
│ auto_attack()：遍历所选靶机的攻击面端口                          │
│ 内置 socket/HTTP 处理器 + Nmap NSE/brute 脚本                    │
│        │                                                        │
│        ▼                                                        │
│ 停止抓包，tshark/capinfos 解析协议、会话、凭据线索、报文样本     │
│        │                                                        │
│        ▼                                                        │
│ 写入攻击报告；交互终端下用 Wireshark 打开 pcapng                 │
└─────────────────────────────────────────────────────────────────┘
```

## 扫描范围与安全边界

### 本机联网不等于扫描范围或授权

- 脚本默认 `subnet: "auto"`，默认只从本机物理网卡的 IPv4 地址和掩码推算广播域网段，不发现互联网上的任意网络。
- “电脑能连上网络”和“脚本能扫描那个网络”是两件事；获得网络访问能力也不等于获得目标网络/设备的扫描授权。
- 脚本中的所有主动探测都只应作用于你确认有权测试的 IPv4 范围。

### 手动网段与跨三层目标

- 手动 `-s` 指定网段后，`check_onlink()` 会计算有多少地址落在本机可用网卡的广播域内；`--include-virtual` 会把虚拟网卡网段也纳入校验。
- 覆盖率小于 100% 时默认停止，并提示使用 `--allow-offlink`。这是默认行为变化：旧版本只打印提示后继续。
- 使用 `--allow-offlink` 后仍会打印警告，但允许继续扫描。跨路由目标是否响应取决于路由、防火墙和网络策略；ARP 只适用于本机二层网络，跨三层通常只能看到网关或代理的 ARP/MAC。
- 自动模式会跳过虚拟网卡；如需扫描虚拟网卡网段，显式加入 `--include-virtual`。

### 扫描前确认

- 交互终端：解析出目标列表后显示扫描边界提醒，输入 `yes` 才会开始；其他输入取消。
- 自动化/管道/计划任务：没有交互终端时，需要显式加 `--yes` 才会执行扫描；否则停止并提示。
- `CONFIG["confirm_scan"] = False` 可关闭该确认逻辑，仅建议在受控本地测试或明确自动化的环境使用。
- `confirm_scan` 不是权限校验装置；它只提醒操作者确认自身权限，真正的授权来自你的测试范围和组织流程。

### 端口指纹并发

- 端口指纹只连接 `FP_PORTS` 中的 TCP 端口，不进行全端口扫描。
- 默认 `fp_host_workers = 8`、`fp_port_workers = 4`，即最多约 8 台主机同时进行端口指纹、每台主机同时探测 4 个端口。
- 可用 `--fp-host-workers` 和 `--fp-port-workers` 调整；网络敏感环境可降到 `--fp-host-workers 2 --fp-port-workers 2`。
- 端口指纹在 ARP 扫描之后才执行，只针对发现的主机；关闭 `--no-fingerprint` 可完全跳过。

### 依赖与实现检查

- 当前源码顶部包含 `import socket`；默认 SendARP、TCP 端口指纹、FTP/ADB/Redis 探测和 Wireshark 抓包路径都会使用该模块。
- `tests/test_basic.py` 中加入了 `test_socket_import_present` 回归测试，防止后续修改遗漏该导入。

## 环境要求

### 推荐/完整功能环境

| 项目 | 要求 | 说明 |
|---|---|---|
| 操作系统 | Windows 10/11 64 位 | 完整功能、SendARP、端口指纹、自动攻击和 Wireshark 抓包以 Windows 为主 |
| Python | 3.11 或更高版本 | 当前开发和测试环境为 Python 3.13.17 |
| Python 包 | `openpyxl >= 3.1` | 写 Excel 报告，必需 |
| 可选 Python 包 | `paramiko`、`python-nmap` | `paramiko` 让 SSH 攻击能执行 `id` 验证；`python-nmap` 用于 `--engine nmap` |
| Nmap | 7.x 或更新版本 | SMB、RDP、HTTP、MongoDB 等多类攻击依赖 Nmap NSE 脚本；建议保持较新版本 |
| Wireshark | 4.x/5.x | 提供 `tshark`、`capinfos`、`wireshark`；当前测试环境为 TShark 5.0.0 |
| Npcap | Wireshark 安装时通常自带 | Wireshark/tshark 抓包所需；也可单独安装 |
| 权限 | 建议管理员终端 | ARP 扫描通常可用普通权限；Nmap 原始套接字、Npcap 抓包建议管理员权限；普通权限启动时脚本会弹窗询问是否以管理员身份重启 |
| 网络 | IPv4 物理网卡 | 脚本处理 IPv4；目标通常需要和本机在同一个二层广播域；跨三层目标需要 `--allow-offlink`，且结果受路由/防火墙/策略影响 |
| 磁盘 | 建议预留 1 GB 以上 | 抓包文件默认上限 512 MB，Excel、报告和 OUI 文件另行占用空间 |

### 最小可用环境

只使用基础 ARP 扫描、品牌识别和 Excel 输出时，需要：

- Windows 10/11
- Python 3.11+
- `pip install openpyxl`

Nmap 和 Wireshark 是自动攻击与抓包辅助功能的核心依赖。Nmap 的 brute/漏洞脚本、Wireshark 的 `tshark/capinfos` 如果缺失，对应功能会提示原因或自动回退到脚本内置处理器。

### 非 Windows 环境

脚本中的 `SendARP` 是 Windows 专属实现。Linux/macOS 上可回退到 `arp` 或 `nmap` 引擎，但以下功能不完整：

- 自动识别 Windows 网卡名称的逻辑按 `ipconfig /all` 编写
- Npcap/Wireshark 路径自动探测按 Windows 常见安装路径编写
- Windows 特有的抓包进程组控制与 `CTRL_BREAK_EVENT` 不适用

因此项目主要面向 Windows；其他系统作为实验性兼容目标。

## 安装工具与官方下载地址

建议只从官方站点或官方包管理器下载安装，避免使用第三方修改版。

| 工具 | 用途 | 官方下载/文档地址 |
|---|---|---|
| Python | 运行脚本 | <https://www.python.org/downloads/> |
| Git for Windows | 克隆仓库、提交贡献 | <https://git-scm.com/download/win> |
| Nmap | 端口/服务探测、NSE 漏洞脚本、弱口令爆破 | <https://nmap.org/download.html> |
| Nmap NSE 文档 | 查看脚本用法 | <https://nmap.org/nsedoc/> |
| Wireshark | 抓包、`tshark`、`capinfos`、图形分析 | <https://www.wireshark.org/download.html> |
| Npcap | Windows 抓包驱动（Wireshark 安装包通常已包含） | <https://npcap.com/#download> |
| GitHub CLI | 可选，用于一条命令创建并推送仓库 | <https://cli.github.com/> |
| IEEE OUI 数据库 | 厂商 MAC 前缀数据 | <https://standards-oui.ieee.org/oui/oui.csv> |
| openpyxl | 生成 Excel 报告 | <https://openpyxl.readthedocs.io/> |
| Paramiko | 可选，SSH 密码验证及命令执行 | <https://www.paramiko.org/> |
| python-nmap | 可选，Nmap 扫描引擎 | <https://pypi.org/project/python-nmap/> |

### Windows 安装要点

1. **Python**
   - 安装时勾选 `Add python.exe to PATH`。
   - 确认 PowerShell 中可用：

     ```powershell
     python --version
     python -m pip --version
     ```

2. **Git**
   - 默认选项安装即可。
   - 安装后检查：

     ```powershell
     git --version
     ```

3. **Nmap**
   - 运行官方安装包，默认安装路径通常是：
     - `C:\Program Files (x86)\Nmap\nmap.exe`
     - `C:\Program Files\Nmap\nmap.exe`
   - 脚本会自动查找这两个目录，也会尝试 `PATH` 中的 `nmap`。
   - 命令行验证：

     ```powershell
     nmap --version
     ```

4. **Wireshark / Npcap**
   - 安装 Wireshark 时勾选抓包组件和 Npcap。
   - 也可以单独安装 Npcap；安装时建议勾选 WinPcap API-compatible 模式，便于依赖 WinPcap 接口的程序工作。
   - 安装后确认以下工具已存在：

     ```powershell
     tshark -v
     capinfos -v
     ```
   - 如果命令行找不到，但软件安装在默认目录，脚本仍会检查：
     - `C:\Program Files\Wireshark\`
     - `C:\Program Files (x86)\Wireshark\`

5. **以管理员身份运行 PowerShell**
   - 抓包、部分 Nmap 脚本和原始套接字操作需要管理员权限。
   - 右键 PowerShell/终端 → “以管理员身份运行”，再执行脚本。

6. **运行环境自检**

   仓库提供 `check_env.py`，可以直接检查 Python、依赖、工具和抓包环境：

   ```powershell
   python check_env.py
   ```

## 获取代码与安装依赖

在仓库页面复制 Clone 地址，或使用下面的命令：

```powershell
git clone https://github.com/liuyaoliu749-cloud/Auto-arp-attack.git
cd Auto-arp-attack
```

创建虚拟环境并安装依赖：

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python check_env.py
```

如果 PowerShell 执行策略限制激活虚拟环境，可以临时允许当前会话运行脚本：

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.\.venv\Scripts\Activate.ps1
```

或者改用 CMD：

```bat
.venv\Scripts\activate.bat
```

### 可选依赖

```powershell
python -m pip install -r requirements-optional.txt
```

可选依赖的作用：

- `paramiko`：SSH 攻击时按用户名/密码尝试登录，成功后执行 `id` 作为验证；未安装时会回退到 `nmap --script ssh-brute`。
- `python-nmap`：配合 `-e nmap` 使用 Nmap 扫描引擎；没有它时自动回退到 ARP 扫描。

### 更新 OUI 库

脚本目录没有 `oui.csv` 时会使用内置精简表，也可以联网下载 IEEE 全量 OUI 数据：

```powershell
python saomiao.py --update-oui
```

下载后会在脚本目录生成 `oui.csv`，该文件已加入 `.gitignore`。

## 发布到自己的 GitHub 仓库

仓库附带 `publish_github.ps1`，用于在已登录 GitHub 的情况下创建公开仓库并推送当前代码。脚本会：

1. 查找系统中的 GitHub CLI（`gh`），也会检查 GitHub Copilot 桌面版附带的 `gh.exe`；
2. 未登录时启动浏览器登录流程；
3. 确认 Git 提交者姓名和邮箱；
4. 初始化本地仓库并创建初始提交；
5. 通过 `gh repo create` 创建公开仓库、添加 `origin` 并推送；
6. 公开仓库立即允许任何人查看、Fork、提交 Issue 和 Pull Request。

运行前先安装 GitHub CLI（如果系统里还没有）：

```powershell
# 参考安装说明：https://cli.github.com/
gh auth login
```

然后在仓库目录执行：

```powershell
powershell -ExecutionPolicy Bypass -File .\publish_github.ps1
```

指定仓库名、公开可见性和提交身份：

```powershell
powershell -ExecutionPolicy Bypass -File .\publish_github.ps1 `
  -RepoName Auto-arp-attack `
  -Visibility public `
  -GitUserName "你的GitHub昵称" `
  -GitEmail "你的GitHub邮箱"
```

说明：

- 公开仓库的默认权限是“所有人可读、可 Fork、可通过 Pull Request 提案”；直接向主分支写入需要维护者邀请成为协作者。
- 如果要让协作成员直接修改分支，可以在 GitHub 仓库的 `Settings → Collaborators` 中邀请。
- 如果远程仓库已存在同名仓库或已有提交，脚本会尝试推送；推送遇到冲突时先执行 `git pull --rebase origin main`，或换一个仓库名。
- 公开前检查 `.gitignore` 和各输出文件，避免把抓包、攻击报告、OUI 数据、凭据或内网信息推送到远程。

## 快速开始

### 1. 查看本机网卡和 Wireshark 抓包接口

```powershell
python saomiao.py --show-ifaces
```

输出包括：

- Python 解析到的本机 IPv4 接口、掩码、网段
- 默认扫描范围
- `tshark -D` 返回的 Wireshark 抓包接口（编号、设备名、接口名）

### 2. 默认扫描

```powershell
python saomiao.py
```

默认行为由 `CONFIG` 决定：自动识别物理网卡广播域，3 轮扫描，扫描后做端口指纹并生成 Excel。

普通权限启动时，脚本会先弹出 Windows 管理员提示：选择“是”会经 UAC 以管理员身份重启；选择“否”继续普通权限运行（扫描可进行，Wireshark 抓包可能失败）。

交互终端会先显示目标网段、地址数量和边界提醒，输入 `yes` 后开始扫描。非交互执行（脚本、计划任务、管道）需要显式加 `--yes`：

```powershell
python saomiao.py --yes
```

### 3. 指定网段扫描

```powershell
python saomiao.py --yes -s 192.168.1.0/24 -r 1 -w 512
```

常用组合：

```powershell
python saomiao.py --yes -s 192.168.1.0/24 -r 1 -o D:\reports\ipmac.xlsx
python saomiao.py --yes -x 192.168.1.1,192.168.1.0/28
python saomiao.py --yes --no-fingerprint
```

手动指定网段默认要求完整落在本机二层广播域内。跨三层网段需要显式允许：

```powershell
python saomiao.py --yes -s 10.0.1.0/24 --allow-offlink
```

`--allow-offlink` 只表示允许继续尝试，不会改变 ARP 的二层限制；跨路由目标的结果可能只包含网关或代理应答。需要降低/提高端口指纹并发时：

```powershell
python saomiao.py --yes --fp-host-workers 2 --fp-port-workers 2
python saomiao.py --yes --fp-host-workers 16 --fp-port-workers 8
```

### 4. 扫描后选择编号并自动攻击

运行默认扫描后，终端会显示类似：

```text
可攻击靶机（按开放端口/指纹筛选，共 2 台）
  编号   IP地址           风险   品牌/设备                  开放端口   攻击面
  1      192.168.1.10     高     Windows 电脑               22,445     SSH(...)；SMB(...)
  2      192.168.1.20     高     Linux                      6379       Redis(未授权访问)

请选择要自动攻击的靶机编号（如 1,3-5；all=全部；0/回车=跳过）:
```

输入规则：

- `1`：只攻击第 1 台
- `1,3-5`：攻击第 1 台和第 3 到第 5 台
- `all`：攻击全部候选靶机
- `0` 或回车：跳过

### 5. 跳过交互，直接指定编号

```powershell
python saomiao.py --yes --attack 1
python saomiao.py --yes --attack 1,3-5
python saomiao.py --yes --attack all
```

这里 `--yes` 表示确认已获得扫描授权；如果希望每次都在交互终端确认，可以去掉 `--yes`，在扫描前输入 `yes`，攻击编号仍可通过 `--attack` 指定。

### 6. 攻击时使用 Wireshark 抓包

默认开启抓包。指定抓包接口：

```powershell
python saomiao.py --yes --attack 1 --wireshark-interface 9
```

`9` 是 `python saomiao.py --show-ifaces` 或 `tshark -D` 返回的接口编号，也可以填写完整设备名或接口名。

控制抓包和图形界面：

```powershell
python saomiao.py --yes --attack all --wireshark-gui
python saomiao.py --yes --attack all --no-wireshark-gui
python saomiao.py --yes --attack all --no-wireshark
```

## 自动攻击说明

### 可攻击靶机的判定

`build_attack_targets()` 从扫描汇总中筛选靶机，条件为：

1. 端口指纹已开启；
2. 主机不在 `all_port_ips`（全端口应答设备）中；
3. 端口指纹集合与 `ATTACK_PORTS` 有交集。

“风险”字段：

- 只要开放了 Redis、SMB、RDP、ADB、Docker API、数据库、FTP、Telnet、VNC、WinRM 等高关注端口，标记为“高”；
- 其他情况标记为“中”。

注意：“可攻击”是根据开放端口和指纹做出的候选筛选，不代表漏洞一定存在或利用一定成功。

### 支持的攻击面

| 端口 | 服务 | 自动动作 | 实现方式 |
|---:|---|---|---|
| 21 | FTP | 匿名登录；失败后弱口令爆破 | `ftplib` + `nmap --script ftp-brute` |
| 22 | SSH | 默认/自定义口令尝试，成功后执行 `id` | `paramiko`；未安装时 `nmap --script ssh-brute` |
| 23 | Telnet | 弱口令爆破 | `nmap --script telnet-brute` |
| 80/443/8000/8080/8090/8443/8888 | HTTP/HTTPS | 首页标题、HTTP 漏洞脚本、默认账号、目录枚举 | HTTP 请求 + `http-*` NSE 脚本 |
| 445 | SMB | MS17-010、MS08-067、CVE-2017-7494、匿名共享、安全模式 | `smb-vuln-*`、`smb-enum-shares` 等 NSE 脚本 |
| 1433 | MSSQL | 弱口令爆破 | `nmap --script ms-sql-brute` |
| 2375 | Docker API | `/version`、`/containers/json` 未授权访问 | 内置 HTTP 客户端 |
| 3306 | MySQL | 弱口令爆破 | `nmap --script mysql-brute` |
| 3389 | RDP | MS12-020 检测、加密和 NTLM 信息 | `rdp-vuln-ms12-020` 等 NSE 脚本 |
| 5432 | PostgreSQL | 弱口令爆破 | `nmap --script pgsql-brute` |
| 5555 | ADB | 未授权调试握手，打开 shell 执 `id` | 内置 ADB 协议实现 |
| 5900 | VNC | 无认证 RFB 握手；需要认证时密码爆破 | 内置 RFB 握手 + `vnc-brute` |
| 5985 | WinRM | HTTP Basic 默认口令验证 | 内置 HTTP 客户端 |
| 6379 | Redis | `PING`、`INFO`、`CONFIG GET dir` 未授权访问 | 内置 socket 客户端 |
| 9200 | Elasticsearch | `/` 与 `/_cat/indices` 未授权访问 | 内置 HTTP 客户端 |
| 11211 | Memcached | `version` 未授权访问 | 内置 socket 客户端 |
| 27017 | MongoDB | 数据库列表与信息枚举 | `mongodb-databases`、`mongodb-info` NSE 脚本 |

### 默认凭据字典

默认字典定义在 `CONFIG`：

```python
"attack_users": ["root", "admin", "administrator", "user", "sa", "postgres"],
"attack_passwords": ["", "admin", "123456", "password", "root", "toor",
                     "admin123", "12345678", "123456789", "1234", "111111", "P@ssw0rd"],
```

可以通过命令行覆盖：

```powershell
python saomiao.py --yes --attack 1 --attack-users root,admin --attack-passwords 123456,admin
```

默认字典较小，适合快速验证默认配置，不代表完整的口令审计。

### 成功与未成功

- **成功**：内置处理器确认未授权访问/匿名登录/无认证会话/弱口令有效；或 Nmap 脚本输出中命中 `VULNERABLE`、`Valid credentials`、`Valid` 等标记。
- **未成功**：本次字典、探测脚本或网络路径没有命中。未成功不代表目标没有其他风险。

## 配置说明

配置位于 `saomiao.py` 顶部 `CONFIG` 字典。

### 扫描配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `subnet` | `"auto"` | `auto` 自动识别物理网卡广播域；也可以写 CIDR |
| `rounds` | `3` | 扫描轮次 |
| `workers` | `1024` | 并发线程数 |
| `interval` | `60` | 轮次间隔；目标数 ≤ 1024 时自动缩短到 5 秒 |
| `engine` | `"auto"` | `auto` / `sendarp` / `nmap` / `arp` |
| `output` | 桌面 Excel 路径 | 结果文件位置 |
| `exclude` | `""` | 额外排除的 IP/网段，逗号分隔 |
| `exclude_self` | `True` | 排除本机 IP |
| `include_virtual` | `False` | 是否扫描虚拟网卡网段 |
| `max_hosts` | `262144` | 单次扫描地址上限 |
| `retries` | `1` | 每轮 ARP 未响应地址的补测遍数 |
| `nmap_args` | `-sn -PR -T4 --max-retries 1` | Nmap 存活扫描参数 |
| `oui_file` | `""` | 指定 OUI 库文件，留空自动查找 |
| `allow_offlink` | `False` | 手动网段未完整落在本机二层广播域时是否允许继续 |
| `confirm_scan` | `True` | 扫描前显示边界提醒并要求确认；非交互终端需要 `--yes` |
| `fingerprint` | `True` | 是否做端口指纹 |
| `fp_timeout` | `0.6` | 单端口连接超时（秒） |
| `fp_host_workers` | `8` | 端口指纹阶段同时处理的主机数 |
| `fp_port_workers` | `4` | 端口指纹阶段每台主机同时探测的端口数 |

### 攻击配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `attack_targets` | `None` | `None` 扫描后交互输入；`"all"` 全部；`"1,3-5"` 指定编号；`"0"` 跳过 |
| `attack_users` | 内置列表 | 弱口令探测用户名列表 |
| `attack_passwords` | 内置列表 | 弱口令探测密码列表 |
| `wireshark` | `True` | 攻击时是否启动 tshark 抓包 |
| `admin_prompt` | `True` | 非管理员启动且启用抓包时，弹窗询问是否以管理员身份重启 |
| `wireshark_gui` | `None` | `None` 交互终端自动打开；`True`/`False` 强制开关 |
| `wireshark_interface` | `""` | 抓包接口；留空自动匹配目标所在网段 |
| `wireshark_max_mb` | `512` | 抓包文件大小上限，0 表示不限制 |

## 命令行参数

常用参数：

| 参数 | 用途 |
|---|---|
| `-s, --subnet` | 扫描网段 |
| `-r, --rounds` | 扫描轮次 |
| `-w, --workers` | 并发线程数 |
| `-i, --interval` | 轮次间隔 |
| `-e, --engine` | 扫描引擎 |
| `-o, --output` | Excel 输出路径 |
| `-x, --exclude` | 排除 IP/网段 |
| `--no-fingerprint` | 关闭端口指纹 |
| `--keep-self` | 不排除本机 IP |
| `--include-virtual` | 包含虚拟网卡网段 |
| `--max-hosts` | 最大地址数 |
| `--retries` | ARP 补测次数 |
| `--allow-offlink` | 显式允许扫描未完整落在本机二层广播域的手动网段 |
| `--yes` | 确认已获扫描授权，跳过交互确认；非交互终端需要该参数 |
| `--fp-host-workers` | 端口指纹的主机并发数 |
| `--fp-port-workers` | 每台主机的端口并发数 |
| `--update-oui` | 更新 IEEE OUI 库后退出 |
| `--show-ifaces` | 显示网卡和 Wireshark 接口后退出 |
| `--attack` | 跳过交互，直接指定靶机编号或 `all` |
| `--attack-users` | 逗号分隔的用户名列表 |
| `--attack-passwords` | 逗号分隔的密码列表 |
| `--no-wireshark` | 关闭抓包辅助 |
| `--no-admin-prompt` | 非管理员启动时不弹出管理员重启提示 |
| `--wireshark-gui` | 强制用 Wireshark 打开抓包文件 |
| `--no-wireshark-gui` | 关闭自动打开 Wireshark |
| `--wireshark-interface` | 指定抓包接口 |

完整参数以 `python saomiao.py --help` 为准。

## Wireshark 抓包辅助

### 管理员权限弹窗

Windows 下以普通权限启动，并且 `wireshark=True`、`admin_prompt=True` 时，脚本会在扫描前弹出原生 Windows 对话框：

- **选择“是”**：通过 UAC 以管理员身份重新启动当前脚本，保留原命令行参数；当前普通权限进程退出。
- **选择“否”**：继续以普通权限运行；扫描照常进行，Wireshark 抓包可能因 Npcap 权限不足而失败，失败原因会写入输出/攻击报告。
- **关闭对话框或取消 UAC**：本次运行退出，不继续扫描。

相关控制：

- 非交互终端（管道、计划任务、无标准输入的 IDE 运行器）不会弹窗，而是打印警告后继续，避免阻塞自动化流程。
- `--no-admin-prompt` 或 `CONFIG["admin_prompt"] = False` 关闭弹窗。
- `--no-wireshark` 关闭抓包后不会出现管理员弹窗。
- 已经是管理员时不会弹窗。
- 弹窗文字只提示权限要求；脚本仍会在扫描前执行目标范围确认。

### 自动流程

1. 选定靶机后，`WiresharkCapture` 查找 `tshark`。
2. 根据目标 IP 所在本机网段匹配 `tshark -D` 接口。
3. 构造过滤条件：

   ```text
   host 目标IP1 or host 目标IP2
   ```

4. 启动隐藏的 `tshark` 抓包会话，生成：

   ```text
   内网_Wireshark抓包_YYYYMMDD_HHMMSS.pcapng
   ```

5. 等 `Capturing on ...` 出现后再开始攻击，避免漏掉最早请求。
6. 攻击结束后先给 tshark 一点缓冲时间，再发送中断信号让它正常写完 pcapng 尾部。
7. 使用 `capinfos`、`tshark` 解析：
   - 报文数量、抓包时长、文件大小
   - 协议层级统计
   - TCP 会话
   - 报文样本
   - HTTP Basic/Authorization、FTP USER/PASS、Telnet 明文线索
8. 结果写入控制台和攻击报告；交互终端下用 Wireshark 打开 pcapng。

### 抓包失败时的行为

出现以下情况时，攻击流程继续执行，报告中记录原因：

- 找不到 `tshark`
- 当前用户没有 Npcap 抓包权限
- 指定接口不存在
- 等不到抓包会话就绪

此时可以：

- 以管理员身份运行终端
- 运行 `python saomiao.py --show-ifaces` 查看抓包接口
- 用 `--wireshark-interface` 指定正确接口
- 重新安装 Wireshark 并包含 Npcap

### 手动读取抓包文件

```powershell
tshark -r .\内网_Wireshark抓包_20261216_005700.pcapng -q -z io,phs
tshark -r .\内网_Wireshark抓包_20261216_005700.pcapng -q -z conv,tcp
```

也可以直接双击 `.pcapng` 用 Wireshark 图形界面打开。

## 输出文件

| 文件 | 内容 |
|---|---|
| `内网_IPMAC_结果.xlsx` | 扫描汇总、品牌统计、MAC 明细、异常清单、扫描参数 |
| `内网_自动攻击报告_YYYYMMDD_HHMMSS.txt` | 每个攻击面端口的动作、成功/未成功、详情、Wireshark 抓包分析 |
| `内网_Wireshark抓包_YYYYMMDD_HHMMSS.pcapng` | 攻击期间的原始抓包，可用 Wireshark 打开 |
| `oui.csv` | `--update-oui` 下载的 IEEE OUI 数据 |

这些输出文件默认已加入 `.gitignore`，不会被 Git 跟踪。

## 注意事项与限制

- **仅在已获授权的网络和设备上运行**。自动攻击包含主动端口探测、弱口令尝试、未授权访问验证和漏洞脚本调用，会在目标及网络设备中留下访问和审计记录。
- **本机联网不等于获得扫描范围或权限**：`auto` 只推算本机物理网卡广播域；扫描前需要在交互终端输入 `yes`，自动化执行需要显式 `--yes`。`confirm_scan` 只做提醒，真正的测试授权由你确认。
- **手动网段有 on-link 门槛**：手动 `-s` 指定的 CIDR 只要没有完整落在本机二层广播域内，默认停止；`--allow-offlink` 只是允许跨三层尝试，ARP 仍然只适用于本机二层网络，跨三层响应受路由、防火墙和网络策略影响，结果可能只包含网关/代理 MAC。
- **端口指纹按有限并发执行**：默认只对 `FP_PORTS` 连接 TCP 端口，主机并发 8、每主机端口并发 4；`--fp-host-workers`/`--fp-port-workers` 可以调整，网络敏感时建议降低。
- **管理员弹窗行为**：普通权限启动且启用 Wireshark 时默认弹出 Windows 管理员重启提示；选择“否”会继续扫描但抓包可能失败。非交互终端跳过弹窗并打印警告；`--no-admin-prompt` 可关闭弹窗。
- **源码依赖检查**：`import socket` 已包含并纳入回归测试；修改导入区后请运行单元测试。
- **抓包和报告可能包含敏感数据**：HTTP Basic 凭据、FTP/Telnet 明文、业务报文、内网 IP/MAC 等都会进入 pcapng 或文本报告，提交代码或公开分享前先脱敏并删除输出文件。
- **Windows 是主要目标平台**：Linux/macOS 只能作为实验性环境使用，`SendARP` 和部分抓包接口匹配逻辑面向 Windows。
- **只处理 IPv4**：脚本不扫描 IPv6。
- **候选依赖端口指纹**：使用 `--no-fingerprint` 时不会产生可攻击靶机列表。
- **“可攻击”是候选判断**：端口开放不等于漏洞存在；Nmap 文本判定也可能出现误报或漏报，重要结论应结合 pcapng 和目标服务日志人工确认。
- **默认字典很小**：弱口令尝试只覆盖少量常见组合；同时注意避免触发目标账号锁定策略。
- **Nmap 脚本名称依赖版本**：不同版本 Nmap 的 NSE 脚本输出和可用脚本集合可能不同，建议安装最新稳定版。
- **抓包需要 Npcap 和权限**：Npcap 安装、管理员权限、接口选择都会影响抓包结果；抓包文件默认上限 512 MB，可通过 `CONFIG["wireshark_max_mb"]` 调整。
- **高并发扫描会增加网络负载**：大网段或无线环境建议降低 `workers`、增加 `retries`，先小范围验证。
- **OUI 更新需要联网**：`--update-oui` 从 IEEE 官网下载 `oui.csv`，文件较大且只保存在本地。
- **端口指纹不是完整端口扫描**：只检测 `FP_PORTS` 中列出的端口，其他端口不会进入候选或攻击流程。
- **生成文件不要提交到仓库**：Excel、抓包、报告通常包含内网信息或凭据。

## 常见问题

### 扫描不到任何主机

- 目标可能跨三层，ARP 只能拿到网关 MAC；
- 交换机/无线 AP 开启了客户端隔离；
- 本机真实网卡未连接，自动识别落到了错误网卡；
- 尝试 `python saomiao.py --show-ifaces` 检查物理网卡和网段；
- 用 `-s` 指定正确 CIDR，并确认目标与网段匹配。

### 手动指定网段后停止，提示未完整落在本机广播域

- 默认行为是保护 on-link 边界：目标 CIDR 必须完全落在本机可用网卡的广播域内。
- 检查 `python saomiao.py --show-ifaces` 的网段和掩码；使用与目标实际二层网段一致的 CIDR。
- 目标确实跨三层且你确认要尝试时，加 `--allow-offlink`。即使加了这个参数，ARP 结果仍可能只包含网关或代理的 MAC。
- 自动模式只使用物理网卡；如果目标在 VPN/虚拟网卡网段，需要显式加 `--include-virtual` 并重新确认目标范围。

### 运行后立即退出，提示需要 --yes

- 当前不是交互终端（例如管道、计划任务、IDE 运行器），脚本不会自动把环境当作已授权。
- 确认目标范围后，在命令中加入 `--yes`。
- 交互终端会显示目标列表并等待输入 `yes`。

### 没有可攻击靶机

- 需要保持端口指纹开启；
- `ATTACK_PORTS` 与 `FP_PORTS` 中都没有目标开放端口时不会生成候选；
- 全端口应答设备会被排除；
- 重新运行并检查端口指纹输出，或直接用外部工具确认开放端口。

### Wireshark 抓包启动失败

- 确认已安装 Wireshark 且包含 Npcap；
- 使用管理员终端；
- `python saomiao.py --show-ifaces` 查看 Wireshark 接口列表；
- 用 `--wireshark-interface` 指定接口；
- 临时加 `--no-wireshark` 跳过抓包。

### SSH 命中口令后没有命令输出

未安装可选依赖 `paramiko` 时，SSH 使用 Nmap 的 `ssh-brute` 脚本，只验证用户名/密码是否有效，不负责远程执行命令。安装可选依赖后可直接执行 `id`：

```powershell
python -m pip install -r requirements-optional.txt
```

### Nmap 脚本报错或缺失

- 升级 Nmap 到最新稳定版；
- 确认 `nmap --version` 正常；
- 检查安装目录下 `scripts` 文件夹中是否存在对应 `.nse` 文件；
- 缺少 Nmap 时，Redis、Memcached、ADB、VNC 等内置处理器仍会工作。

### Wireshark 图形界面没有自动打开

- 非交互终端默认不打开图形界面；
- 手动指定 `--wireshark-gui`，或直接双击 `.pcapng` 文件；
- 检查 `--show-ifaces` 中是否找到 `Wireshark.exe`。

### 如何清理输出文件

```powershell
Remove-Item .\内网_*.xlsx, .\内网_*.pcapng, .\内网_自动攻击报告_*.txt -ErrorAction SilentlyContinue
```

## 项目结构

```text
Auto-arp-attack/
├─ saomiao.py                 # 主程序：扫描、识别、自动攻击、Wireshark 辅助
├─ check_env.py               # 环境自检脚本
├─ requirements.txt           # 必需 Python 依赖
├─ requirements-optional.txt  # 可选依赖
├─ publish_github.ps1         # 可选：登录后创建并推送公开仓库（GitHub CLI）
├─ README.md                  # 项目说明
├─ CONTRIBUTING.md            # 贡献指南
├─ LICENSE                    # MIT 许可证
├─ .gitignore                 # 忽略输出、抓包、虚拟环境和缓存
├─ tests/
│  └─ test_basic.py           # 纯函数单元测试
└─ .github/
   └─ workflows/
      └─ ci.yml               # GitHub Actions 语法与单元测试
```

## 参与贡献

仓库公开，任何人都可以：

- 查看源码和文档；
- Fork 仓库并修改代码；
- 提交 Issue 报告问题；
- 提交 Pull Request 改进脚本、文档或测试；
- 通过 GitHub 的 `Compare & pull request` 将修改合并到主分支。

GitHub 公开仓库的默认模型是“任何人可读、可 Fork、可通过 PR 提案”；直接向主分支推送需要仓库协作者权限，这样可以避免主分支被随意覆盖。维护者合并 PR 后，修改会进入主分支。

贡献流程：

```powershell
git checkout -b feature/你的改动
# 修改代码
python -m unittest discover -s tests -v
git add .
git commit -m "feat: 描述你的改动"
git push origin feature/你的改动
```

然后在 GitHub 页面创建 Pull Request。详细信息见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 许可证

本项目使用 [MIT License](LICENSE)。你可以查看、使用、复制、修改、合并、发布、分发、再许可和/或销售本软件的副本，但需保留版权声明和许可声明。
