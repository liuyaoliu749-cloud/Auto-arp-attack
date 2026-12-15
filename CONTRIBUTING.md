# 参与贡献

感谢查看和改进 **Auto arp attack**（主程序文件名 `saomiao.py`）。仓库公开，任何人可以通过 Fork、Issue 和 Pull Request 参与；直接写入主分支需要维护者授予协作者权限。

## 开始之前

- 使用 Windows 10/11、Python 3.11+ 进行开发验证。
- 安装 `requirements.txt` 中的依赖。
- 涉及自动攻击或抓包功能的改动，建议同时安装 Nmap 和 Wireshark/Npcap，并在本机测试环境中验证。
- 提交前确认改动只使用你有权测试的网络和设备。
- 不要在 Issue、PR、截图或提交记录中放入真实内网 IP/MAC、抓包文件、攻击报告、口令或访问令牌。

## 开发环境

```powershell
git clone https://github.com/liuyaoliu749-cloud/Auto-arp-attack.git
cd Auto-arp-attack
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install -r requirements-optional.txt
python check_env.py
```

如果 PowerShell 执行策略限制虚拟环境激活，可执行：

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## 代码结构

| 位置 | 内容 |
|---|---|
| `saomiao.py` 顶部 | `CONFIG`、品牌规则、内置 OUI 表 |
| `normalize_mac` / `OuiDB` | MAC 规范化、OUI 查询、品牌分类 |
| `send_arp` / `scan_sendarp` / `scan_arp_cache` / `scan_nmap` | 扫描引擎 |
| `fingerprint_ports` / `refine_type` | 端口指纹与设备类型细化 |
| `resolve_targets` / `build_targets` | 目标网段和地址列表 |
| `analyze` / `write_excel` | 结果分析、Excel 输出 |
| `ATTACK_PORTS` / `attack_*` / `ATTACK_HANDLERS` | 攻击面定义和各服务处理器 |
| `WiresharkCapture` / `open_wireshark_gui` | 抓包、tshark/capinfos 分析、图形界面打开 |
| `run` / `parse_args` | 主流程与命令行参数 |

## 分支和提交

1. 从主分支创建功能分支：

   ```powershell
   git checkout -b feature/简短说明
   ```

   修复类改动可以使用 `fix/简短说明`。

2. 提交信息建议使用如下前缀：

   - `feat:` 新功能
   - `fix:` 修复缺陷
   - `docs:` 文档改动
   - `test:` 测试改动
   - `refactor:` 不改变行为的重构
   - `chore:` 构建或杂项

3. 保持一次提交聚焦于一个主题，避免把格式化改动和功能改动混在一起。

## 测试

提交前至少运行：

```powershell
python -m py_compile saomiao.py check_env.py
python -m unittest discover -s tests -v
```

如果本地安装了 Nmap 或 Wireshark，再运行：

```powershell
python check_env.py
python saomiao.py --help
python saomiao.py --show-ifaces
```

在本地测试扫描流程时，确认目标范围后使用 `--yes` 跳过交互确认，例如：

```powershell
python saomiao.py --yes -s 192.168.1.0/24 -r 1 --no-fingerprint
```

如果测试跨三层网段解析逻辑，明确使用 `--allow-offlink` 并说明该网段为何需要跨三层尝试；不要修改默认的 on-link 保护逻辑来绕过校验。

自动攻击相关改动应说明：

- 修改了哪些端口或处理器；
- 使用了哪些 Nmap 脚本或内置协议实现；
- 如何判定成功与未成功；
- 测试使用的操作系统、Python、Nmap、Wireshark 版本；
- 测试是否在纯本地模拟环境完成。

## 代码规范

- 优先使用 Python 标准库，新增第三方依赖前先讨论必要性。
- 保持现有函数风格：类型标注、清晰的中文错误信息、失败时给出可操作提示。
- 网络请求和子进程调用需要设置超时。
- 抓包进程必须保证在异常或中断时停止，并保留已经写出的 pcapng 数据。
- 新增攻击处理器需要同时在 `ATTACK_PORTS`、`ATTACK_HANDLERS` 和 README 的服务表中登记。
- 新增命令行参数需要同步更新 README 和 `parse_args()`。
- 修改扫描范围逻辑时保留 on-link 校验、`--allow-offlink` 显式放行和扫描前确认；新增 TCP 探测时保持可配置的并发上限。
- 不要把 `import socket` 等基础依赖移动到条件分支中；端口指纹、SendARP、抓包和多个内置攻击处理器都依赖它。
- 不要在导入模块时执行网络扫描、子进程或文件写入。

## 文档改动

- 中文文档为主，命令和标识符保持原样。
- 官方下载地址只使用官方站点。
- 安装步骤需要同时列出默认路径、验证命令和常见错误排查方法。
- 新增配置项时同步更新 README 的配置表和示例。

## 提交 Pull Request

1. Fork 仓库；
2. 在功能分支完成改动并运行测试；
3. 推送到自己的 Fork：

   ```powershell
   git push origin feature/简短说明
   ```

4. 在 GitHub 页面创建 Pull Request，说明改动内容、影响范围和测试结果；
5. 根据评审意见更新分支。

PR 检查清单：

- [ ] 已运行 `python -m py_compile saomiao.py check_env.py`
- [ ] 已运行 `python -m unittest discover -s tests -v`
- [ ] 新增/修改功能有对应文档
- [ ] 没有提交 Excel、pcapng、攻击报告、OUI 文件或凭据
- [ ] 涉及攻击逻辑的改动说明了成功判定方式和测试环境
- [ ] 没有把个人环境路径硬编码为唯一选项

## 问题反馈

提交 Issue 时请尽量提供：

- 操作系统版本
- Python 版本
- `python check_env.py` 输出
- 使用的命令行
- 报错信息和最小复现步骤
- 已做脱敏处理的日志片段

安全相关问题可以通过 GitHub 仓库的 Security 页面或私下联系维护者，避免在公开 Issue 中附带真实凭据和内网数据。
