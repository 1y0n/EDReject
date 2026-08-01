# EDReject

Windows 下按进程 / 域名阻断或限速网络的一组命令行工具，面向 EDR / 杀软联云、心跳与情报上报等场景的联调与对抗实验。

全部工具需**管理员权限**运行；多数为会话级生效，Ctrl+C 退出后自动恢复。

> **仅供授权环境内的安全研究、红蓝对抗与本地实验。** 勿用于未授权系统。

## 工具一览

| 工具 | 机制 | 作用范围 | 生命周期 |
|------|------|----------|----------|
| `divert_reject` | WinDivert：SOCKET 建流映射 + NETWORK 丢包 | 目标进程 IPv4/IPv6 TCP/UDP（含已有连接） | 常驻，退出恢复 |
| `tcp_kill` | `GetTcpTable2` + `SetTcpEntry` 强制 `DELETE_TCB` | 目标进程 IPv4 TCP（跳过 LISTEN） | 常驻轮询 |
| `route_blackhole` | 对目标远端 IPv4 添加整机 `/32` 黑路由 | 全机到这些 IP 的路由（不主动拆 TCP） | 常驻，退出删路由 |
| `wfp_block` | WFP 按可执行文件路径阻断出站 | 同路径所有实例，IPv4/IPv6 | 会话级，退出恢复 |
| `qos_policy` | NetQoS / 注册表 / Traffic Control 限速 | 指定 PID 或 exe | 按后端策略安装 |
| `nrpt_block` | NRPT 将域名解析导向 `127.0.0.1` | Windows DNS Client（DoH / 硬编码 IP 无效） | 会话级，退出恢复 |

## 环境要求

- Windows x64
- 管理员权限
- 编译：Visual Studio 2019/2022（含 C++ 桌面开发 / Build Tools）与 `vcvars64`
- `divert_reject` 额外依赖 [WinDivert 2.2.2-A](https://github.com/basil00/WinDivert/releases)（仓库已含 `third_party/WinDivert/`；运行时需同目录 `WinDivert.dll` + `WinDivert64.sys`）

## 编译

在仓库根目录执行对应脚本（会自动查找 VS `vcvars64`）：

```bat
build_divert_reject.bat
build_tcp_kill.bat
build_route_blackhole.bat
build_wfp_block.bat
build_qos_policy.bat
build_nrpt_block.bat
```

成功后生成同名 `.exe`；`divert_reject` 还会把 WinDivert 驱动/DLL 复制到根目录。

## 通用目标参数

以下工具支持多目标并集（逗号分隔，可混用开关）：

`divert_reject` / `tcp_kill` / `route_blackhole` / `wfp_block`

```text
--pid  <PID>[,PID...]
--path <可执行文件完整路径>[,路径...]
--name <进程名.exe>[,名称...]
```

`qos_policy` 使用 `--pid` 与 `--exe`（无 `--name`）。

无效项会警告并跳过；路径内含逗号不支持。

## 用法示例

### divert_reject — 按进程丢包

```bat
divert_reject.exe --pid 1234
divert_reject.exe --name HipsMain.exe,ZhuDongFangYu.exe
divert_reject.exe --pid 100,200 --path "C:\Program Files\Vendor\agent.exe"
```

需与 `WinDivert.dll`、`WinDivert64.sys` 同目录。

### tcp_kill — 持续掐 TCP

```bat
tcp_kill.exe --name MsMpEng.exe
tcp_kill.exe --pid 100,200 --name chrome.exe
```

仅 IPv4 TCP；进程重启后 `--name` / `--path` 会自动跟进。

### route_blackhole — 远端 IP 黑洞路由

```bat
route_blackhole.exe --pid 1234
route_blackhole.exe --name agent.exe
```

按连接表收集远端 IPv4 并添加 `/32` 黑路由；退出时清理本会话路由。私网地址同样会黑洞；不影响已建立 TCP 的拆连（可与 `tcp_kill` 配合）。

### wfp_block — WFP 出站阻断

```bat
wfp_block.exe --path "C:\Path\to\edr.exe"
wfp_block.exe --name agent.exe --pid 5678
```

按路径匹配，同路径多实例一并断网；解析不到任何有效路径则失败退出。

### qos_policy — 近乎断网的带宽限制

```bat
qos_policy.exe --pid 1234
qos_policy.exe --exe "C:\Path\to\agent.exe" --rate 8000
qos_policy.exe --pid 100,200 --exe C:\a.exe,C:\b.exe --backend auto
```

| 参数 | 说明 |
|------|------|
| `--rate` | 比特/秒，默认 `8000`（约 1 KB/s） |
| `--backend` | `auto`（默认）/ `netqos` / `registry` / `tc` |

### nrpt_block — 按域名阻断 DNS

```bat
nrpt_block.exe
nrpt_block.exe --list edr_domains.txt
nrpt_block.exe --domain huorong.cn --domain qianxin.com
nrpt_block.exe --cleanup
```

默认加载同目录 `edr_domains.txt`（国内常见杀软/EDR 根域示例，可按实测增删）。每条域名会写入 apex 与 `.apex` 两条 NRPT。`--cleanup` 仅清理本工具残留规则。

## 选型建议

| 目标 | 更合适的工具 |
|------|----------------|
| 精确按进程丢包（含 UDP/已有连接） | `divert_reject` |
| 快速拆掉现有 IPv4 TCP | `tcp_kill` |
| 让整机到联云 IP 不可达 | `route_blackhole` |
| 按 exe 路径出站防火墙式阻断 | `wfp_block` |
| 不断连但拖死上报带宽 | `qos_policy` |
| 拦域名解析（非 DoH） | `nrpt_block` |

实际场景常组合使用，例如：`nrpt_block` + `tcp_kill`，或 `divert_reject` + `route_blackhole`。

## 局限与注意

- `nrpt_block` 只影响 Windows DNS Client；**DoH、硬编码 IP、自建解析**不受影响。
- `tcp_kill` / `route_blackhole` 主要面向 **IPv4 TCP**（路由工具还不主动拆连接）。
- `route_blackhole` 的黑路由是**整机**生效，可能误伤同 IP 的其它程序。
- 部分 EDR 使用内核驱动、自建协议栈或证书钉扎，单一用户态手段可能不够。
- 修改系统路由、WFP、NRPT、加载 WinDivert 驱动均有风险；实验后确认已退出工具并恢复网络。

## 目录结构

```text
EDReject/
├── divert_reject.cpp / tcp_kill.cpp / route_blackhole.cpp
├── wfp_block.cpp / qos_policy.cpp / nrpt_block.cpp
├── build_*.bat
├── edr_domains.txt          # nrpt_block 默认域名列表
├── third_party/WinDivert/   # WinDivert 2.2.2-A
└── docs/                    # 设计说明
```

## 第三方

- [WinDivert](https://github.com/basil00/WinDivert) — LGPL-3.0 / GPL-2.0，见 `third_party/WinDivert/`。
