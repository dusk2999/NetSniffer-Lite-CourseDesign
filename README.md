# NetSniffer Lite

> 计算机网络课程设计作业，GPT-5.5 辅助构建。

NetSniffer Lite 是一个课程设计级别的图形化网络嗅探器，使用 Python、PySide6 和 Scapy 实现。它面向课堂答辩演示，提供轻量版 Wireshark 风格的报文列表、协议字段树、Hex/ASCII 原始字节视图、协议筛选、关键词搜索和 CSV/JSON 导出。

本项目只用于本人或已授权网络环境中的学习与分析，不用于监听他人隐私流量。

## 功能范围

- PySide6 暗色桌面主窗口。
- 网卡枚举、开始抓包、停止抓包。
- 打开 PCAP 文件。
- 一键加载内置样例 PCAP。
- 报文列表：No、Time、Source、Destination、Protocol、Length、Info。
- 选中报文后，同步展示协议字段树和 Hex/ASCII 原始字节视图。
- 协议筛选和关键词搜索。
- 导出当前列表为 CSV 或 JSON。
- 内置样例覆盖 Ethernet、IP、ARP、ICMP、TCP、UDP、OSPF、RIP、DNS、DHCP、HTTP。

## 环境要求

- Python 3.10 或更高版本。
- PySide6。
- Scapy。
- Windows 实时抓包需要安装 Npcap，并使用足够权限运行程序。

如果现场没有 Npcap、权限不足，或校园网中没有 RIP/OSPF/DHCP 流量，可以直接点击“加载样例”完成答辩演示。

## 安装运行

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

无界面 smoke test：

```powershell
python main.py --smoke-test
pytest tests/test_netsniffer_lite.py -q
```

## 答辩演示步骤

1. 启动 `NetSniffer Lite`，展示暗色三栏界面。
2. 点击“加载样例”，确认列表出现 ARP、ICMP、DNS、HTTP、DHCP、RIP、OSPF 等报文。
3. 点击 DNS 报文，讲解 Ethernet -> IP -> UDP -> DNS 的分层封装。
4. 点击 HTTP 报文，展示 TCP 端口、HTTP Method、Host、Path 和 Hex/ASCII。
5. 点击 RIP/OSPF 报文，说明这些协议在真实网络中不常见，所以用内置样例保证复现。
6. 输入 `GET`、`Host` 或 `192.168.1.10` 演示关键词搜索。
7. 点击左侧协议按钮演示协议筛选。
8. 导出 CSV/JSON，展示抓包结果保存。
9. 如果现场环境允许，选择网卡后开始抓包，再执行 ping 命令观察 ICMP。

## 打包

```powershell
powershell -ExecutionPolicy Bypass -File scripts/package-windows.ps1
```

脚本会生成新的 `delivery-NetSnifferLite-时间戳` 文件夹，包含：

- `NetSnifferLite-source-时间戳.zip`
- `NetSnifferLite-windows-x64.zip`
- SHA256 校验文件
- manifest JSON
- `delivery-notes.txt`

## 目录结构

```text
main.py
requirements.txt
app/
  core/
    capture.py
    exporter.py
    filters.py
    hexdump.py
    models.py
    parser.py
  samples/
    generate_samples.py
    demo_all_protocols.pcap
  ui/
    main_window.py
    style.qss
tests/
  test_netsniffer_lite.py
scripts/
  package-windows.ps1
```

## 协议覆盖

| 协议 | 实现内容 |
| --- | --- |
| Ethernet | 目的 MAC、源 MAC、EtherType |
| IP | Version、IHL、TTL、Protocol、源 IP、目的 IP |
| ARP | Opcode、发送方 MAC/IP、目标 MAC/IP |
| ICMP | Type、Code、Checksum |
| TCP | 源端口、目的端口、Seq、Ack、Flags、Window |
| UDP | 源端口、目的端口、Length、Checksum |
| DNS | Query Name、Query Type、Answer、Rcode |
| DHCP | Message Type、XID、Client MAC、Your IP、Options |
| HTTP | Method、Host、Path、Status、Content-Type |
| RIP | UDP 520、Command、Version、Route Entry |
| OSPF | IP Protocol 89、Version、Type、Packet Length、Router ID、Area ID |

## 项目边界

NetSniffer Lite 是学习型轻量嗅探器，不完整替代 Wireshark。不实现 HTTPS 明文解密、端口扫描、漏洞扫描、LLM 分析、Web 前后端、复杂数据库、TCP 重组或文件恢复。

## 开源协议

项目自身代码采用 [GNU General Public License v2.0 only](LICENSE)（`GPL-2.0-only`），与直接依赖的 Scapy GPLv2 保持兼容。

PySide6 社区版采用 LGPLv3/GPLv3，与 Scapy GPLv2-only 不能组成可再分发的统一二进制。因此仓库按源码形式提供；未经独立许可审查或 Qt 商业授权，请勿公开分发同时打包 PySide6 与 Scapy 的成品程序。

完整依赖边界见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
