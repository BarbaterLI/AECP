# 研究笔记 F2：动态分析与沙箱功能全景 — 已核实 2026-12-20

## A. Sysinternals UX 借鉴目录（专有免费件，借概念不借码）
**Procmon v4.21**（二进制资源串核实）：非破坏过滤器（任意字段含非列字段、AND/OR）；高亮规则（与过滤分离+取色）；书签/Go to Event；**Summary 聚合对话框（File Summary 按扩展/目录、Network、Process Activity、Registry、Cross Reference、Stack Summary）**；进程树 Ctrl+T；PML 背文件（千万事件/GB 级）；导出 XML/CSV/PML；每操作线程栈+符号。启动日志=驱动系→不可用。"Event Rules/column sets" **证伪（v4.21 二进制不存在=民间说法）**。
**Procexp v17.22**：DLL/句柄下窗格；Find Handle/DLL、Find Window 拖拽识别；替换任务管理器；VirusTotal 检查/提交；镜像签名验证；**进程内存字符串搜索(+保存)**；线程+栈+dbghelp 符号；kill/kill树/suspend/restart；minidump；.NET 进程/程序集视图；GPU/网络历史列；颜色规则+新进程差异高亮。镜像-磁盘一致性检查**未发现（未验证）**。

## B. 内省/Hook 簇
- **System Informer（MIT）**：内存搜索/字符串 tab；模块 WinVerifyTrust 验证+不可信模块高亮；**PEB Ldr 模块表→暴露 PEB 解链/未映射模块（代码注入指征）**；线程起始地址解析归属模块；dbghelp 走栈；句柄权限页；令牌/特权编辑+Run As；内置 PE 查看器；隐藏/僵尸进程扫描。全用户态（其内核驱动只服务受保护进程）。
- **API Monitor（rohitab，闭源停更）**：13,000+ API/200 DLL；2000 结构解码、flags 转名、NTSTATUS/HRESULT；缓冲 dump+自动长度；25+ 字段动态过滤；调用树。AECP 现实子集：**top-100 API 解码表+hex/ANSI/UTF-16 缓冲 dump+JSON 过滤**——只观测不改参数。
- **frida-trace（wxWindows 许可）**：借 `[module!]func` 通配+偏移定位、per-TID+耗时日志、自动生成 handler 桩→ AECP 用 **JSON 声明式 hook 规格**替代 JS 引擎。QBDI（Apache-2.0）全 DBI 引擎超预算跳过。
- 设计优势：自产子进程经 IAT 替换布防，免去三者都依赖的进程注入。

## C. Sysmon 事件分类学（v15.31，Learn 页核实；sysmon-events 404）
| ID | 名称 | 含义 | 用户态可行? |
|---|---|---|---|
|1|ProcessCreate|命令行/哈希/父|ETW ✓|
|2|FileCreateTime|时间戳伪造|仅 hook|
|3|NetworkConnect|TCP/UDP by PID+GUID|ETW ✓|
|5|ProcessTerminate|退出|ETW ✓|
|6|DriverLoad|驱动+签名|CodeIntegrity ETW|
|7|ImageLoad|模块加载|ETW ✓|
|8|CreateRemoteThread|跨进程线程|仅 hook|
|9|RawAccessRead|裸磁盘|仅 hook|
|10|ProcessAccess|OpenProcess 权限|仅 hook|
|11|FileCreate|文件创建|ETW ✓|
|12-14|RegistryEvent|建/删/设/改名|ETW ✓|
|15|FileCreateStreamHash|ADS+哈希|部分|
|16|ServiceConfigurationChange|Sysmon 自身|n/a|
|17/18|PipeEvent|管道建/连|仅 hook|
|19-21|WmiEvent|WMI 持久化|轮询 root\subscription|
|22|DnsQuery|查询+结果|ETW（无PID→关联）|
|23|FileDelete|删除归档|部分（归档需驱动）|
|24|ClipboardChange|剪贴板|Win32 监听|
|25|ProcessTampering|hollowing/herpaderp|hook 部分|
|26|FileDeleteDetected|删除记录|部分|
|27/28|FileBlockExecutable/Shredding|阻断写PE/SDelete|无驱动不可能→仅检测|
|29|FileExecutableDetected|新PE检测|ETW+PE 嗅探|
|255|Error|Sysmon 内部|自身错误事件|
**照抄字段规范**：UtcTime、ProcessGuid（抗 PID 复用）、RuleName（onmatch 命名规则）、HashType{MD5,SHA1,SHA256,IMPHASH}、CommandLine+ParentImage、StartAddress/StartModule（事件8）、HKLM/HKU/HKCR 缩写。社区配置参考：SwiftOnSecurity/sysmon-config。

## D. 沙箱输出口径（本地非 VM 适配）
**CAPE（CAPEv2，GPL-3.0；CAPEProject/CAPE 已死 404）**：落地文件+哈希；PCAP/域/IP；逐进程 procdump+模块 dump；自动脱壳（新 RWX 内存写断点、YARA 可编程 OEP 断点、dump-on-api）；RWX 区域 dump 检注入；dump 上 YARA 分类+行为签名；配置抽取；截图。可迁移：**落地文件清单+哈希=ETW write+hash(S)**；进程/模块 dump=RPM(S)；**脱壳载荷检测=RPM MZ/RWX 扫描(M)**；NDJSON 上 JSON 行为规则 DSL(M)。
**any.run**：实时进程树+事件流+实时标记→WebUI 判定徽章(S)；历史/retrohunt 式检索(S/M)（"retrohunt/网络重放"语义未验证）。
**Wireshark follow-stream（§7.2 官方文档）**：按远端端点聚合为伪会话+DNS 查询→响应时间线(S)。
**Scylla（GPL-3.0）**：IAT 重建+PE 回建——仅作 MZ 扫描后的可行性标记(L)。

## E. ETW 深源（每个 GUID 在 manifest+1106 提供者清单双核实）——核心创新位
| 提供者 | GUID | 价值 |
|---|---|---|
| DotNETRuntime | {E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4} | KW JIT 0x10（MethodJittingStarted 145/MethodLoad 141）、Loader 0x8（AssemblyLoad 带全名）→托管依赖时间线；Rundown {A669021C-C450-4609-A035-5AF59AF4DF18} |
| **WinINet** | {43D1A55C-76D6-4F7E-995C-64C711E5CAFE} | KW HANDLES 0x1/HTTP 0x2/CONNECTION 0x4/HTTPS 0x10；ev 102 URL+Headers、104 Verb+ObjectName+ServerName+Port、200 HTTP 请求、301 TCP ServerName、DNS_QUERY HostName+AddressList；**事件头带调用者 PID → 免抓包的每进程 URL 遥测** |
| WinINet-Capture | {A70FF94F-570B-4979-BA5C-E59C9FEAB61B} | SEND/RECEIVE 关键字——HTTP 载荷字节 |
| WinHTTP | {7D44233D-3055-4B9C-BA64-0D47CA40A232} | Keyword.API 0x1、Getaddrinfo(AddressName)；完整每请求 URL 未验证（仅 autoproxy 事件） |
| CodeIntegrity | {4EE76BD8-3CF4-44A0-A0AC-3937643E37A3} | 3001/3025 未签名驱动加载、3037 未签名镜像、3089 签名信息 |
| TaskScheduler | {DE7B24EA-73C8-4A09-985D-5BDADCFA9017} | 106 TaskRegistered、100 TaskStarted、118 启动触发器→持久化事件 |
| Services | {0063715B-EEDA-4007-9429-AD526F62696E} | 105 ServiceStatusChange |
| WER-SystemErrorReporting | {ABCE23E7-DE45-4366-8631-84FA6C525952} | 1000/1001 目标崩溃遥测；**"WER-Trigger"不存在（1106 清单证伪）** |
| Kernel-Audit-API-Calls | {E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23} | 仅 PsSetLoadImageNotifyRoutine 注册——边缘 |
管理权限与现有增强模式同。注意：WinINet/WinHTTP 只覆盖各自栈——Chromium/Edge/Firefox/.NET-HttpClient 走裸 socket（那里只有 connect-IP）；manifest 核于 Win10-17134，Win11 或增字段。

## F. Top-15 借鉴（价值/工作量）
| # | 功能（来源） | 价值 | 工作量 |
|---|---|---|---|
|1|WinINet URL 遥测 per-PID（ETW）|高|S|
|2|Sysmon 词表+UtcTime/ProcessGuid/RuleName|高|S|
|3|Procmon Summary 聚合（NDJSON GROUP BY 进 WebUI）|高|S|
|4|过滤 DSL+高亮规则（取色不隐藏）|高|S|
|5|落地文件清单+哈希（CAPE）|高|S|
|6|线程起始→模块解析（SI/Sysmon 8）|高|S|
|7|模块签名验证+不可信标记（SI/Procexp）|高|S|
|8|持久化遥测（TaskScheduler 106/Services 105/CodeIntegrity）|高|S|
|9|WinINet-Capture 载荷字节|中|M|
|10|DotNETRuntime 托管时间线|中|S-M|
|11|MZ 扫描+RWX dump→脱壳载荷（CAPE）|高|M|
|12|按远端端点 follow-stream+DNS 时间线|高|S-M|
|13|进程内存字符串搜索（Procexp/SI）|中|M|
|14|JSON hook 规格+top-100 API 解码表（frida/API Monitor）|高|M-L|
|15|判定徽章+运行历史检索（any.run）|中|S-M|

来源：Microsoft Learn Sysinternals 页、download.sysinternals 二进制、repnz manifests+1106 提供者清单、github（System Informer/CAPEv2/Scylla/SwiftOnSecurity）、rohitab、frida.re/docs、any.run 博客、Wireshark wsug §7.2。
