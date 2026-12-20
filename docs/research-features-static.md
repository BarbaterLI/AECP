# 研究笔记 F1：静态工具功能全景 — 已核实 2026-12-20

## A. 工具与许可快照

| 工具 | URL | 许可 | 角色 |
|---|---|---|---|
| pestudio | winitor.com | 专有（基础免费/pro 159€/年）| PE 分诊、指标引擎 |
| Detect It Easy | github.com/horsicq/Detect-It-Easy | MIT | 签名 DB+启发式引擎 |
| PE-bear | github.com/hasherezade/pe-bear | GPL-2.0 | 交互式 PE 结构浏览器/编辑器 |
| FLOSS | github.com/mandiant/flare-floss | Apache-2.0 | 混淆字符串还原 |
| capa | github.com/mandiant/capa | Apache-2.0 | 能力检测+ATT&CK/MBC 映射 |
| YARA | github.com/VirusTotal/yara | BSD-3 | 规则引擎 |
| blint | github.com/owasp-dep-scan/blint | MIT | 二进制 linter+SBOM |
| ssdeep | github.com/ssdeep-project/ssdeep | **GPL-2.0（核实）** | CTPH 模糊哈希 |
| TLSH | github.com/trendmicro/tlsh | **Apache 或 BSD 双许可（核实自 LICENSE）** | 模糊哈希 |
| readpe(ex-pev) | github.com/mentebinaria/readpe | GPL-2.0+ | CLI PE 工具箱 |
| PEframe | github.com/guelfoweb/peframe | 无许可文件 | PE 分诊 |
| de4dot | github.com/de4dot/de4dot | GPLv3 | .NET 反混淆 |
| RichPE | github.com/RichHeaderResearch/RichPE | 开放（研究）| Rich 篡改检测 |
| PEstark/"PEcka" | — | — | **不存在（已证伪）** |

## B. 功能清单（可直接对照开发的借鉴目录）

### pestudio（官方样例 XML + 下载页核实）
- **24 报告视图**：overview/indicators/mitre/virustotal/dos-header/dos-stub/rich-header/file-header/optional-header/directories/sections/libraries/imports/exports/relocations/exceptions/resources/manifest/debug/version/strings/tls-callbacks/certificate/overlay
- 指标目录（样例实测）：导入/库/字符串黑名单命中、DOS-stub 异常消息、overlay 内嵌文件(偏移/大小/签名)、无效校验和、弃用导入、PDB 路径、MITRE 技术引用、Rich 有无、manifest、证书、**防御态势（CFG/DEP/ASLR/GS/CI）状态项**、节比例、VT 分数（外部查询）
- 指标严重度 level 1-4 + 稳定 xml-id（分级而非加权；0-100 加权模型无公开来源=未验证）
- 哈希：MD5/SHA-1/SHA-256 **含/不含 overlay 两套**；imphash；**时间戳清单**（编译器/调试器/资源/导出/版本各自 stamp）；入口点字节 hex+text；带描述+黑名单标记的库列表
- Pro：batch pestudiox、XML 导出、MITRE 视图、.NET 命名空间、dump .NET 内嵌文件

### DIE（repo+Signatures.md+实下 db.zip 计数）
- **3,582 个 .sg 签名**；db.zip=2.7MB 压缩/~20MB 解压（实测）
- .sg=DiE-JS：hex 模式+通配 `??`/`..`、跳转 sig `$$`/`$$$$`、地址通配 `####`、文本匹配；可选 PEiD 引擎；repo 附 yara_rules/
- 通用启发式引擎做：.NET 混淆/反分析（MSIL 模式/伪元数据/水印/反 dnSpy）、原生反分析（PEB 访问/陷阱标志/直接 syscall/哈希 API 解析）、原生异常（重叠指令/call+pop/自修改 stub）、壳/保护器（RunPE/内嵌 PE/dumper 痕迹 Scylla/ImpRec）、DRM（SteamStub/Denuvo）、格式完整性分级判定（Uncritical/Degraded/Critical）、Rich+符号修饰名的工具链推断、文件名角色分类、恶意软件家族（NjRAT/Remcos/WannaCry/Ramnit/CIH/Slingshot）、**已知明文 XOR 密钥恢复（≤20字节密钥+结构验证）**
- 结果标 `(Heur)` 与签名命中严格分离；熵图为 GUI 特性（README 未确认=未验证）

### PE-bear（GPL-2.0）
- 全头部/目录结构树+内联编辑+文件 resize；畸形 PE 容错；PEiD UserDB 签名扫描（SIG.txt+掩码半字节）；导入编辑后 imphash 重算；RichHeader tab；正则字符串搜索；ARM64

### FLOSS（Apache-2.0，doc/theory.md）
- **四类字符串**：static / **stack（运行时栈上构造）** / **tight（原地解码）** / **decoded（解码函数输出）**
- 算法：控制流分析→启发式找解码例程→暴力模拟代码路径→快照模拟器状态→提取解码参数→模拟解码→diff 前后内存→提取字符串
- 新版：布局感知静态串（节边界、导入表标注、垃圾重叠抑制、prevalence/OSS/专家标签 DB）、Go/Rust 串提取、JSON+HTML 报告

### capa（1059 规则实测计数）
- 规则=YAML：meta（name/namespace/authors/**scopes: static basic-block/function/file + dynamic call**、att&ck:/mbc: 标签、examples 带哈希+偏移）+features（and/or over api:/string:/number:）
- 跑 PE/ELF/.NET/shellcode **和沙箱报告**（静态+动态双 scope）
- 输出：ATT&CK 战术/技术表+能力/命名空间表；capa Explorer Web
- 最大命名空间：host-interaction 201/anti-analysis 92/data-manipulation 77/collection 75/communication 62（391 在 nursery）

### YARA
- libyara10 Debian 包=197KB 压缩（4.6.0）→ 嵌入可行（~≤1MB 装）
- 模块确认：pe/dotnet/elf/macho/hash/math（熵）
- Neo23x0/signature-base ≈43.9MB git（.yar 数百；capa-rules=3.6MB/1059 条）

### blint（MIT，LIEF 底座）
- **63 项检查**（rules.yml 实测 id）：已知易受攻击驱动（loldrivers.io+MS blocklist 快照）、HVCI、boot-start /INTEGRITYCHECK、NX、TLS 回调先于 main、W+X 段、PIE/RELRO/canary/CET/stack-clash/FORTIFY、Authenticode 套件（缺签名/无时间戳/弱摘要/自签/未知根/KMCS、**签名者 vs 版本信息 CompanyName 不匹配**）
- 元数据：Rich compid 表（pe_rich_compids.yml）+校验和验证（RichPE 算法+/Brepro 检测）、**api-set 解析快照**、**导出转发器 dumpwin 形式+转发目标依赖图**、imphash、.NET **#US 堆字面量作为权威字符串**、CycloneDX SBOM、二进制 diff

### readpe/pev（GPL-2.0+）
- pescan（可疑特征）/pesec（保护+证书 dump）/**pehash：文件/节（按名或序）/头（dos/coff/optional）分别 md5/sha1/sha256/ssdeep/imphash**——粒度极有价值
- pepack（userdb.txt）/pestr（字符串+节归属）/pedis/ofs2rva/rva2ofs

### PEframe（源树核实）
- apialert（API 黑名单）/features/macro(VBA)/meta/sections/stringstat/virustotal/yara_check（内置 antidebug_antivm/packer/crypto/peid）/xor 串搜索/互斥体/反调试/反 VM via YARA

### de4dot/.NET 反混淆信号（GPLv3；信号在代码未文档化）
- 从原始元数据可行（DIE .NET pass+blint 佐证）：#US 字面量 vs 字节扫描不一致、加密资源命名、无效元数据表/操作码、强名异常、发布形态（RTR/NativeAOT/单文件）

### 编译期取证
- kirschju/richheader prodids.py=**271 comp_ids（实测计数）**；HolmesProcessing≈120；blint 自带生成表
- **RichPE spoof_check.py（源码核实）目录**：Rich 校验和重算、重复 prodid 检测、**链接器版本 Rich vs PE 头**、**导入计数 Rich vs 实际导入表**
- pefile get_imphash（源码核实）：有序 `MD5("libname.funcname" 逗号连接)`+冻结序号表（YARA 兼容）；新版加 get_exphash（导出哈希）；"无序"变体未验证。impfuzzy=JPCERT 导入表模糊哈希概念（核实）

### 评分模型实况
- pestudio：分级 1-4+外部 VT 分；无公开加权。DIE：明确拒绝黑盒评分（证据映射+Heur 分离+分级损坏判定）。capa/blint/PEframe：无分数。行业规范：按严重度排序+每级计数+ATT&CK 映射窗格。

## C. Top15 借鉴清单（价值/工作量 S/M/L）

| # | 功能 | 来源 | 工作量 |
|---|---|---|---|
| 1 | Rich 交叉验证（链接器版本 vs PE 头/Rich 导入计数 vs 实际/重复 prodid/校验和） | RichPE | M |
| 2 | 指标分级 1-4+稳定 ID | pestudio | S |
| 3 | Rich compid 表全解码（~271 ID 内嵌数据） | kirschju/blint | S |
| 4 | 防御态势状态项（DEP/ASLR/CFG/GS/CI） | pestudio | S |
| 5 | 分级哈希（节/头/含不含 overlay）+模糊 | pev/pestudio | S |
| 6 | 时间戳清单（5 类 stamp+零值/未来值） | pestudio | S |
| 7 | DOS-stub 异常+弃用导入+库黑名单（带描述） | pestudio | S |
| 8 | 外部文本签名 DB（.sg 式通配；PEiD userdb.txt 兼容） | DIE/PE-bear | M |
| 9 | 布局感知字符串（节边界+导入表标注+.NET #US 字面量） | FLOSS/blint | M |
| 10 | TLSH 相似度哈希+聚类节 | TLSH | M |
| 11 | XOR KPA 扫描内嵌 PE（≤20 字节密钥+结构验证） | DIE | M |
| 12 | capa 式规则 schema（ATT&CK/MBC 元数据+映射表输出） | capa | M |
| 13 | .NET 混淆器指纹（资源命名/#US vs 扫描/元数据异常） | DIE/de4dot | M |
| 14 | FLOSS 栈字符串模拟轻量版 | FLOSS | L |
| 15 | 已知易受攻击驱动+签名者 vs CompanyName | blint | M |

## 来源
见代理原始摘要（winitor.com 样例 XML、DIE repo+db.zip 实下、FLOSS theory.md、capa-rules git 树计数、Debian pool 包尺寸、blint rules.yml、pev manpages、RichPE spoof_check.py、pefile 源码、JPCERT impfuzzy）。
