# 研究笔记 F3：创新技术 + vendoring 预算 — 沙盘实测 2026-12-20

## A. Vendoring 候选表（版本/许可/实测静态体积 → 解锁能力）
测量方法：全部库在沙盘 Linux x64（gcc 14.2, -O2）静态编译实测 `.a/.o` 大小，作为 Windows x64 静态链接代理值（MSVC 通常 ±20% 内）；版本/许可经 GitHub API 或原始文件核实。

| 库 | 版本 | 许可 | 静态体积 x64 | 解锁 |
|---|---|---|---|---|
| Capstone（仅 x86） | 5.0.9（6.0.0-α11 预发布） | BSD-3 | **2526KB** | 入口反汇编、循环模式、API 调用点静态检测 |
| libyara（含 pe/dotnet） | 4.6.0 | BSD-3 | **1058KB** | 完整 YARA 引擎（对比自研 yara_lite） |
| SQLite | 3.46.1 | Public Domain | **2478KB**（全功能；裁剪 FTS/RTREE 估 ~1.5MB 未验证） | 会话历史库+行为 DB |
| zstd 完整 | 1.6.0 | BSD-3（双许可 GPLv2 可选） | **1024KB** | 压缩嵌入 DB |
| **zstd 仅解压（单文件版）** | 1.6.0 | BSD-3 | **149KB** | 只读解压嵌入 DB——强烈推荐 |
| lz4（仅 lib/） | 1.11.1 | **BSD-2（仅 lib 目录；仓库其余 GPL-2+ 勿动）** | 264KB | 备选压缩 |
| PCRE2（8-bit 无 JIT） | 10.50 | BSD-3 WITH exception | **592KB** | 规则正则（JSON 规则+通配可暂缓） |
| TLSH | 4.12.1 | **Apache-2.0 OR BSD 双许可任选** | **123KB（C++！）** | 模糊哈希聚类；⚠ C++ 运行时（MinGW 静态 libstdc++ 约 +1-2MB）→ 建议纯 C 复刻核心 |
| cJSON | 1.7.19 | MIT | 36KB | JSON 规则/报告 |
| jsmn | 1.1.0 | MIT | ~0（头文件内联） | 零依赖 JSON（与 cJSON 二选一） |
| ssdeep | 2.14.1 | **GPL-2.0（核实）** | 不可用 | **GPL ⇒ Apache-2.0 项目不可 vendor**；只可借鉴思想（用 TLSH 替代） |
| EMBER | 2018 数据集 | **AGPL-3.0（代码）** | 不可用 | 特征集蓝本（思想可复刻，代码不可搬） |

**15MB 预算核算**：引擎 ~1MB + Capstone 2.5 + libyara 1.05 + SQLite 2.5 + zstd-dec 0.15 + TLSH 0.12 + 规则库（capa-rules 全库 1056 条 repo ~3.6MB，自建子集 1-2MB）≈ **8.3-10.3MB**，留足 30% 余量。✅

## B. 创新点排序（影响/成本，全部一手核实）

1. **Malware-to-image 可视化（零依赖）**：PE 渲染灰度 byte-plot+字节熵热图。Nataraj 2011 "Malware Images: Visualization and Automatic Classification"（VizSec'11, DOI 10.1145/2016904.2016908, GIST+kNN）；字节熵直方图 Saxe & Berlin 2015（MALWARE'15, DOI 10.1109/MALWARE.2015.7413680）。GUI 一屏双图=高冲击低成本。
2. **家族聚类面板**（批量模式）：TLSH+imphash+import 集 Jaccard 分组。先例：VirusTotal 官方 File similarity search（docs.virustotal.com 一方页面核实）。ssdeep GPL 不可搬 → TLSH 替代。
3. **capa 式能力规则+ATT&CK 内联**：规则 meta 内联 `att&ck: [T1059.003]`（capa README 示例核实）。**ATT&CK STIX enterprise-attack.json 实测 55.3MB（v18.0=50.8MB）⇒ 整库嵌入被否决**；内联 ID 是唯一便宜路径，技术名做静态映射表（几 KB）。
4. **行为 DNA 指纹**（疑似真空白创新位）：事件序列归一化 n-gram+滚动哈希 → "behavior hash"，跨运行 diff+跨样本聚类。学术先例：Forrest et al. 1996 "A sense of self for Unix processes"（IEEE S&P'96, DOI 10.1109/SECPRI.1996.502675）；Pektaş et al. 2017 运行时行为家族分类（JSA）。**主流工具无紧凑行为哈希产品化（未见反例，标注：未发现先例）**。
5. **FLOSS 式栈字符串静态检测（C-only 路线）**：FLOSS=函数级模拟（vivisect）4 类字符串（static/stack/tight/decoded）。C 路线：Capstone 扫"写栈循环+异或基址"模式（免模拟），成本中、收益中高。
6. **S5 内存扫描（pe-sieve 蓝图）**：pe-sieve **BSD-2-Clause** v0.4.1.1，检出 inline hooks/Process Hollowing/Doppelgänging/Reflective DLL Injection/shellcode/内存 patch；DLL API；底层 libPEConv。检查清单：模块外 RWX+MZ 扫描、PEB vs 已加载模块差集、入口点出镜像、内存 PE 重定位不匹配、代码页 vs 磁盘哈希差（完整参数表 wiki 环境不可达→细项未验证）。
7. **UX 模式照抄清单（核实）**：Procmon Tools→Process/File Activity Summary 聚合表；any.run 进程树+Advanced Process Details 弹卡（官方博客）；VT popular_threat_classification/suggested_threat_label 信誉卡；pestudio 每节熵列。**import×entropy 2D 散点无已验证先例→可作自创创新点**。

## C. ML 路线结论与证伪
- MalConv（Raff et al., AAAI-18 workshop, arXiv 1710.09435）原始字节深度网络——离线 15MB 内不现实，**跳过**；可行 = EMBER 式手工特征+小逻辑回归评分器。EMBER v2 特征分组（源码核实）：general 10/header 62/section 255/imports 1280/exports 128/data-dir 15/字节直方图 256/字节熵 256/strings 104（合计 2366；58 头特征是 v1 数）。
- **证伪**："MCVD" 恶意软件论文不存在（Crossref 只命中光纤领域）；"BANDAL" 非恶意软件技术（无关作者姓氏）。Capstone `CAPSTONE_X86_REDUCE` 缩减模式 5.0.9 实测编译失败（BND*/MPX 打印表缺失）——勿依赖。

## 来源
GitHub: capstone-engine/capstone · VirusTotal/yara · trendmicro/tlsh · ssdeep-project/ssdeep · hasherezade/pe-sieve · mandiant/flare-floss（theory.md）· mandiant/capa + capa-rules · elastic/ember · facebook/zstd · lz4/lz4 · PCRE2Project/pcre2 · DaveGamble/cJSON · zserge/jsmn · mitre-attack/attack-stix-data；sqlite.org（Public Domain）；DOI: 10.1145/2016904.2016908、10.1109/MALWARE.2015.7413680、10.1109/SECPRI.1996.502675；arXiv 1804.04637、1710.09435；Pektaş et al.（ScienceDirect S2214212617301643）；docs.virustotal.com（file-similarity-search、popular_threat_classification）；any.run 官方博客（process-tree-analysis、8-malware-sandbox-features）。测量脚本与产物在 /home/z/measure*/（可复跑验证）。
