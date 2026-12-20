# 研究笔记 S1：PE 静态分析 — 已核实 2026-12

## A. 高价值字段与可疑指标（含 pestudio 级 indicator 逻辑）

| 字段 | 产出 | 指标逻辑 |
|---|---|---|
| Rich header（DOS stub 区，`DanS`…`Rich`） | 编译指纹：记录 XOR 编码（密钥=Rich 后 dword，兼作 DOS 区校验和——校验失败=篡改/重打包信号）；解码条目 (product_id, build_id, count)；comp_id.txt 社区表 4089 条映射工具链 | 缺失（非 MSVC 不发）；单头多工具链=改写/拼接 |
| TLS 目录 (dir 9) | 回调数组在 OEP **之前**执行 | 非空回调表本身即 pestudio 级指标 |
| Debug 目录 (dir 6) | CODEVIEW(2)/COFF/REPRO/VC_FEATURE/POGO；`RSDS`=GUID+age+**PDB 路径泄露** | PDB 暴露 `D:\workspace` 用户目录；release 带调试信息 |
| Overlay | 最后节 raw 末尾之后的字节 | **计算前须减去证书表**（DIE 同款处理）；大 overlay=内嵌载荷 |
| 节特征 | EXECUTE 0x20000000 / READ 0x40000000 / WRITE 0x80000000 | RWX=自修改节；raw=0+页对齐 vsize=脱壳 stub 形态 |
| 入口点 | | 不在 .text / 在最后节 / 不在任何节（blint 命名指标） |
| 导入表 (dir 1) + 延迟导入 (dir 13) | DLL+函数清单 | 仅序号导入（pestudio 指标；稳定序号表仅 ~6 个 DLL）；API-set 名解析 |
| .NET (dir 14, COR20) | ECMA-335 元数据流（`#~`/`#Strings`/`#Blob`/`#US`）**免 CLR 宿主即可解析**：程序集身份、AssemblyRef→依赖清单、ImplMap→P/Invoke（托管导入表）、入口 token、强名、单文件包 manifest、RTR vs NativeAOT 形态 | 强名≠Authenticode（勿合并）；延迟签名/零签名区 |
| 证书表 (dir 4) | Authenticode（文件指针非 RVA，不载入内存） | 见 E |

## B. "调用文件"解析（已核实的文档化搜索顺序）
安全 DLL 搜索模式（默认）：1. `.local` 重定向 → 2. API sets → 3. SxS manifest → 4. 已加载模块 → 5. **KnownDLLs** → 6. 应用目录 → 7. system32 → 8. 16位系统目录 → 9. Windows 目录 → 10. **当前目录** → 11. PATH。`LoadLibraryEx(LOAD_WITH_ALTERED_SEARCH_PATH)` 把步骤6换成加载模块所在目录。
劫持审计逻辑：导入 DLL 非 KnownDLL/API-set，且解析会落到用户可写位置（当前目录/PATH 用户项/可写的应用目录）→ 标记（MS 命名"DLL preloading/binary planting"）。
.NET Framework: app.exe.config `<probing privatePath>`；Core/5+: deps.json（blint 作为依赖叠加层消费；精确语义未验证）。
导出转发器坑：转发 RVA 指向导出区内=转发串 `DLL.name` / `DLL.#ordinal`；序号转发需目标 DLL 的序号→名称映射（稳定快照仅 ws2_32/mpr/oleaut32/shlwapi/netapi32/wsock32）；环限制；api-set 经 schema 快照解析到宿主 DLL。

## C. 工具景观（许可/语言/借鉴点）

| 工具 | 许可/语言 | 借鉴 | URL |
|---|---|---|---|
| pestudio | 免费闭源 | 指标清单全集（TLS 回调/序号导入/overlay/熵/imphash/自修改节/.NET 元数据/伪造导入） | winitor.com |
| PE-bear | GPL-2.0 / C++ | 头树 UI、每节熵列 | github.com/hasherezade/PE-bear |
| DIE-engine | **MIT** / C++ | .sg 签名规则（JS 风格 DSL over PE API）；启发式（见 D） | github.com/horsicq/DIE-engine |
| LIEF | Apache-2.0 / C++ | 完整 PE 解析参考 | github.com/lief-project/lief |
| pefile | MIT / Python | 常量/行为参考 | github.com/erocarrera/pefile |
| capa | Apache-2.0 | **YAML 规则格式**：meta{namespace, scopes, att&ck:[...], examples}+features{or/and, api:, string:, number:}；ATT&CK 映射即规则元数据 | github.com/mandiant/capa |
| YARA | BSD-3 / C | 从零 C 实现的实用子集规范：文本/十六进制串、布尔条件、filesize、pe.machine/sections[].name/characteristics、pe.imports(dll,name)、pe.rich_signature.toolid、pe.pdb_path、pe.timestamp、pe.overlay、math.entropy(off,size) | github.com/VirusTotal/yara |

## D. 加壳/混淆启发式（阈值均为已验证）
- 熵 > **7.4**（DIE 实测规则；≥0x1000 字节节、raw 数据、证书扣除外）；YARA 文档示例用 ≥7；民间 6.8-7.0 未验证（不用）
- 节名 UPX0/UPX1/UPX2（DIE 规则字面检查）；`UPX!` magic（PE.findString 前 1024 字节）
- 入口在最后节 + UPX0 FileSize==0
- 导入精简：1-7 个导入且限于 LoadLibraryA/GetProcAddress/VirtualAlloc/VirtualProtect/VirtualFree/ExitProcess 集
- blint 布局事实词表：entry_point_outside_text / in_last_section / outside_any_section 等

## E. Authenticode 验证（原生 C 路径，PowerShell 源为可运行参考实现）
1. `WinVerifyTrust` + `WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}` + `WINTRUST_DATA`/`WINTRUST_FILE_INFO`；结果映射：TRUST_E_NOSIGNATURE→未签名，TRUST_E_BAD_DIGEST→文件被改…
2. 签名者/时间戳提取：`WTHelperProvDataFromStateData(hWVTStateData)` → `WTHelperGetProvSignerFromChain` → `WTHelperGetProvCertFromChain` → `pCert`=签名者 CERT_CONTEXT；csCounterSigners==1→时间戳证书；`CertGetNameString(CERT_NAME_SIMPLE_DISPLAY_TYPE)` 渲染主体。备选：`CryptQueryObject` 取证书存储+消息
3. **目录签名**（Windows 系统二进制无内嵌签名）：PowerShell 用 Microsoft.Security.Extensions（.NET 包，纯 C 不可用）；纯 C 候选=CryptCATAdmin* 家族（规划中标注为待验证项，v1 先报"catalog-signed 未验证"）。WintrustGetSignatureSettings 无公开文档（不用）
⚠️ 注意：cff-explorer.com 是仿冒域（作者 ntcore.com 告示），勿引勿链。

（来源：Microsoft Learn PE format/DLL search order/WinVerifyTrust、repnz 无关、owasp-dep-scan/blint METADATA.md、DIE-engine 规则库、mandiant/capa、VirusTotal/yara 文档、PowerShell Authenticode.cs——代理原始摘要含完整 URL 清单。）
