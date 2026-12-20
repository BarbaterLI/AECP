# AECP 总体详细规划 v1.1（审计整改版）

> repo: github.com/BarbaterLI/AECP · Apache-2.0 · 定稿 2026-12-20
> v1.0→v1.1：整合外部设计审计 16 项发现（Critical 1 / High 4 / Medium 7 / Low 4）：P0/P1 全部关闭、P2 落位为设计条款；逐项对照见附录 C。v1.0 归档于 download/（仅作历史参考，以本文档为冻结基线）。
> 基于三路深度研究（研究笔记见附录 B），关键事实经一手来源核实；常量表自 v1.1 起统一采用"研究结论 / 运行时探测 / fallback"三列口径（AUD-06）。

---

## 0. 使命与红线

**一句话**：单包分发、用户态、防御性的 Windows 程序分析器——用户"正在使用某个程序"时，能看清它**是什么**（静态体检）、**调用了哪些文件**（依赖图+劫持审计）、**实际在做什么**（行为时间线）。

三界面一引擎：CLI（管道/脚本/CI）、WebUI（浏览器实时时间线）、Win32 原生 GUI（纯 Win32 API）。

**红线（v1 明确不做）**：内核驱动、EDR 对抗、脱壳密码恢复、自动还原源码、云沙箱上传样本、多机分布式。
**轻量红线**：除系统 DLL 外零依赖；**单包分发**（一个 zip：aecp.exe + aecp-gui.exe + aecp-agent.dll + 内嵌 WebUI 页面）；核心二进制预算 <3MB（CI 断言超 4MB fail，见 §11）；无 .NET/Python/WSL 依赖；本地闭环不联网。
（v1.0 的"单文件"表述与四产物事实冲突，v1.1 起改为"单包分发"——AUD-10.1）

## 0.5 安全使用边界 ⚠️（新增 · 审计 AUD-01 Critical）

**AECP 是分析器，不是沙箱。** "伴随运行"= 让样本**真实执行**：真实的文件写入、注册表修改、网络外连。AECP 只观测、不拦截、不回滚。

使用规约（产品与文档双重承诺）：
1. **未知/来路不明的样本，请在虚拟机或隔离环境中伴随运行**。宿主机上伴随运行的前提是你已通过静态体检判定其低风险。
2. **推荐工作流：先静态体检 → 低风险 → 再伴随运行**。静态风险分达"高"（≥2 条 high 指标或壳识别高危）时，UI **不提供一键伴随**（按钮灰置+文案"请在隔离环境中运行"）。
3. UI 三处固定警示：Session 面板、伴随运行确认对话框（需勾选"我理解该程序将真实执行并产生真实副作用"）、每份报告页脚（"本报告由观测工具生成，非安全保证"——联动 R20）。
4. **伴随前基线记录**（只记录、不阻止）：持久化位置快照（Run/RunOnce 键、启动文件夹、已装服务列表、计划任务名集合）+ 常见落盘目录枚举；伴随结束后 diff 出**"实际副作用对照"**节进报告（与 ETW 事件流互证）。

## 1. 用户画像与核心场景

| 画像 | 场景 | 使用路径（v1.1 修订：先静态后动态） |
|---|---|---|
| A 普通用户 | 双击来路不明的 setup.exe 前想知道风险 | `aecp check suspicious.exe` 或 GUI → 体检报告+风险分 → 低风险且理解 §0.5 警示后 → "伴随运行"看实际行为；高风险则按 §0.5 规约 2 灰置 |
| B 开发者/逆向爱好者 | 查 PE 结构、依赖、加壳、API 行为 | CLI 全量 dump + WebUI 时间线深挖 + agent trace（v1.x） |
| C 安全分析员 | 批量体检+报告留档 | `aecp batch *.exe --json` / HTML 报告（ATT&CK 映射 v1.1） |

三场景共底：同一 libaecp 引擎、同一 NDJSON 事件流、同一报告 schema。

## 2. 总体架构

### 2.1 进程模型
```
aecp.exe        引擎+CLI+WebUI 宿主（SUBSYSTEM:console）
aecp-gui.exe    Win32 原生界面（同一 libaecp 静态库，SUBSYSTEM:windows）
aecp-agent.dll  进程内代理（注入被分析进程，v1.x 实验性、默认关闭——见 §2.4）
webui/index.html 单文件自包含页面（嵌入 aecp.exe 资源段）
```
分发形态=单 zip 四产物（§0）。

### 2.2 数据流（含背压，AUD-03）
```
观测源 ─归一化→ [用户态有界队列+丢弃计数] ─┬→ CLI tail
 静态 PE 解析                                ├→ WebSocket 微批推送 → WebUI 时间线
 ETW(文件/注册表/网络/DNS/进程)               ├→ Win32 GUI 虚拟列表
 进程内 agent (v1.x)                         └→ .aecp 落盘（独立线程顺序写）
快照 diff                                      汇总 → JSON/HTML 报告（脱敏选项 AUD-09）
```

### 2.3 权限模式（两级）
- **基础模式**（无管理员）：静态全功能 + 动态降级（Toolhelp 轮询 + IP Helper TCP/UDP 表快照 diff + agent 同完整性级进程）
- **增强模式**（管理员或 Performance Log Users 组）：ETW 系统 logger 全套——UI 一键提权重启（UAC）
- 研究结论：ETW 系统 logger 会话控制需管理员/Performance Log Users/系统服务（Microsoft Learn StartTraceW，2026-12 核实）；Procmon v4.2 走内核驱动 PROCMON26.SYS，我们用 ETW 拿等价遥测免驱动

### 2.4 交付范围边界（新增 · 审计 AUD-05）

| 能力 | v1.0 首发 | v1.x 后续 |
|---|---|---|
| CLI 全量：静态体检+依赖/劫持审计+时间线（ETW/降级） | ✓ | — |
| WebUI（Overview/Timeline/Deps/Strings/Report） | ✓ | — |
| Win32 GUI **最小集**（vlist+深色+Session 面板+3 tab） | 力争随 v1.0 发布；质量不达标滑入 v1.0.x，**不阻塞 v1.0**（CLI+WebUI 为 v1.0 验收底线） | 完整版（火焰图 tab 等） |
| aecp-agent.dll 注入与 API 级追踪 | — | v1.1（实验性、默认关） |
| capa_lite / ATT&CK 映射 | — | v1.1 |
| .NET 深度（bundle manifest / RTR / NativeAOT 形态） | 标"未支持" | v1.1+ |
| S15 逐模块暂停检查点 | 移出 v1.0 黑科技表 | v1.1 候选（附设计：agent 在 LdrDllNotification 回调中对目标 SuspendThread，模块加载即暂停，UI 逐个放行/超时自动恢复——落地前补完整设计） |
| S2 InstrumentationCallback | — | v1.1 灰度（三重隔离要求见 §6.2） |

> 与审计建议的差异说明：审计建议 GUI 一并标注 v1.x。本规划保留 GUI 最小集在 v1.0（力争项、可滑落），理由是"WebUI+WindowsAPI GUI"为原始产品需求硬约束；Agent/capa/.NET 深度/S15 按审计划出首发。此取舍显式记录，供 M0 冻结时最终定夺（联动 §16 Q5）。

## 3. 目录与模块职责（逐文件）

```
AECP/
├── Makefile                    # 纯 GNU Make：linux-native(测试) / cross-x64 / clean / test / dist
├── NOTICE                      # 第三方版权声明（MinHook BSD-2 等，AUD-11）
├── src/libaecp/
│   ├── util/   arena.[ch] strbuf.[ch] hm.[ch] fs.[ch] utf.[ch] log.[ch] jsonw.[ch]（职责同 v1.0）
│   ├── pe/     pe sections imports exports tls debug_dir rich overlay resources dotnet strings entropy packer hashes
│   │           # dotnet.c v1.0 范围：COR20 头+is_managed+AssemblyRef+ImplMap+入口 token（bundle/RTR/NativeAOT 标未支持——AUD-05）
│   │           # strings.c 增：sensitive 分类标签+默认掩码渲染（AUD-09）
│   ├── depend/ resolve graph hijack
│   │           # resolve.c 输出加 confidence 字段+assumptions[]（AUD-07）
│   ├── rules/  yara_lite.[ch] rules/*.json      # capa_lite/attck → v1.1（AUD-05）
│   ├── dyn/    launcher job etw providers events snap netinfo winver
│   │           # etw.c 增：缓冲参数配置+丢失事件计数（AUD-03）；launcher.c 增：基线记录钩子（AUD-01）
│   ├── report/ report html                       # html.c 增：脱敏导出开关+页脚警示（AUD-01/09）
│   ├── web/    http ws pages                     # http.c 增：Host/Origin 校验+token 生命周期（AUD-02）
│   └── win/    gui/main vlist dark timeline statics depgraph session
│               # dark.c 增：Win10 20H1+ 分支探测链（AUD-10.5）；session.c 增：风险确认勾选+灰置逻辑（AUD-01）
├── src/aecp/main.c             # CLI：check/depend/monitor/report/serve/batch/attach
├── src/aecp-gui/main.c
├── src/agent/  agent iatguard ldrnot instr_cb inlinehook memscan stacksample   # v1.1 构建（M6）
├── webui/index.html            # 增：归因标识渲染（AUD-08）、采样横幅（AUD-03）、敏感掩码（AUD-09）
├── tests/      unit_* golden samples.mk test_redact.c test_backpressure.c（新增）
├── tools/      cross-install.sh wine-smoke.sh redir.c size-assert.sh license-check.sh（新增，AUD-11/17）
└── .github/workflows/ci.yml    # +体积断言+license 检查任务
```
依赖决策不变：MinHook v1.3.4（BSD-2）vendor 进树 `third_party/minhook/`（NOTICE 履约）；Detours v4.0.1（MIT）仅参考、无代码复制（M6 复查义务，AUD-11）。

## 4. 静态分析子系统（`aecp check FILE`）

### 4.1 解析输出（JSON pe 段）
同 v1.0 字段集；修订：strings[] 增加 `sensitive` 布尔与掩码渲染规则（用户目录样式/凭据样式/带 token 的 URL/命令行密码样式 → 报告默认掩码 `C:\Users\***\…`，本地会话可开关显示完整，导出默认掩码——AUD-09）。

### 4.2 指标引擎（规则化；枚举与命名规范化 · AUD-14）
指标 `{id, severity, desc_zh, desc_en}`，其中：
- severity 枚举固定：`info | low | medium | high`（闭集，报告与 UI 联动色阶）
- id 命名空间：`AECP-<域>-<三位序号>`，域 ∈ `LAYOUT|SEC|IMPORT|TLS|DBG|DOTNET|SIG|STR|PACK|DEP`（如 AECP-SEC-001 = RWX 节）
指标内容同 v1.0（布局事实词表、Rich XOR 校验、TLS 回调、序号导入、overlay、PDB 泄露、时间戳冲突等）。

### 4.3 "调用文件"解析（`aecp depend FILE`）——静态**推断**，非事实判定（AUD-07 修订）
12 步文档化搜索顺序**模拟**；逐导入 DLL 输出 `resolved_path + confidence + assumptions[]`。明示未建模项（写入报告与 UI 文案）：manifest loadFrom 语义、SxS 细节策略、AppPath、SafeDllSearchMode 关闭态（按默认开启建模）。**劫持审计定位为启发式**：解析落点在用户可写位置（当前目录/用户 PATH 项/可写应用目录）→ 标记 `hijackable: heuristic`；`.local` 重定向/系统序号例外表照 v1.0。递归展开被调 DLL 导入+导出转发器（`DLL.name`/`DLL.#ordinal`——序号映射仅 6 个稳定 DLL 内嵌快照，其余标 unresolved）；api-set 经内嵌 schema 快照映射。产出：依赖图（JSON 边表+DOT）+劫持风险清单（含置信度列）。

### 4.4 壳识别（阈值=研究结论，DIE 实测规则）
同 v1.0：分节 Shannon 熵 **>7.4**（节≥0x1000 字节、原始数据、证书表扣除后）；UPX0/1/2 等节名集合；入口在最后节；UPX0 FileSize==0；`UPX!` magic；导入精简集；overlay 异常。综合评分→packer{names[], score, evidence[]}。

### 4.5 规则引擎（v1.0 单档 · AUD-05 修订）
- **yara_lite**（保留 v1.0）：YARA 文档化子集——`pe.machine/number_of_sections/sections[].name|characteristics/imports(dll,name)/rich_signature.toolid/pdb_path/timestamp/data_directories[n].virtual_address/overlay`、`math.entropy(off,size)`、`filesize`、ascii/wide/nocase 字符串、布尔表达式。内置规则 ~30 条。
- capa_lite / ATT&CK 映射 → **v1.1**（依赖规则包质量，与首发核心价值低耦合——审计结论采纳）。

### 4.6 Authenticode（Windows 版独有）
同 v1.0（WinVerifyTrust 全链+WTHelper 签名者/时间戳提取）；**catalog 纯 C 路径（CryptCATAdmin*）仍标"未验证"**，v1 报告输出"catalog-signed（未验证）"字样（R8 维持）。

## 5. 动态分析子系统（`aecp monitor FILE [-- args]` / `aecp attach PID`）

### 5.1 ETW 会话设计（增强模式）
会话/启停/过滤设计同 v1.0（会话名 `AECP-<8hex>`、REAL_TIME|SYSTEM_LOGGER_MODE、逐 Provider EnableTraceEx2、**PID 过滤经 EVENT_FILTER_TYPE_PID 内核侧下推**、每句柄专属消费线程、TDH 优先）。v1.1 新增两条强制实现要求：

**① 缓冲参数（AUD-03，研究建议值，运行时实测调优）**：
```
Wnode.BufferSize=64KB  MinimumBuffers=16  MaximumBuffers=128  FlushTimer=1s
（可配置项 --etw-buf/--etw-maxbuf/--etw-flush；真实安装器场景需实测调优——列入真机手测矩阵）
```
**② 常量三保险（AUD-06，R5 升格为强制）**：Provider GUID/Keyword/事件偏移一律走"TDH 动态获取 → 失败回落内嵌偏移表（标注核实时点）→ winver 探测选 schema 版本"链；实现时逐 Provider 实测字段，**不得把研究常量当圣旨**。

Provider 常量表（研究结论，2026-12 核实，编码需实测——附录 A 三列化）：Kernel-Process `{22fb2cd6-…}`（1/2 进程、3/4 线程、5/6 模块）、Kernel-File `{edd08927-…}`（12/14/15/16/19/22/26）、Kernel-Registry `{70eb4f03-…}`（opcode 32-46）、Kernel-Network `{7dd42a49-…}`（connect 含 PID+daddr+dport+失败尝试）、DNS-Client `{1c95126e-…}`（3006/3008，无 PID→推断归因）。命令行记录由启动器自记。

### 5.2 启动器（伴随运行）
v1.0 流程保留（CREATE_SUSPENDED→Job 附加 KILL_ON_JOB_CLOSE→PID 过滤生效→Resume→Wait→ExitCode，WerFault 关联）。v1.1 新增：**伴随前基线记录**（§0.5 规约 4：Run/RunOnce/启动文件夹/服务/计划任务+落盘目录枚举）→ 结束后 diff 生成"实际副作用对照"节（AUD-01）。**警示链**：Session 面板与确认对话框必须经过 §0.5 三处警示+勾选，才允许 Resume。

### 5.3 降级模式（无管理员）
同 v1.0：Toolhelp32 轮询（0x2/0x4/0x8，ERROR_BAD_LENGTH 重试）+ GetExtendedTcp/udpTable(TCP_TABLE_OWNER_PID_ALL) 前后差分（UI 注明精度差异：漏瞬态/失败连接）。

### 5.4 事件归一化与**背压设计**（AUD-03 新增）
统一事件→NDJSON（cat/op 词表对齐 Sysmon 分类学）。归因语义（AUD-08）：DNS 及一切时间关联类事件 detail 增加 `"attribution":"inferred"`；UI 渲染加角标（⧉），并发窗口冲突时文案降为"时间窗关联，可能误归因"。

背压链（四级，自动+可手动）：
1. **有界队列**：用户态环形队列默认 64K 事件（约 16-24MB，可配）；溢出**不静默**——按 cat/op 计数丢弃，记入 `dropped[]{cat,op,count}` 字段+errors[]；UI 顶部横幅"已丢弃 N 条（cat 分布）"。
2. **L1 合并**：事件率 >5k/s 时同类事件（同 cat+op+路径前缀）100ms 窗口聚合为计数行，UI 显示"×N"。
3. **L2 采样**：>20k/s 时保留首见+错误类+网络类，其余采样；UI 标"已采样"。
4. **L3 暂停**：UI 暂停按钮（仅计数不推送）；.aecp 落盘走独立线程顺序写，**落盘尽力而为+截断时在转储尾部记 marker 行**（不假装完整）。
WS 推送微批 100ms；GUI 渲染节流（虚拟滚动批量提交）。级别切换写入会话日志与报告。

## 6. 进程内代理 aecp-agent.dll（v1.x 实验性，默认关 · AUD-05）

### 6.1 装载（S4）+ 注入前探测（AUD-04 新增）
v1.0 机制保留：CREATE_SUSPENDED 子进程内改写替换导入表（分配在 EXE 模块 4GB 内）→ ResumeThread；已运行进程 CreateRemoteThread+LoadLibraryW；完整性约束（中 IL 不可注入高 IL）UI 明示。
**注入前探测（强制门）**：目标进程/镜像探测 CFG 状态（GetProcessMitigationPolicy / 镜像 IMAGE_DLLCHARACTERISTICS_GUARD_CF）+ 签名状态 + 自校验特征（Rich XOR 校验失败=改头、已知壳家族、CFGB 特征）→ 任一命中 → **降级"仅报告不注入"并提示原因**（不硬闯）。完整性/EDR 红色警示 UI 在位（R2/R13）。

### 6.2 观测件
- S1 IAT 页守卫：PAGE_GUARD 一次性警报+VEH 重布防+寄存器参数读取（零代码页写）——照 v1.0。
- S3 LdrRegisterDllNotification：**ntdll 的命名导出**（`GetProcAddress(ntdll, "LdrRegisterDllNotification")`，mingw 头无声明需手动 typedef；Reason LOADED=1/UNLOADED=2；回调在 loader 锁内→极简非阻塞）（v1.0 笔误"ntddll 序号导出"更正——AUD-10.4）。
- S2 ProcessInstrumentationCallback（v1.1 灰度）：机制照 v1.0（NtSetInformationProcess(40/0x28)、x64 Version=0、TEB 偏移、全寄存器保存 thunk）。**三重隔离要求（AUD-13）：独立编译开关（默认不编入）+ 真机矩阵验证（Win10 1809/Win11 各两 build）+ ≥72h 长测无崩溃；不进首发默认路径。**
- S5 RWX 巡检+PE dump、S6 采样火焰图、S21 硬件断点（Dr0-3/每线程 4 个/挂起后设置）、内联 hook（MinHook，`MH_ERROR_UNSUPPORTED_FUNCTION` 跳过+上报）——照 v1.0。

### 6.3 宿主↔代理通道
共享内存环形队列（CreateFileMapping 匿名段+事件通知），代理只写不阻塞；宿主排空→归一化（cat=api/mem）。

## 7. WebUI（`aecp serve` → http://127.0.0.1:17731，端口可配）

**本地服务安全边界（AUD-02 新增，全部强制实现）**：
1. **Host 校验**：仅接受 `Host: 127.0.0.1:<port>`（含 `localhost` 显式拒绝其他 Host 头——DNS rebinding 防护核心）。
2. **Origin/Referer 校验**：Origin 为空（同机工具直连）或等于自身来源 `http://127.0.0.1:<port>`，其余 403；**WS 升级握手同规则复核**（Host+Origin+token 三验，缺一即拒）。
3. **token 生命周期**：32 字节 `BCryptGenRandom`；仅用于**首次**导航（URL 一次性），首次响应即换发会话凭据（HttpOnly Cookie 或 Authorization 头），后续请求不再接受 URL token；token 不写日志、不回显到错误页（错误页统一"未授权"，无差异信息）；启动打印时附文案"勿分享含 token 的链接"。
4. 端口探测防御：非本机地址绑定即 fail-fast；连接建立后未在 5s 内完成鉴权即断开。

页面（单文件 index.html，内联 CSS/JS 零依赖）：Overview（风险分+指标+哈希+签名）/ Timeline（虚拟滚动 1e5 行、cat/op/pid/路径过滤、**推断归因角标 AUD-08、丢弃/采样横幅 AUD-03**）/ Dependencies（自绘 SVG 交互图+劫持高亮+置信度列）/ Strings（**敏感默认掩码 AUD-09**）/ Report（HTML 报告预览+下载，**脱敏导出开关**）。页脚固定 §0.5 警示语。

## 8. Win32 GUI（aecp-gui.exe）

纯 Win32+公共控件 v6，零 C++/MFC/ATL（manifest 依赖串照 v1.0）。
- vlist 通用件：LVS_OWNERDATA+LVN_GETDISPINFO+LVN_ODCACHEHINT（"millions of items"）；排序自实现比较回调；**LVS_OWNERDATAFIXED 不存在（勿用）**。
- **深色模式（AUD-10.5 修订）**：探测链 `DWMWA_USE_IMMERSIVE_DARK_MODE=20`（MS 现行文档载 Win11 22000+；Win10 18985+/20H1 起值 20 亦有效——审计确认口径，运行时实测）→ 失败回落尝试值 19（Win10 18985 前）→ 再失败回退浅色。uxtheme 序数族照 v1.0（135/133/132/136/104，GetProcAddress 按名）。WM_SETTINGCHANGE 跟随系统切换。
- 图标 LoadIconWithScaleDown；DPI Per-Monitor V2 清单声明。
- **Session 面板（AUD-01）**：浏览 exe/参数/env/cwd/提权复选/agent 开关（红警示）；静态风险分"高"→ 伴随按钮灰置+隔离环境提示；确认对话框含"我理解该程序将真实执行"勾选。
- 脱敏：命令行/字符串渲染与 WebUI 同一套掩码规则（AUD-09）。

## 9. 数据契约

**权威源声明（AUD-10.3）**：`pe` 段为权威数据源；顶层 `imports/sections` 仅为便捷聚合（消费方应读 pe 段；两者由同一序列化器生成，不一致视为 bug）。

NDJSON 事件行（含新增字段）：
```jsonc
{"seq":N,"ts":"RFC3339","pid":P,"tid":T,"cat":"file|registry|process|thread|image|net|dns|api|mem|env|handle|sys",
 "op":"…","path":"…","detail":{…},"attribution":"direct|inferred"}   // attribution: AUD-08
```
静态报告顶层（节选，完整同 v1.0 §9）：
```jsonc
{"schema":"aecp-report/1","file":{…},"pe":{… /*权威*/},
 "dlls":[{"name":"x.dll","resolved_path":"…","confidence":0.8,"assumptions":[…],"hijackable":"heuristic|no|yes-hit"}],
 "indicators":[{"id":"AECP-SEC-001","severity":"info|low|medium|high","desc_zh":"…","desc_en":"…"}],
 "strings":[{"s":"…","cls":"…","sensitive":false}],
 "side_effects":{ /* 伴随运行基线 diff——AUD-01 */ },
 "dropped":[{"cat":"file","op":"write","count":37}],   /* 背压丢弃——AUD-03 */
 "errors":[…]}
```
WS 协议：`hello{token}`（**握手三验后**）→`snapshot`→`event`*（微批）→`query/resp`；`.aecp` 转储=头（魔数+版本+时间+目标命令行）+NDJSON 追加区（纯文本可 grep）+截断 marker（L3 时）。

## 10. 黑科技清单（v1.0 定稿 **22 项**；S15 移出至 v1.1 候选 · AUD-05）

| # | 技术 | 原理要点（研究结论，编码需实测） | 成本 | 风险/兜底 |
|---|---|---|---|---|
| S1 | IAT 页守卫追踪 | PAGE_GUARD 一次性警报+VEH 重布防，零代码页写 | 中 | 限速；兜底=内联 hook |
| S2 | InstrumentationCallback | NtSetInformationProcess(40)、x64 Version=0、TEB 偏移、全寄存器 thunk | 高 | **三重隔离强制（§6.2）；默认不编入** |
| S3 | LdrDllNotification | **ntdll 命名导出**，手动 typedef | 低 | loader 锁内非阻塞 |
| S4 | 暂停态导入表替换注入 | CREATE_SUSPENDED+4GB 内分配改导入表 | 中高 | **注入前探测门（§6.1）；完整性/EDR 警示；默认关** |
| S5 | RWX 巡检+PE dump | VirtualQuery 扫描+MZ 探测 | 中 | 兜底=仅报告不 dump |
| S6 | 调用栈采样火焰图 | 周期 RtlCaptureContext+走栈 | 中 | 帧损坏→跳过 |
| S7 | 快照 diff | Toolhelp+TCP 表前后差 | 低 | 降级模式主力 |
| S8 | DLL 劫持审计 | 12 步搜索顺序模拟+可写性检查（**启发式+置信度**） | 低 | KnownDLLs 表版本化 |
| S9 | 熵热图+节异常 | Shannon 熵>7.4（DIE 实测规则） | 低 | — |
| S10 | Authenticode 链 | WinVerifyTrust+WTHelper 全链 | 低 | catalog 标未验证 |
| S11 | 字符串智能分类 | URL/reg/互斥体/PDB/壳串+**敏感标签掩码** | 低 | — |
| S12 | ATT&CK 映射 | capa 式规则 meta.att&ck（**v1.1**） | 低 | 规则包可更新 |
| S13 | Win32 深色模式 | DWMWA=20（**探测链 20→19→浅色**）+序数 135 族 | 低 | 探测回退 |
| S14 | WebUI 虚拟滚动 | 增量渲染 1e5 行 | 中 | — |
| S16 | 启动环境快照 | env/cwd/命令行/完整性/token | 低 | — |
| S17 | .NET 免宿主解析 | COR20+ECMA-335 基础流直读（**v1.0 基础集**） | 中 | 深度形态标未支持 |
| S18 | Rich header 指纹 | XOR 解码+comp_id 表 | 低 | — |
| S19 | 增强会话预设 | 一键提权全 ETW+缓冲预设 | 低 | — |
| S20 | 崩溃关联 | 退出码+WerFault 事件关联 | 低 | — |
| S21 | 用户态硬件断点 | Dr0-3/线程，无调试器合法 | 中 | 每线程 4 个上限 |
| S22 | ETW PID 过滤下推 | EVENT_FILTER_TYPE_PID 内核侧 | 低 | — |
| S23 | Wine 无头冒烟 CI | 交叉编译→wine 跑→断言 | 低 | GUI 无法验 |
| ~~S15~~ | ~~逐模块暂停检查点~~ | **移出 v1.0** → §2.4 v1.1 候选（附两行设计） | — | — |

## 11. 构建与工具链（沙盘实测通过）+ CI 断言（AUD-11/17）

构建链照 v1.0（mingw-w64 65MB+wine 112MB，三坑已固化 tools/；`make test/cross-x64/smoke/dist`）。v1.1 新增 CI 强制任务：
1. **体积断言**（`tools/size-assert.sh`）：aecp.exe >4MB → fail（预算 <3MB 目标值+1MB 余量；资源压缩 zres 优先、-Os、--gc-sections）。
2. **license 检查**（`tools/license-check.sh`）：third_party/ 内文件头版权声明齐全+NOTICE 与 vendor 清单一致 → 缆线扫描（reuse 规范的轻量替代：文件头 SPDX 标识核对）；Detours"仅参考"复审（M6：diff 确认无代码复制）。
3. NOTICE 文件义务：MinHook BSD-2 版权与免责声明全文保留。

## 12. 测试策略

v1.0 五层保留（Linux 原生单测/golden 回归/wine 冒烟/崩溃安全/真机手测）。v1.1 新增/模板化：
- **test_backpressure**：合成事件灌入（可配置速率 1k–50k/s）验证 L1/L2 降级、dropped 计数正确、UI 横幅触发。
- **test_redact**：敏感分类命中与掩码渲染、导出默认掩码（AUD-09 回归）。
- **真机手测矩阵模板（AUD-12，纳入 release checklist）**：

| 场景 \ build | Win10 20H1 | Win10 21H2 | Win11 22H2 | Win11 24H2 |
|---|---|---|---|---|
| ETW 增强（全 cat 事件到齐+缓冲实测调优） | ☐ | ☐ | ☐ | ☐ |
| 降级模式（轮询+TCP 表） | ☐ | ☐ | ☐ | ☐ |
| 深浅切换+跟随系统 | ☐ | ☐ | ☐ | ☐ |
| DPI 100/150/200%+多显示器 | ☐ | ☐ | ☐ | ☐ |
| 1e5 行虚拟滚动+过滤 | ☐ | ☐ | ☐ | ☐ |
| 提权 UAC 流+agent 警示（v1.x） | ☐ | ☐ | ☐ | ☐ |
| 输入法/中文路径/命令行 | ☐ | ☐ | ☐ | ☐ |
| 崩溃恢复（Job 收尸验证） | ☐ | ☐ | ☐ | ☐ |

## 13. 里程碑（v1.1 修订：范围重划+P0 验收挂钩；估时 27 人日）

**v1.0 首发线**：
- **M0 奠基（1 天）**：目录+Makefile+CI（含 **size-assert+license-check 两断言任务生效**——P0 关闭证据之一）+cross-install 参数化+wine 冒烟。**验收显式勾选审计 P0 项关闭证据**：☑ §0.5 安全边界章节入文档 ☑ §7 服务安全设计入文档 ☑ §5.4 背压设计入文档 ☑ CI 断言脚本在仓。（v1.0 基线冻结=本 v1.1 文档+本验收单）
- **M1 PE 解析（4 天）**：pe/ 全模块+strings（含敏感标签）+entropy+hashes+CLI `check`。验收：golden 对比+wine 冒烟。
- **M2 依赖+规则（2 天，AUD-05 削减）**：depend/(resolve+confidence/assumptions/graph/hijack)+dotnet **基础集**（is_managed+AssemblyRef+ImplMap+entry token）+yara_lite。~~capa_lite/attck~~（→v1.1）。验收：hijack 启发式在构造样本命中并带置信度。
- **M3 动态监视（4 天）**：dyn/ 全件+CLI monitor/attach+**背压链实现与 test_backpressure**。验收：降级模式 wine 可跑；真机矩阵"ETW/降级"两行绿。
- **M4 WebUI（3 天）**：http（**含 Host/Origin/token 全套 AUD-02 安全件**）+ws+页面（含归因角标/采样横幅/掩码）。
- **M5 GUI 最小集（4 天，力争随发可滑 v1.0.x）**：vlist+dark 探测链+3 tab+Session 面板（AUD-01 警示链+灰置）。
- **M7 首发打包（2 天）**：HTML 报告+脱敏导出+README（§0.5 规约进 README 首屏）+release zip。

**v1.x 线（首发后）**：
- **M6 Agent（6 天）**：S1/S3/S4 优先；**首任务=CFG×注入实验矩阵（AUD-04：开/关 CFG×有/无自校验 4 组，结论回写文档与风险册）**；S2/S5/S6 灰度后置（S2 三重隔离）。
- capa_lite/ATT&CK 规则包、.NET 深度、S15（补完整设计后）。

依赖链：M0→M1→M2→M3→{M4,M5}→M7；M6 独立于首发后启动。

## 14. 风险登记册（v1.1：R1–R9 照 v1.0 + 新增 R10–R20）

| # | 风险 | 概率/影响 | 缓解 |
|---|---|---|---|
| R1 | ETW 需管理员 | 确定/中 | 降级模式产品化 |
| R2 | agent 触发 EDR | 中/中 | 默认关+红警示+文档明示 |
| R3 | 未签名→SmartScreen | 确定/低 | README 解释+可选自签 |
| R4 | wine 下 ETW 不可验 | 确定/中 | 降级路径 wine 可测+真机矩阵 |
| R5 | ETW 字段漂移 | 低/中 | **三保险强制（§5.1②）** |
| R6 | S2 thunk 写错崩溃 | 中/高 | 三重隔离（§6.2）+M6 尾 |
| R7 | 沙盘磁盘 | 确定/低 | 工具链+wine≈180MB 充裕 |
| R8 | catalog 纯 C 未验证 | 中/低 | 报"未验证"字样 |
| R9 | MinHook vendor 体积 | 低/低 | 编译开关可剔除 |
| **R10** | **伴随运行样本真实副作用/用户误用**（AUD-01/16） | 确定/高 | §0.5 全套：警示+灰置+先静态后动态+基线记录+VM 建议 |
| **R11** | **ETW 事件率爆炸与丢事件无感知**（AUD-03） | 高/中 | §5.4 背压链：缓冲参数+有界队列+dropped 计数+L1-L3+横幅 |
| **R12** | **本地服务暴露（DNS rebinding/token 泄漏）**（AUD-02） | 中/中 | §7 三验+token 生命周期+fail-fast |
| **R13** | **S4×CFG/自校验交互**（AUD-04） | 中/高 | 注入前探测门+M6 实验矩阵+降级不注入 |
| **R14** | **.NET 深度范围蔓延**（AUD-05） | 确定/中 | v1.0 基础集硬边界（§2.4） |
| **R15** | **"已核实"常量时效性**（AUD-06） | 确定/中 | 三列口径+三保险强制 |
| **R16** | **许可证合规细节**（AUD-11） | 低/中 | NOTICE+CI license 检查+Detours 复审 |
| **R17** | **二进制体积超支**（AUD-10.2/11） | 中/低 | CI 体积断言（>4MB fail）+压缩 |
| **R18** | **GUI 测试矩阵腐化**（AUD-12） | 中/中 | 模板化+build 矩阵绑定+release checklist |
| **R19** | **敏感信息泄漏**（AUD-09） | 中/中 | 敏感标签默认掩码+脱敏导出+导出提示 |
| **R20** | **报告被当作安全背书/被伪造分享误导**（AUD-16） | 中/中 | 页脚免责+风险分语义说明（"分析结果非安全保证"）+文档明示 |

## 15. 开发规范

照 v1.0（C11/-Wall -Wextra -Werror/4 空格/snake_case/无 VLA/错误码集中/conventional commits/PR 必带测试）。v1.1 增：**NOTICE 维护义务**（vendor 变更同步）；报告 schema 变更需 golden 全量再生成+变更说明。

## 16. 开放问题（v1.1：加决策时限 · AUD-15）

| # | 问题 | 建议默认 | 决策时限 |
|---|---|---|---|
| Q1 | 最低支持面 | Win10 1809+ x64-only（**影响交叉目标与工具链，必须先定**） | **M0 冻结前** |
| Q4 | agent 是否随包安装 | 装而禁用（**影响 zip 结构**） | **M0 冻结前** |
| Q2 | 界面语言 | 键面中英双语、报告模板双语 | M2 前 |
| Q3 | 发布渠道 | GitHub Releases 单 zip | M2 前 |
| Q5（新增） | GUI 最小集是否留在 v1.0（§2.4 差异说明） | 留（力争项，可滑落） | M0 冻结前 |

## 附录 A：常量速查表（v1.1 三列口径 · AUD-06）

> 措辞统一为"研究结论（2026-12 核实）"；**编码时逐项实测**；运行时一律走 TDH 优先→偏移兜底→winver 探测链。

| 常量 | 研究结论（2026-12 核实） | 运行时探测 / fallback |
|---|---|---|
| ETW Provider GUID×5 与 Keyword/事件表 | repnz manifests+Learn（笔记 D1） | TDH 动态→内嵌偏移表→winver 选版本 |
| `EVENT_TRACE_REAL_TIME_MODE 0x100` / `SYSTEM_LOGGER_MODE 0x02000000` | Learn 文档 | 直接用（API 语义稳定） |
| ETW 缓冲参数 64KB×16..128/1s | **研究建议值** | 实测调优（真机矩阵） |
| `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 0x2000`、`CREATE_SUSPENDED 0x4` | Learn 文档 | 直接用 |
| `STATUS_GUARD_PAGE_VIOLATION 0x80000001` | Learn 文档 | 直接用 |
| `ProcessInstrumentationCallback 40`（x64 Version=0）、TEB 0x2D0/0x2D8/0x2E0/0x2EC | phnt/winternl/cirosec 三方一致 | **TEB 偏移按 build 探测**；S2 不入首发 |
| `LDR_DLL_NOTIFICATION_REASON_LOADED 1/UNLOADED 2` | MS devnotes | 直接用 |
| `DWMWA_USE_IMMERSIVE_DARK_MODE 20` | MS 现行文档载 Win11 22000+；Win10 18985+ 亦有效（审计口径） | **探测链 20→19→浅色** |
| uxtheme 序数 132/133/135/136/104 | ysc3839 参考实现 | GetProcAddress 失败即浅色 |
| `LVS_OWNERDATA 0x1000` | MS 文档 | 直接用 |
| 熵阈值 7.4 | DIE 实测规则 | 规则可配 |
| `WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-…}` | Learn+PowerShell 源 | 直接用 |

## 附录 B：研究笔记索引

notes/research-static.md（PE 静态全景）· notes/research-etw.md（动态监测）· notes/research-agent-gui-build.md（进程内技巧/Win32/构建链实测）· notes/plan-skeleton.md（历史骨架）。三份笔记含完整来源 URL。

## 附录 C：审计整改对照表（AUD-01 … AUD-16）

| 发现 | 级别 | 整改落位（v1.1） | 状态 |
|---|---|---|---|
| AUD-01 伴随运行副作用未声明 | Critical | §0.5 新章节（四规约）+§5.2 基线记录+§8 Session 面板+R10 | **文档层已闭；UI 实现随 M3/M5** |
| AUD-02 本地服务安全不足 | High | §7 安全边界四条（Host/Origin/WS 三验/token 生命周期）+R12 | 已闭（设计）；实现随 M4 |
| AUD-03 ETW 背压缺失 | High | §5.1①缓冲+§5.4 背压链四级+dropped 字段+R11 | 已闭（设计）；test_backpressure 随 M3 |
| AUD-04 S4×CFG 交互 | High | §6.1 注入前探测门+M6 首任务实验矩阵+R13 | 已闭（设计）；实验随 M6 |
| AUD-05 范围蔓延 | High | §2.4 交付边界表（GUI 差异说明+Q5）+§4.5/§10/§13 削减 | 已闭 |
| AUD-06 常量时效性 | Medium | 附录 A 三列化+§5.1②三保险强制+R15 | 已闭 |
| AUD-07 搜索顺序措辞绝对化 | Medium | §4.3 置信度+assumptions[]+heuristic 标注 | 已闭 |
| AUD-08 DNS 误归因 | Medium | §5.4 attribution 字段+§7/§8 角标+冲突降级文案 | 已闭 |
| AUD-09 敏感泄漏 | Medium | §4.1 sensitive 标签+§7/§8 掩码+脱敏导出+R19 | 已闭（设计）；test_redact 随 M1/M7 |
| AUD-10 五项内部不一致 | Medium | §0 单包+§9 权威源+§6.2/S10 ntdll 修正+§8 Win10 分支+体积 §11 | 已闭 |
| AUD-11 许可/体积 CI | Medium | §11 两断言+NOTICE+R16/R17 | 已闭（设计）；CI 生效随 M0 |
| AUD-12 GUI 测试矩阵 | Medium | §12 模板表+release checklist+R18 | 已闭 |
| AUD-13 S2 隔离 | Low | §6.2 三重隔离+§10 S2 行+R6 强化 | 已闭 |
| AUD-14 schema 语义 | Low | §4.2 枚举+id 命名空间+desc_zh/en | 已闭 |
| AUD-15 开放问题时限 | Low | §16 决策时限表（Q1/Q4/Q5=M0 前） | 已闭 |
| AUD-16 使用侧风险 | Low | R20（页脚免责+背书误用） | 已闭 |

**关闭声明**：P0 三项（AUD-01/02/03）文档层全部关闭；其 CI 断言与代码实现分别挂钩 M0/M3/M4/M5 验收（M0 验收清单已显式列 P0 证据勾选）。P1/P2 全部落位为设计条款或里程碑任务。本文档 v1.1 可作为 v1.0 基线冻结依据。
