# 研究笔记 T1：进程内追踪黑科技 + 纯Win32 GUI + 交叉构建链 — 已核实 2026-12-19

## A. Hook 库

| | Microsoft Detours | MinHook |
|---|---|---|
| 许可 | **MIT**（LICENSE.md 确认） | **BSD-2-Clause** |
| 版本 | v4.0.1（2018 tag，repo 2026-12 仍活跃） | v1.3.4（2025-03） |
| MinGW 支持 | 源码分发，可交叉编译 | **v1.3.2 起 MinGW 支持** |

内联 hook vs IAT hook 权衡（分析代理视角）：
- 内联（Detours/MinHook）：改目标函数前几字节（trampoline+指令搬迁）→ 覆盖**进程内所有**调用路径（含 GetProcAddress 动态调用），但触碰可执行页（CRC/检测可见），需线程冻结纪律
- IAT：只改模块导入表 → 不碰代码页（更稳更隐蔽），但漏 GetProcAddress 动态调用/直接 syscall，且需逐模块布防
→ 结论：**IAT 优先（低风险），覆盖关键 API 用内联**。

## B. LdrRegisterDllNotification（mingw 头文件无声明，需手动声明 + GetProcAddress 解析）
```c
NTSTATUS NTAPI LdrRegisterDllNotification(ULONG Flags/*0*/, PLDR_DLL_NOTIFICATION_FUNCTION fn, PVOID Context, PVOID *Cookie);
VOID CALLBACK LdrDllNotification(ULONG Reason, PCLDR_DLL_NOTIFICATION_DATA Data, PVOID Context);
// Reason: LOADED=1 / UNLOADED=2
// LDR_DLL_LOADED_NOTIFICATION_DATA { ULONG Flags; PCUNICODE_STRING FullDllName; PCUNICODE_STRING BaseDllName; PVOID DllBase; ULONG SizeOfImage; }
```
⚠️ 回调在 loader 锁内同步调用（常识说法，未验证）→ 保持极简非阻塞。

## C. ProcessInstrumentationCallback（黑科技核心，三重核实）
- `PROCESSINFOCLASS ProcessInstrumentationCallback = 40 (0x28)`（phnt ntpsapi.h / winternl / cirosec 三方一致）
- `typedef struct { ULONG Version; ULONG Reserved; PVOID Callback; } PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION;`
- **Version：x64=0，x86=1**；对其他进程设置需 SeDebugPrivilege（本进程=无门槛）
- x64 机制：每次 syscall 返回时内核改写 trap frame（RIP:=Callback）；入口态 **R10=原返回 RIP、RSP 不变、RCX=原 RCX**
- TEB 字段（x64）：`0x2D0 InstrumentationCallbackSp`、`0x2D8 PreviousPc`、`0x2E0 PreviousSp`、`0x2EC Disabled`
- Canonical thunk：存 r10/rsp 入 TEB → 存 RCX → `RtlCaptureContext` → C 中设 `ctx->Rip=teb[0x2D8]; ctx->Rsp=teb[0x2E0]; ctx->Rcx=ctx->R10` → `RtlRestoreContext`
- **铁律**：必须保存全部寄存器（每线程每 syscall 返回都会过）、16 字节栈对齐、防递归（TEB InstrumentationCallbackDisabled 或 TLS 守卫）
- 产出：全 syscall 返回观测——RAX=NTSTATUS、RIP=返回地址（可解析到模块+符号）= **零补丁全 syscall 追踪**
- 出处：winternl.com（Jack Ullrich 2021）、cirosec 四部曲（2025-11）、Deputation/instrumentation_callbacks PoC（RECON "Hooking Nirvana" esoterik）
- ❌ 证伪：Secret Club 并无此题文章（勿引用）

## D. VEH + PAGE_GUARD 单次 IAT 追踪（原创组合，无公开 write-up）
- PAGE_GUARD 经 VirtualProtect 是**一次性警报**：访问触发 `STATUS_GUARD_PAGE_VIOLATION (0x80000001)` 后系统自动清除 guard 位 → VEH 处理器须重新布防
- `AddVectoredExceptionHandler` 在 mingw errhandlingapi.h 有
- 关联已知用法：调试器 guard-page 内存断点（write-up 未验证）

## E. 硬件断点（用户态合法，MS 原文核实）
SetThreadContext remarks 原文："typically being debugged, **but the function can also operate even when the thread is not being debugged**" + "Do not try to set the context for a running thread…Use SuspendThread"。
- `CONTEXT_DEBUG_REGISTERS (= CONTEXT_AMD64|0x10)`；x64 CONTEXT 内嵌 Dr0-Dr3（**最多 4 断点**）/Dr6/Dr7（DWORD64，全在 mingw winnt.h）
- 逐线程、挂起后设置

## F. Agent 装载（已核实机制）
- **DetourCreateProcessWithDlls 真实机制**（读源码 creatwth.cpp 证实）：`CREATE_SUSPENDED` 创建子进程 → 在子进程内**改写替换导入表**把 detour DLL 插进 EXE 导入 → ResumeThread。分配须在模块 4GB 范围内（导入偏移 32 位）。**不是** SetThreadContext 入口重定向（该假设被证伪）
- 已运行进程：CreateRemoteThread+LoadLibraryW 经典路
- 完整性约束（MS 原文）："a principal with a low integrity level cannot write to an object with a medium integrity level"——中等 IL 分析器无法注入提权进程 → UI 明示限制

## G. 纯 Win32 GUI（已核实细节）
- **虚拟列表**：`LVS_OWNERDATA (0x1000)` + `LVN_GETDISPINFO`（MS："handle **millions of items**"）+ `LVN_ODCACHEHINT` 预取；不可与 LVS_SORTASCENDING/DESCENDING 共存；❌ LVS_OWNERDATAFIXED 不存在（mingw 头+MS 文档双确认）
- **深色模式**：`DWMWA_USE_IMMERSIVE_DARK_MODE = 20`（mingw dwmapi.h 现值；"19 pre-18985" 说法未验证，不用）；uxtheme 序数（GetProcAddress）：`SetPreferredAppMode=135`（PreferredAppMode 枚举 Default=0/AllowDark=1/ForceDark=2/ForceLight=3）、`AllowDarkModeForWindow=133`、`ShouldAppsUseDarkMode=132`、`FlushMenuThemes=136`、`RefreshImmersiveColorPolicyState=104`（ysc3839/win32-darkmode 参考实现）
- Common Controls v6 manifest 依赖（精确串）：`assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"`；windres 嵌入 + `--subsystem:windows`
- 图标：`LoadIconWithScaleDown`（选大缩小的，免 LoadImage 32px 模糊）+ WM_GETICON/ICON_BIG

## H. 交叉工具链（沙盘实测通过！）
包清单（packages.debian.org/trixie + 实测下载，**免 root** apt-get download + dpkg-deb -x）：

| 包 | 版本 | 下载 |
|---|---|---|
| gcc-mingw-w64-x86-64(-win32) + -win32-runtime + base + common | 14.2.0-17+27 / 12.0.0-5 | ~37.6+13.2+0.19×2 MB |
| binutils-mingw-w64-x86-64 | 2.44-3+12 | 3.5 MB |
| mingw-w64-x86-64-dev（头文件+导入库） | 12.0.0-5 | 4.9 MB（装 133 MB） |
| wine/libwine/wine64 | 10.0~repack-6 | libwine 111.4 MB 为主 |

→ 工具链 ≈ **65 MB**、wine 核 ≈ **112 MB**（gstreamer 等 Recommends 可不装，无头控制台够用）
**实测**：`x86_64-w64-mingw32-gcc-win32 (GCC 14-win32)` 编译 hello.c → `PE32+ executable (console) x86-64` → wine-10.0 无头跑通 rc=0。
三个迁移坑（Debian repack 硬编码 /usr 路径）：
1. ~30 行 LD_PRELOAD 重定向器（已固化 scripts/cross-toolchain/redir.c）把 /usr/lib/wine、/usr/lib/x86_64-linux-gnu/wine、/usr/share/wine 映射进前缀
2. libz-mingw-w64 的 zlib1.dll 须拷入 wine 的 x86_64-windows/（user32.dll 导入它）
3. wineserver 包装脚本须自定位（dirname $0）或直接跑 wineserver64
（本地参考库已克隆：Detours、MinHook、phnt、Deputation PoC、win32-darkmode @ /tmp/repos —— 用前再克隆，勿依赖 /tmp）

## 来源（关键）
Detours github.com/microsoft/Detours · MinHook github.com/TsudaKageyu/minhook · LdrRegisterDllNotification MS devnotes · phnt github.com/processhacker/phnt · winternl.com/detecting-manual-syscalls-from-user-mode · cirosec.de instrumentation-callbacks 系列 · Deputation/instrumentation_callbacks · MS Learn: guard pages/SetThreadContext/CreateRemoteThread/Mandatory Integrity Control/DWMWINDOWATTRIBUTE/List-View Overview+styles/LoadIconWithScaleDown · ysc3839/win32-darkmode · packages.debian.org/trixie 各包页 + 本地实测
