# 研究笔记 D1：用户态动态监测（ETW 路线）— 已核实 2026-12

## 观测面矩阵（已核实版，替代骨架草案）

| 观测面 | ETW Provider GUID | 事件/Keyword | 字段 | 权限 |
|---|---|---|---|---|
| 进程/线程 | Kernel-Process `{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}` | 1 Start 2 Stop 3/4 Thread 5/6 ImageLoad/Unload；KW: PROCESS 0x10 THREAD 0x20 IMAGE 0x40 | PID/父PID/镜像名/退出码/句柄数/Commit峰值/CPU周期数 | 管理员 |
| 文件 I/O | Kernel-File `{edd08927-9cc4-4e65-b970-c2560fb5c289}` | 12 Create 14 Close 15 Read 16 Write 19 Rename 22 Query 26 Delete；KW: FILEIO 0x20 OP_END 0x40 | FileName/FileObject/ThreadId | 管理员 |
| 注册表 | Kernel-Registry `{70eb4f03-c1de-4f73-a051-33d13d5413bd}` | opcode 32-46 区分 Create/Open/Delete/SetValue…；KW: SetValue 0x100 QueryValue 0x400 CreateKey 0x1000 OpenKey 0x2000 | KeyName/ValueName/Status/Data | 管理员 |
| 网络 | Kernel-Network `{7dd42a49-5329-4832-8dfd-43d979153a88}` | v4: 12 connect 13 disconnect 10/11 send/recv；KW: IPV4 0x10 IPV6 0x20 | **connect 含 PID+daddr+dport**（含失败尝试）| 管理员 |
| DNS | DNS-Client `{1c95126e-7eea-49a9-a3fe-a378b03ddb4d}` | 3006 Query 3008 Response | QueryName/Results；**无 PID，按时间/ProcessStart 关联** | 管理员 |

- ⚠️ 无 Kernel-Image 提供者：模块加载=Kernel-Process 事件5/6。
- ⚠️ Kernel-Process Start 事件在已查 manifest（Win7→Win10-18990）中**无 CommandLine**；Win11 现行版本可能携带（未验证，运行时探测）→ 启动器自己记录命令行，不依赖事件。

## 消费链 C API 序列（无 .NET，全部 Learn 已核实）
1. `StartTraceW` + `LogFileMode |= EVENT_TRACE_SYSTEM_LOGGER_MODE (0x02000000)`（Win8+，允许 8 个并行系统 logger，不占用共享 NT Kernel Logger；krabsetw 亦此做法）+ `EVENT_TRACE_REAL_TIME_MODE 0x100`
2. `EnableTraceEx2` 按 manifest GUID 启用各 Kernel-* 提供者；`ENABLE_TRACE_PARAMETERS.Version=2`；**PID 过滤：EVENT_FILTER_TYPE_PID → Ptr 指向 PID 数组**；事件ID过滤：EVENT_FILTER_TYPE_EVENT_ID
3. `ControlTraceW(stop/query/flush)` 收尾
4. `OpenTraceW(EVENT_TRACE_LOGFILEW{ProcessTraceMode=REAL_TIME|EVENT_RECORD, EventRecordCallback, Context})` → 每句柄一个专属消费线程 `ProcessTrace`（阻塞式；最多 64 文件句柄）
5. 回调内 `TdhGetEventInformation` 取 TaskName/属性（Kernel-* 与 DNS-Client 的 schema 随 Windows 发行，TDH 可用；字段缺失时回落到硬编码偏移——manifest 字段稳定）

## 权限结论
- 系统 logger 会话控制：管理员 / Performance Log Users 组 / 系统服务。→ AECP 增强模式需提权；降级模式（无管理员）走 Toolhelp32 轮询 + IP Helper 表。
- Procmon v4.2 内核驱动 `\Drivers\PROCMON26.SYS`（实测确认）→ 这正是我们避开的形态；ETW 提供等价遥测而免驱动（不触发驱动签名/HVCI/EDR 问题）。

## 启动器机械（已核实）
- `CreateProcessW`：工作目录/env 一等参数；`CREATE_SUSPENDED 0x4` → 布防后 `ResumeThread`
- 清理：`CreateJobObjectW` + `SetInformationJobObject(JobObjectExtendedLimitInformation=9, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 0x2000)` + `AssignProcessToJobObject` → 句柄关闭即全树终止
- 退出：`WaitForSingleObject` + `GetExitCodeProcess`（需 PROCESS_QUERY_LIMITED_INFORMATION）
- 已运行进程附加：免注入——`OpenProcess(QUERY_LIMITED)` 快照 + `EnableTraceEx2` PID 过滤数组

## 网络/快照备选（降级模式）
- `GetExtendedTcpTable/GetExtendedUdpTable` + `TCP_TABLE_OWNER_PID_ALL` → `MIB_TCPROW_OWNER_PID{state,local,remote,ownerpid}` 快照式 diff（漏瞬态/失败连接；ETW 路线能看到失败尝试）
- `CreateToolhelp32Snapshot`：TH32CS_SNAPPROCESS 0x2 / SNAPTHREAD 0x4 / SNAPMODULE 0x8（Module32FirstW 遇 ERROR_BAD_LENGTH 需重试）
- `GetProcessMitigationPolicy`（DEP/ASLR/CFG/CIG）、`GetTokenInformation(TokenIntegrityLevel)`
- `NtQuerySystemInformation(SystemProcessInformation)` 官方有文档；SystemHandleInformation 无官方文档（布局未验证——慎用/降级为可选项）

## 从现有工具借鉴
- Sysmon v15.3 事件标签分类学（1 ProcessCreate/3 NetworkConnect/7 ImageLoad/12-14 Registry/22 DnsQuery…）+ UtcTime/ProcessGuid 字段规范化 + onmatch 过滤模型 → 借其标签体系做我们的 cat/op 词表
- mandiant/SilkETW：JSON 事件规范化 + YARA over payload 思路
- microsoft/krabsetw（krabs）：kernel_guids.hpp 经典GUID↔manifest 映射表、event_filter 下推 PID/EventID 过滤的 C++ 参考实现

## 经典系统踪迹 GUID（krabsetw kernel_guids.hpp）
process `{3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c}` file_io `{90cbdc39-4a3e-11d1-84f4-0000f80464e3}` registry `{ae53722e-c863-11d2-8659-00c04fa321a1}` image_load `{2cb15d1d-5fc1-11d2-abe1-00a0c911f518}` tcp_ip `{9a280ac0-c8e0-11d1-84e2-00c04fb998a2}` udp_ip `{bf3a50c5-a9c9-4988-a005-2df0b7c80f80}`

（来源清单见研究代理原始摘要；关键事实均已对 Microsoft Learn / repnz manifests / krabsetw 源码核实。）
