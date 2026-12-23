# AECP

**Analyze Exe Called-files & Program-behavior** — a lightweight, single-package,
user-mode Windows program analyzer (defensive tooling for your own machine).

一个轻量的 Windows 程序行为分析器：看清一个 exe **是什么**（静态体检）、
**调用了哪些文件**（依赖图 + 劫持审计）、**实际在做什么**（行为时间线）。

> ⚠ **安全边界 / Safety boundary**：AECP 是分析器，**不是沙箱**。"伴随运行"
> (monitor) 意味着样本**真实执行**——真实的文件写入、注册表修改、网络外连。
> 未知/来路不明的样本请在虚拟机或隔离环境中伴随运行。本工具与分析报告
> 均不构成安全保证。
> AECP is an analyzer, **not a sandbox**. `monitor` = real execution with real
> side effects. Run unknown samples only inside a VM. Reports are not a security
> guarantee.

## 产物 / Artifacts

| 文件 | 说明 |
|---|---|
| `aecp.exe` | CLI 引擎：check / depend / batch / monitor / attach / serve |
| `aecp-gui.exe` | 纯 Win32 GUI（虚拟列表 + 深色模式 + Session 面板） |
| `aecp serve` | 本地 WebUI（127.0.0.1 + 一次性 token，Host/Origin 校验） |

零第三方运行时依赖；除系统 DLL 外零依赖；体积预算 15MB（当前 aecp.exe ~3MB 含 vendored Capstone）。

## 快速上手 / Quick start

```text
aecp check suspicious.exe --html report.html    # 静态体检 + 风险分 0-100
aecp depend suspicious.exe --dot > deps.dot    # 调用文件 + 劫持审计(启发式)
aecp batch *.exe --jsonl out.jsonl             # 批量体检
aecp monitor tool.exe [args]                   # 伴随运行: NDJSON 行为流 (管理员=ETW 全套)
aecp serve tool.exe --port 17731               # WebUI: 时间线/依赖图/报告
```

## 静态体检覆盖 / Static checks

- PE32/PE32+ 完整解析：节表（熵/特征）、导入/延迟导入/导出转发器、TLS 回调、
  Debug 目录（PDB 路径泄露）、Rich header（XOR 校验和=重打包检测）、overlay、
  资源（UAC manifest、版本信息）、.NET 基础（AssemblyRef/P-Invoke/入口 token）
- 指标引擎（AECP-域-序号）：RWX 节、壳特征、入口异常、序号导入、TLS 回调…
- 壳识别：熵>7.4 / UPX! magic / 节名 / 导入精简（阈值经一手核实）
- 字符串分类提取（URL/注册表/互斥体/敏感→默认掩码 AUD-09）
- 依赖解析：12 步文档化搜索顺序模拟，输出置信度+假设清单（启发式，
  非 Ground Truth）；KnownDLLs/api-set 内置快照
- 哈希：MD5/SHA-256/imphash

## 动态监视 / Dynamic monitoring

- **增强模式**（管理员）：ETW 五提供者——文件 I/O、注册表、进程/线程/模块、
  网络 connect（含失败尝试）、DNS（无 PID→标注"推断归因"）；PID 过滤内核侧下推
- **降级模式**（无管理员）：Toolhelp 轮询 + TCP/UDP 表快照 diff
- 背压链（AUD-03）：有界队列+丢弃计数→L1 合并→L2 采样→L3 暂停，UI 横幅明示
- Job Object 收尸、CREATE_SUSPENDED 布防、伴随前持久化基线记录（Run/RunOnce）

## 构建 / Build

```sh
make test          # Linux 原生单测（11 组用例）
make cross         # mingw-w64 交叉编译 aecp.exe + aecp-gui.exe
make smoke         # wine 无头冒烟
make dist          # 打包 zip
tools/cross-install.sh /home/z/tools   # 免 root 工具链安装（沙盘/CI 前置）
```

CI（GitHub Actions）：linux 测试 + 交叉编译 + wine 冒烟 + 体积断言(4MB) + license 检查。

## 范围 / Scope

v1.0 = 静态体检 + 依赖/劫持 + ETW/降级时间线 + WebUI + CLI（+ GUI 最小集）。
v1.x 计划：进程内 agent 注入（S1 IAT 页守卫、S3 LdrNotification、S4 暂停态注入
——默认关闭、UI 红警示）、capa/ATT&CK 映射、.NET 深度解析。见
`docs/规划`（总体详细规划 v1.1 审计整改版）。

设计文档与三份研究笔记（全部一手来源核实）随仓库 docs/ 目录分发。

## License

Apache-2.0（见 LICENSE）；第三方声明见 NOTICE。
