
---

## 附录 C：动态闭环补记（2026-12-21 实施关闭）

用户质询"运行时动态监控"后审查发现：规划已含动态项（#36-45），但**实时闭环未接通**——v1.1 已关闭：
1. **`aecp watch <exe> [args] --web`**：启动目标 + 后台 WebUI 服务器 + WS 实时广播（客户端注册表 + `web_ws_broadcast`，AUD-02 三验保持）
2. **行为 DNA 指纹（#45 ★）**：序列 FNV 哈希 + 4-gram 集合 Jaccard（短流 1-gram 兜底）；`aecp diff <dump1> <dump2>` 跨运行对比（事件计数差 + 相似度分级）
3. **进程树（#38）**：ETW ProcessStart 的 ParentProcessID 字段提取 → WebUI 进程树 tab（父子缩进树+事件计数）
4. 修复 v1.0 遗留：`attach` 命令 pid 参数误路由为启动目标
验证：bdna 单测（相同=1.0/不同=0.25/自身=1.0）、14/14 测试、diff 命令实测。真机 ETW 验证仍属 §12 矩阵。
