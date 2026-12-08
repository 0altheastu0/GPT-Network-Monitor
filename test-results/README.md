# v2.0 验收证据

`acceptance.jsonl` 汇集本机低负载实测，保留各 `run_id`。公开记录移除了公网地址、地理归属资料和路由指纹。地址代号仅在一次运行内有效。`offline-results.txt` 是离线及本机回环检查结果。原版日志仍在本机原日志目录，未合入本仓库。

## v2.1

- [v2.1-live.jsonl](./v2.1-live.jsonl) 保存交付复核中的三个脱敏运行。
- [v2.1-regression.txt](./v2.1-regression.txt) 和 [v2.1-view-tests.txt](./v2.1-view-tests.txt) 保存回归和面板测试。
- [实网终端快照](./v2.1-panel-live.png) 和 [离线故障快照](./v2.1-panel-offline.png) 采用面板输出渲染。

公开 JSONL 用 `public-*` 区分各次运行。每次运行的时间戳平移到同一示例起点，保留该运行内的时间差和计时结果。本机原始日志另行保留。
