# GPT-Network-Monitor v2.0 重构与验收报告

**验收日期为 2026-12-08（新加坡时间，UTC+8）。** 本机当前系统代理链路的功能验收通过。其他实网配置的兼容性仍待验证。

## 实际文件与 Git 状态

沿用原本机项目目录。该目录原先只有在用的单文件。在现有目录连接原仓库 `https://github.com/0altheastu0/GPT-Network-Monitor.git` 并完整获取原来的提交历史，建立本地跟踪分支 `main`。本地 `HEAD` 和获取到的 `origin/main` 都是 `2ed3097bc50d1ed0ecd9476c28edb37a9aa37370`。这些数据记录的是 v2.0 的本机验收。

| 文件 | 最终工作区变化 |
| --- | --- |
| GPT-Network-Monitor.cmd | 替换为 UTF-8 单文件程序，双击启动 Windows PowerShell 5.1 |
| README.md | 更新运行、菜单、测量边界和隐私说明 |
| LICENSE | 使用原仓库 MIT 原文，内容未更改 |
| CHANGELOG.md | 新增版本说明 |
| tests/Test-GPTNetworkMonitor.ps1 | 新增可复用离线及回环检查 |
| test-results/ | 新增脱敏 JSONL、离线测试输出和索引 |
| GPT-Network-Monitor-V2-REPORT.md | 新增本报告 |

没有其他被替代的版本文件需要删除。原本地 CMD 和上游历史版本不同，已单独保存在本地备份目录。项目内没有旧版副本。原日志目录的两份历史 JSONL 保留，未改写。

交付 CMD SHA-256 为 `227324792d916b3d7ce2a00c3f57b5fb5a52582b7e585b93a80c828338779ca9`。

## 原版与新版

| 维度 | v1.x | v2.0 |
| --- | --- | --- |
| 路径判定 | 本机改版依赖特定客户端状态并填写预期出口 | 按 Windows、WinHTTP 默认项和环境变量显式选择路径，支持手动本地 HTTP／SOCKS5 |
| 公网出口 | 单次检测，出口不一致会提前结束本轮 | 两来源一致才立基准，备用来源补缺，其他检测继续执行，STRICT 单独启用 |
| 延迟 | 展示冷、复用的主要累积计时 | 逐传输保存原值与相减后的可归属阶段，复用须验证同进程的新连接计数 |
| 稳定性 | 单轮交互测试 | 可配置持续时间／间隔，串行调度、故障序列及恢复边界、路径和出口变化 |
| 公网情报与报告 | 含第三方风险属性，本机版有逐请求历史 | 地区、ASN、组织及 ISP；分批脱敏 JSONL、CSV、Markdown 与条件对比 |

## 技术架构与测量边界

CMD 用自身绝对路径读取 UTF-8 PowerShell 内嵌负载。模块包括系统代理和 IPv4 路由快照、代理路径决策、curl 子进程和阶段计时转换、出口发现、检测模式调度、会话统计、脱敏日志和历史对比。功能不足时会明确降级，支持无新连接证据时将复用判为未知。临时响应由本次进程创建和清理，不需要后台服务。

AUTO 优先使用当前 HTTPS 环境配置，再处理 Windows 显式代理和 WinHTTP 默认代理。PAC/WPAD 未能可靠确定时保留未知。已选代理的失败不会触发直连重试。Windows IPv4 DNS 独立于代理远端解析。curl 通过本地代理时，首次 TCP 时间只到代理首跳，随后到 TLS 就绪的值含代理协商。网络测量不涉及所有应用出口、模型生成或长期流式连接。 [curl 计时与写出字段](https://curl.se/docs/manpage.html#-w) · [OpenAI 模型列表接口](https://developers.openai.com/api/reference/resources/models/methods/list) · [OpenAI Status](https://status.openai.com/) · [IP 地理资料](https://ipwhois.io/documentation)

## 静态和离线验收

PowerShell 5.1 解析通过。Windows CMD 在含中文、空格和 `!` 的路径中打开菜单并用 `0` 正常退出。离线检查 **47/47 PASS**，包括出口一致／不一致／不可用、地址变化、人工指定代理、系统代理例外、PAC/WPAD、DNS/TLS/401/403/429/5xx、连续超时与恢复、重开连接、损坏日志以及取消。用真正的 curl 和本机回环监听额外确认代理失败时不会接触目标，等待代理应答期间可取消。本段不依赖外部站点。

## 系统代理实网验收

Windows PowerShell 5.1、curl `8.18.0`。运行前后使用现有 Windows 系统代理，未切换节点、关闭 VPN 或更改 Windows、FlClash、VPS、Xray 或生产网络配置。十分钟窗口记录的代理及 IPv4 路由变化次数为 0。

| 项目 | 结果 |
| --- | --- |
| 公网 IPv4 自动识别 | ipify 与 AWS 一致，公网 IPv4 已脱敏。ASN 与地区查询可用，地区是第三方估计 |
| 快速体检 | 通用 HTTPS 204 × 1。Windows DNS A DNS_A_ANSWER。官方状态 `none` |
| 延迟专项 | 6/6 成功，总耗时中位 1251.64 ms，P95 1382.84 ms。样本不足以报告 P99 |
| 冷连接及复用 | 核实新建 3 次，复用 3 次。请求总耗时中位为 1264.60 ms 和 262.67 ms |
| ChatGPT 和 OpenAI API | ChatGPT 首页 200 × 6，无凭据 API 请求 401 × 1；两端均获得证书校验通过的 HTTPS 响应 |
| 持续稳定性 | 600.012 秒，20 轮，每 30 秒调度。通用 HTTPS 20/20 成功；20/20 轮两来源一致。出口变更 0 次 |
| 10 秒以上空闲复用复核 | 最终装入项目的 CMD 负载，1 次确认复用、0 次重开；单次用 curl 逐传输字段验证 |

实测 JSONL 及离线结果见 [验收证据目录](./test-results/README.md)。十分钟运行载入的是先前已通过快速体检的同版负载。最终 CMD 后续完善了超时分段、日志分组、历史对比与恢复区间输出，AUTO 请求、节奏、TLS 校验和代理路径机制保持一致。最终安装文件另做了 CMD 启动及离线回归。

空闲复核按 `180/h` 设定 curl 两次传输开始至少间隔 20 秒，单次请求时限 10 秒。实测后续请求复用了同一 curl 连接。curl 逐请求输出可能缓冲，写出行的读取时间可重合，因此空闲下限按调度参数确定。 [curl 请求频率说明](https://curl.se/docs/manpage.html#--rate)

## 结论、边界和后续测试

**PASS（本机已执行范围）。** 未切换到其他真实代理、PAC、复杂分流、旧版 Windows 自带 curl 或其他 VPN 做实网验证。WinHTTP 默认接口无法覆盖所有程序应用策略。普通用户权限是实现目标，本轮实测使用当前本机账户，未单独创建新账户。没有真实持续流或账号测试。端点大范围失败应结合不同目标、路径数据和官方公告再定位。本轮不执行生产架构优化。
