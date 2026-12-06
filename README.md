# GPT Network Monitor

一个单文件 Windows 终端工具，用来检查本机访问 ChatGPT、Codex 相关服务和 OpenAI API 时的网络表现。按一次 `1`，即可查看首次连接和复用连接的耗时、官方服务状态，以及当前公网出口的第三方风险信息。

## 使用

1. 打开 [GPT-Network-Monitor.cmd](./GPT-Network-Monitor.cmd)，在 GitHub 文件页面选择 **Download raw file**，保存到本地。
2. 双击文件，按 **1** 开始检测，无需回车。结果会保留在终端中。
3. 再按 **1** 刷新，关闭窗口即可退出。

运行环境为 Windows，使用系统自带的 Windows PowerShell 和 `curl.exe`。无需管理员权限、OpenAI API Key 或第三方软件。

## 如何读结果

| 项目 | 检测方法 |
| --- | --- |
| ChatGPT 和 OpenAI API | 分别向 ChatGPT 首页和 API 模型列表发送三次 HTTPS HEAD 请求，显示状态码、TLS、超时次数和成功样本的耗时中位数。401 表示网络可达但未认证，403 表示访问受限，429 表示限流。 |
| 官方服务状态 | 从 OpenAI Status 的公开接口匹配 ChatGPT、Codex 和 API 组件，显示相关进行中事件。缺少可识别数据时显示 `UNKNOWN`。 |
| 首次连接 | 对 Cloudflare 轻量端点执行三次独立请求，分别统计 TLS 就绪、首字节与完整耗时。 |
| 持续交互 | 在同一个 curl 进程中预热一次，再发三次请求。仅将返回 HTTP 204 且 `num_connects=0` 的后续请求计入复用延迟。测速成功率按六次正式请求计算。 |
| 出口与 TLS | 使用 ipify 和 AWS 核对公网 IPv4，另用 IPv6 专用端点探测。可在本地脚本顶部填写 `$ExpectedIPv4` 验证静态出口，默认为空。 |
| IP 风险 | 当可用 IPv4 结果指向唯一地址时，向 proxycheck.io 查询一次，显示地区、ASN、运营商、IP 类型、VPN、Proxy、Tor 及可用的滥用记录。来源风险值 0–25、26–75 和 76–100 分别显示为低、中和高，缺失字段显示 `UNKNOWN`。 |

延迟等级采用本工具的参考阈值：300 ms 以内为良好，301–600 ms 为较慢，601 ms 起为高延迟。冷连接较慢、复用较快且六次测速均成功时，使用建议会分别说明首次等待和持续交互表现。测速端点的延迟不能直接预测模型生成速度。

## 网络与隐私

工具按目标解析 Windows 系统代理规则，并保留 curl 的代理环境变量。运行时会联系 ChatGPT、OpenAI API、OpenAI Status、Cloudflare、ipify 和 AWS。风险查询会把本轮测得的公网 IPv4 发给 proxycheck.io。各项探测均为只读，程序不会更改本机网络设置或保存测试日志。

这是独立的社区工具。端点可达性无法验证账号权限或模型调用，第三方 IP 情报也无法判定 OpenAI 对账号的风控结果。若要公开截图，请先遮盖公网地址和位置。请只在本地副本中填写个人静态出口地址。

## 许可证

[MIT License](./LICENSE)
