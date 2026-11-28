# PromptGuard-Proxy

基于代理抓包的 LLM 流量审计与敏感信息脱敏分析工具（纯 Java 17 + Swing GUI）。

## 核心特性
- **三路分流代理核心**：
  - **普通 HTTP 正向代理**：抓取完整明文报文，支持字符串与 16 进制（Hex Dump）双视图。
  - **HTTPS 加密隧道识别**：自动识别 `CONNECT` 加密隧道并给出加密传输提示，同时透明转发不中断连接。
  - **LLM 安全网关（反向代理）**：本地明文接收 OpenAI 兼容格式请求，完成 PII 敏感信息脱敏与提示词注入检测后，通过 HTTPS 转发至真实云端大模型（如 DeepSeek / OpenAI / 通义千问）。
- **可插拔安全引擎（策略模式）**：基于 `SecurityRule` 接口实现敏感信息脱敏与提示词注入检测，支持界面实时开关。
- **安全审计报告导出**：一键导出包含流量统计与风险明细的 Markdown 审计报告。

## 环境要求
- JDK 17 或 JDK 21
- Maven 3.8+（或直接使用 IntelliJ IDEA 打开 `pom.xml`）

## 编译与运行
```bash
# 1. 编译并打包可执行 Fat JAR
mvn clean package

# 2. 启动图形界面
java -jar target/promptguard-proxy-1.0.0.jar
```

## 快速测试
1. 启动程序后，确认本地监听端口（默认 `8080`）与上游大模型地址（默认 `https://api.deepseek.com`），点击 **启动代理**。
2. 点击工具栏 **快速测试** 按钮，填入你的云端 API Key（或先不填以测试拦截/脱敏流程），点击发送即可在主界面实时观察抓包、脱敏对比、16 进制视图与安全告警。
3. 也可在终端使用 `curl` 测试：
```bash
# 测试普通 HTTP 代理抓包
curl -x http://127.0.0.1:8080 http://example.com

# 测试 HTTPS 加密隧道提示
curl -x http://127.0.0.1:8080 https://example.com
```
