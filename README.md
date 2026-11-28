# PromptGuard-Proxy

<img width="1024" height="1024" alt="image" src="https://github.com/user-attachments/assets/176b8ff5-3f77-4044-9966-1728a7eb24cb" />


<div align="center">

<img src="docs/logo.png" width="96" alt="PromptGuard-Proxy Logo" />

# PromptGuard-Proxy

**轻量级纯 Java 代理抓包与大模型（LLM）流量安全审计网关**

[[https://img.shields.io/github/v/release/RockeyRoc/PromptGuard-Proxy?color=orange]](https://github.com/RockeyRoc/PromptGuard-Proxy/releases)
[[https://img.shields.io/github/stars/RockeyRoc/PromptGuard-Proxy?style=social]](https://github.com/RockeyRoc/PromptGuard-Proxy/stargazers)
[[https://img.shields.io/github/forks/RockeyRoc/PromptGuard-Proxy?style=social]](https://github.com/RockeyRoc/PromptGuard-Proxy/network/members)
[https://img.shields.io/github/last-commit/RockeyRoc/PromptGuard-Proxy?color=yellow]
[https://img.shields.io/badge/Java-17%2B-ED8B00?logo=openjdk&logoColor=white]
[https://img.shields.io/badge/Maven-3.8%2B-C71A36?logo=apachemaven&logoColor=white]
[https://img.shields.io/badge/GUI-Swing%20%2B%20FlatLaf-3186FF]
[https://img.shields.io/badge/License-MIT-brightgreen]

</div>



**轻量级纯 Java 代理抓包与大模型（LLM）流量安全审计网关。**

PromptGuard-Proxy 在本地端口同时提供**传统 HTTP/HTTPS 代理抓包分析**与 **LLM 安全网关（反向代理）**双模式能力：既支持对普通 HTTP 流量进行明文抓包与 16 进制（Hex Dump）分析、自动识别 HTTPS/TLS 加密隧道并给出提示，也能在发往云端大模型（如 DeepSeek、OpenAI、通义千问等 OpenAI 兼容接口）前实时拦截提示词注入并自动脱敏敏感信息（PII / API Key / 内网 IP），一键导出 Markdown 安全审计报告。

## 核心特性

* **三路协议自动分流**：仅根据 HTTP 请求首行完成协议识别——`CONNECT` 走 HTTPS 透明隧道并触发加密传输提示，`http://` 走明文正向代理，`/` 相对路径走 LLM 安全网关。
* **敏感信息实时脱敏（DLP）**：外发至云端大模型前，自动识别并替换为占位符，覆盖手机号（`[REDACTED_PHONE]`）、身份证号（`[REDACTED_ID_CARD]`）、邮箱（`[REDACTED_EMAIL]`）、API Key（`[REDACTED_API_KEY]`）及内网 IP（`[REDACTED_PRIVATE_IP]`）。
* **提示词注入检测与拦截**：内置中英文常见 Prompt Injection 与越狱特征规则，支持“仅告警放行”与“高危拦截（HTTP 403）”两种运行策略。
* **多视图报文分析**：提供“明文与脱敏前后左右对比（内置 JSON 美化）”“Wireshark 风格 16 进制 + ASCII 视图”“安全审计详情”三个独立面板。
* **开箱即用的内置测试器与报告导出**：GUI 内置快速测试发包窗口，一键验证脱敏与注入拦截效果，并支持导出包含统计概览与告警明细的 Markdown 审计报告。

## 界面预览

<img src='docs/首页展示图1.png'>

### 主界面：实时脱敏对比与云端响应


### 内置 LLM 安全网关快速测试弹窗


## 架构与数据流

项目采用分层与面向接口设计，核心逻辑共 17 个高内聚 Java 类，避免将网络 I/O、安全规则与 Swing 界面耦合在一起：

```mermaid
flowchart LR
    Client["客户端 / 浏览器 / 内置测试窗"] -->|TCP :8080| Server["ProxyServer (ServerSocket + 线程池)"]
    Server --> Handler["ConnectionHandler (按字节解析首行)"]
    Handler -->|http://| HttpProxy["普通 HTTP 正向代理"]
    Handler -->|CONNECT| HttpsTunnel["HTTPS 透明隧道 (标红加密提示)"]
    Handler -->|/v1/...| Forwarder["LlmForwarder (JDK HttpClient)"]
    Forwarder --> Engine["SecurityEngine (策略模式规则管道)"]
    Engine -->|PII 脱敏 / 注入检测| Cloud["云端大模型 API (HTTPS)"]
    HttpProxy --> UI["MainFrame & PacketTableModel (Swing MVC)"]
    HttpsTunnel --> UI
    Forwarder --> UI
```

## 项目结构

| 模块 | 核心类 | 职责说明 |
| :--- | :--- | :--- |
| 入口 | `App.java` | 初始化 FlatLaf 现代外观并在 EDT 线程启动主窗口 |
| `model` | `CapturedPacket`, `AuditResult`, `SecurityAlert` | 基于 Java `record` 的不可变抓包快照与告警模型 |
| `proxy` | `ProxyServer`, `ConnectionHandler`, `LlmForwarder` | 端口监听、按字节解析 HTTP 头/体、三路分流与云端转发 |
| `security` | `SecurityRule`, `PiiRedactionRule`, `PromptInjectionRule`, `SecurityEngine` | 策略模式安全引擎，支持实时开关与零侵入扩展新规则 |
| `util` | `HexFormatter`, `ReportExporter` | 16 进制对照视图格式化与 Markdown 安全审计报告导出 |
| `ui` | `MainFrame`, `PacketTableModel`, `DetailPanel`, `QuickTestDialog` | 仿 Burp Suite 上下分栏界面、自定义表格模型与内置测试器 |

## 快速开始

### 环境要求

* **JDK**：JDK 17 或更高版本（已在 JDK 25 LTS 验证通过）
* **构建工具**：Maven 3.8+（或直接使用 IntelliJ IDEA 内置 Maven）

### 方式一：直接下载运行（推荐）

前往仓库右侧 **Releases** 页面下载最新 `promptguard-proxy-1.0.0.jar`，在终端执行：

```bash
java -jar promptguard-proxy-1.0.0.jar
```

Windows 用户可使用无黑框命令并创建桌面快捷方式：

```bat
javaw -jar "D:\Tools\PromptGuard\promptguard-proxy-1.0.0.jar"
```

### 方式二：从源码编译打包

```bash
git clone https://github.com/<你的用户名>/PromptGuard-Proxy.git
cd PromptGuard-Proxy
mvn clean package
java -jar target/promptguard-proxy-1.0.0.jar
```

## 使用指南

### 1. 测试大模型流量脱敏与注入拦截

1. 启动程序，确认本地端口（默认 `8080`）与上游 LLM API 地址（默认 `https://api.deepseek.com`，支持任何 OpenAI 兼容端点），点击 **启动代理**。
2. 勾选顶部的 **启用 PII 脱敏** 与 **拦截提示词注入**。
3. 点击 **快速测试**，填入云端 API Key 与模型名称，使用内置样例按钮发送请求，即可在底部 **明文与脱敏对比** 与 **安全审计详情** 面板看到脱敏前后的完整对照。
4. 也可将任意 AI 客户端或 Python OpenAI SDK 的 `base_url` 指向 `http://127.0.0.1:8080/v1` 直接接入。

### 2. 测试普通 HTTP 抓包与 HTTPS 加密提示

```bash
# 明文 HTTP 抓包（支持字符串与 16 进制双视图）
curl -x http://127.0.0.1:8080 http://example.com

# HTTPS 隧道抓包（自动标出 TLS 加密传输提示并透明转发）
curl -x http://127.0.0.1:8080 https://example.com
```

### 3. 导出安全审计报告

点击工具栏 **导出报告**，选择保存路径，即可生成包含请求统计、流量明细与触发告警列表的 `.md` 报告文件。

## 安全与免责声明

* 本工具仅用于学习、个人开发调试及授权范围内的流量安全审计，请勿用于未经授权的网络嗅探或测试。
* 代理服务默认仅在本地使用，请勿将包含真实 API Key 的原始请求截图或日志上传至公开仓库。

## 后续计划

* 支持基于 `CompletableFuture` 的人工拦截、改包与放行/丢弃模式
* 支持通过 `SecurityRule` 接口接入本地小模型（如 Ollama）实现语义级越狱检测
* 支持抓包会话的本地 JSON 持久化与重启恢复
