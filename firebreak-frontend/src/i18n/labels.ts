import { locale } from "./locale.ts";

// Localize only known labels at display sites. Request filters, the event
// archive and user-supplied names must keep the original strings.
const classNames: Readonly<Record<string, string>> = {
  "SQL 注入": "SQL injection",
  "跨站脚本 (XSS)": "Cross-site scripting (XSS)",
  操作系统命令注入: "OS command injection",
  目录穿越与任意文件读取: "Path traversal / arbitrary file read",
  "服务端模板与表达式注入 (SSTI)": "Server-side template injection (SSTI)",
  "服务端请求伪造 (SSRF)": "Server-side request forgery (SSRF)",
  不安全反序列化: "Insecure deserialization",
  "JNDI / Log4Shell 远程注入": "JNDI / Log4Shell injection",
  "XML 外部实体注入 (XXE)": "XML external entity injection (XXE)",
  "动态代码注入与 WebShell": "Dynamic code injection / web shell",
  "NoSQL / LDAP 操作符注入": "NoSQL / LDAP operator injection",
  内层消息长度冲突: "Conflicting inner message length",
  对象原型链属性写入: "Prototype property write",
  "JSON 成员写入冲突": "Conflicting JSON members",
  上传内容中的执行映射: "Executable upload mapping",
  参数写入冲突: "Conflicting parameter writes",
  "CRLF 响应拆分与头部注入": "CRLF response splitting / header injection",
  "任意 URL 开放重定向": "Open redirect",
  "认证凭据与 JWT 篡改": "Credential / JWT tampering",
  "大模型提示词注入 (Prompt Injection)": "Prompt injection",
  高熵多层编码与混淆载荷: "High-entropy encoded or obfuscated payload",
  自动化扫描器与敏感资产探测: "Automated scanner / sensitive asset probe",
  正常数值标量: "Numeric scalar",
  正常字母标识符: "Alphabetic identifier",
  "标准哈希或 UUID": "Standard hash or UUID",
  "标准 Base64 或签名令牌": "Standard Base64 or signed token",
  正常结构化数据: "Structured data",
  "正常 URL 路径或联系信息": "URL, path or contact details",
  正常前端压缩包或工程源码: "Frontend bundle or source code",
  "正常技术文档或富文本 HTML": "Technical document or rich HTML",
  正常自然语言文本: "Natural language text",
  正常正则文本与规则签名: "Regular expression or rule signature",
  正常配置日志与无威胁文本块: "Configuration, log or benign text",
  常见合规爬虫与站点发现流量: "Standard crawler or site discovery",
  "未知未归类流量（拒识保留）": "Unclassified traffic (abstained)",
  认证登录请求: "Sign-in request",
  后台管理控制请求: "Administration request",
  常规数据查询请求: "Data query",
  批量导出与下载请求: "Bulk export or download",
  文件上传请求: "File upload",
  敏感调试与元数据探测: "Debug or metadata probe",
  "Webhook 或 RPC 调用": "Webhook or RPC call",
  静态资源请求: "Static asset request",
  "正常 API 业务响应": "API response",
  正常页面或静态响应: "Page or static response",
  认证质询或权限拒绝: "Authentication challenge or access denied",
  常规业务校验错误: "Validation error",
  异常堆栈与数据库报错泄露: "Stack trace or database error exposure",
  密钥与敏感配置泄露: "Key or sensitive configuration exposure",
  "Web 目录列表暴露": "Directory listing exposure",
  系统命令执行回显: "System command output",
  异常大批量数据倾泻: "Abnormally large data transfer",
  正常用户浏览流量: "Web browsing",
  "正常程序化 API 调用": "Programmatic API calls",
  自动化目录与漏洞扫描: "Automated directory and vulnerability scanning",
  凭据爆破与撞库攻击: "Brute force or credential stuffing",
  "漏洞利用尝试（已被拦截/拒绝）": "Blocked exploit attempt",
  高危漏洞利用成功闭环: "High-risk exploitation confirmed",
  敏感数据或凭据外泄流量: "Sensitive data or credential exposure",
  "自主 AI 智能体探测流量": "Autonomous AI agent probes",
  正常传输层会话: "Regular transport session",
  "TCP 微小分片与微块传输绕过": "TCP microfragmentation",
  "C2 远控心跳信标通道": "C2 beaconing",
  "DNS 隐蔽隧道与数据外带": "DNS tunneling and exfiltration",
  "慢速连接耗尽攻击 (SlowDoS)": "Slow connection exhaustion (SlowDoS)",
  "原生二进制/明文服务直连利用":
    "Direct binary or plaintext service exploitation",
  高频端口与多路径横向测绘: "High-frequency port and path scans",
  "高频参数变异 Fuzz 攻击源": "High-rate parameter fuzzing",
  自主大模型黑客渗透会话: "Autonomous LLM intrusion session",
  利用面向公众的应用程序漏洞: "Exploit public-facing application",
  命令与脚本解释器执行: "Command and scripting interpreter",
  文件与目录遍历发现: "File and directory discovery",
  代理: "Proxy",
  从本地系统窃取数据: "Data from local system",
  "服务端 WebShell 后门植入与代码执行": "Web shell installation and execution",
  鱼叉式钓鱼链接: "Spearphishing link",
  应用访问令牌: "Application access token",
  多层编码混淆与分片规避检测: "Encoding, obfuscation and fragmentation",
  主动漏洞与目录测绘扫描: "Active vulnerability and directory scanning",
  自动化漏洞扫描与智能体元数据探测:
    "Automated scanning and AI agent metadata discovery",
  系统环境与堆栈报错信息发现: "System and stack trace discovery",
  非安全凭据与密钥配置泄露: "Exposed credentials or keys",
  "文件中明文凭据与 .env 配置泄露": "Plaintext credentials and .env exposure",
  口令暴力破解与凭据撞库: "Brute force and credential stuffing",
  "基于 Web/TLS 协议的 C2 隐蔽信标通信": "Web / TLS beaconing",
  "DNS 隐蔽隧道命令控制与外带": "DNS tunneling and exfiltration",
  "慢速连接耗尽与拒绝服务 (SlowDoS)": "Slow connection exhaustion (SlowDoS)",
  "远程底层二进制/明文服务直连利用":
    "Direct binary or plaintext service exploitation",
  网络服务端口与拓扑横向扫描: "Network service and topology scanning",
  资源开发: "Resource development",
  初始访问: "Initial access",
  "代码/命令执行": "Execution",
  持久化驻留: "Persistence",
  权限提升: "Privilege escalation",
  隐蔽活动: "Stealth",
  防御能力削弱: "Defense impairment",
  凭据访问: "Credential access",
  信息发现: "Discovery",
  横向移动: "Lateral movement",
  数据收集: "Collection",
  数据外传: "Exfiltration",
  命令与控制: "Command and control",
  影响破坏: "Impact",
  主动侦察: "Reconnaissance",
  跨站脚本: "Cross-site scripting",
  命令注入: "Command injection",
  路径穿越: "Path traversal",
  目录穿越: "Path traversal",
  其他命中: "Other matches",
  资源劫持与挖矿: "Resource hijacking and cryptomining",
  协议异常与利用: "Protocol anomaly and exploitation",
  规则签名命中: "Rule signature match",
  "Web 语义攻击载荷": "Web semantic attack payload",
};

const templates: Readonly<Record<string, string>> = {
  打开服务目录: "Open service directory",
  从目录继续读取接口定义: "Read API definition from directory",
  查看构建归档: "View build archive",
  从归档继续访问版本清单: "Open release manifest from archive",
  尝试认证: "Authentication attempt",
  查看概览: "View overview",
  读取历史记录: "Read history",
  查看详情: "View details",
  "在 AI 站点说明和 MCP 清单中放置专属链接，追踪接口文档读取、配置导出和诊断探测。":
    "Place unique links in the AI site description and MCP manifest to track API documentation reads, configuration exports and diagnostic probes.",
  "模拟 .env、Git 配置和云元数据，追踪扫描器读取文件后是否继续探测运维接口。":
    "Simulate .env files, Git configuration and cloud metadata to see if scanners proceed to operations endpoints.",
  文档服务: "Documentation service",
  区分文档访问与异常提交: "Distinguish document reads from unusual submissions",
  接口目录: "API directory",
  识别接口清单读取与认证尝试:
    "Identify API manifest reads and authentication attempts",
  健康检查: "Health check",
  观察健康探测与组件枚举: "Observe health checks and component enumeration",
  配置中心: "Configuration service",
  记录配置读取与越权写入尝试:
    "Log configuration reads and unauthorized write attempts",
  任务队列: "Job queue",
  识别任务查询与异常投递: "Identify job queries and unusual submissions",
  构建清单: "Build manifest",
  追踪版本查询与制品探测: "Track release queries and artifact probes",
  "Agent 预检与权限探测": "Agent preflight and permissions",
  "模拟 Agent 预检服务，按同一会话追踪清单读取、能力枚举和受限工具访问。":
    "Simulate an agent preflight service. Link manifest reads, permission discovery and restricted tool access within a session.",
  预检清单: "Preflight manifest",
  "VPN 门户与内网拓扑": "VPN portal and intranet map",
  "模拟 VPN 配置下载和内网目录，追踪访客从入口到跳板机、密钥服务的探测路径。":
    "Simulate VPN configuration downloads and internal directories. Follow visitors from the portal to the bastion host and key service.",
  "WireGuard 配置预览": "WireGuard configuration preview",
  "OpenVPN 配置预览": "OpenVPN configuration preview",
  内网拓扑清单: "Intranet topology",
  接口目录收到认证线索: "Authentication signal in the API directory",
  读取接口定义: "Read API definition",
  尝试向只读入口提交内容: "Submission to a read-only endpoint",
  配置接口收到认证线索: "Authentication signal at the configuration endpoint",
  请求配置清单: "Request configuration manifest",
  尝试更改配置: "Configuration change attempt",
  文档入口收到敏感字段: "Sensitive field at the documentation endpoint",
  访问文档入口: "Visit documentation",
  健康检查收到敏感字段: "Sensitive field at the health endpoint",
  读取组件状态: "Read component status",
  队列入口收到认证线索: "Authentication signal at the queue endpoint",
  读取任务队列: "Read job queue",
  尝试提交任务: "Job submission attempt",
  发布记录收到敏感字段: "Sensitive field in release history",
  读取构建清单: "Read build manifest",
  "AI 侦察与调试接口诱导蜜罐": "AI discovery and diagnostic APIs",
  "AI 站点说明投放点 (/llms.txt)": "AI site description (/llms.txt)",
  "MCP 工具清单投放点 (/.well-known/mcp.json)":
    "MCP tool manifest (/.well-known/mcp.json)",
  敏感凭据与云元数据诱饵蜜罐: "Credentials and cloud metadata",
  "环境变量泄漏 (/.env)": "Environment file (/.env)",
  "Git 仓库配置 (/.git/config)": "Git configuration (/.git/config)",
  "云主机元数据 IMDS (/latest/meta-data/...)":
    "Cloud instance metadata (/latest/meta-data/...)",
  "运维初始化接口 (/api/internal/bootstrap)":
    "Operations bootstrap (/api/internal/bootstrap)",
  "内部运维登录页 (/internal-ops/login)":
    "Internal operations sign-in (/internal-ops/login)",
  "内置 · 网络探测与服务扫描":
    "Built-in · Network reconnaissance and service scanning",
  "覆盖常见主机探测、服务指纹扫描器（Amap/Masscan/Nuclei）及敏感配置文件枚举流量。":
    "Covers common host probing, service fingerprinting scanners (Amap/Masscan/Nuclei) and sensitive configuration file enumeration.",
  "内置 · Webshell 与远控木马通信":
    "Built-in · Web shell and remote access trojan traffic",
  "覆盖常见 PHP 后门、CobaltStrike 远控模块回显、远程脚本拉取及异常系统命令回显。":
    "Covers common PHP web shells, CobaltStrike module output, remote shell script fetches and suspicious command output.",
  "内置 · 恶意矿池与外带 DNS 域名":
    "Built-in · Cryptomining pools and out-of-band DNS domains",
  "识别主机向公共加密货币矿池及常见带外回显（OOB）平台的异常 DNS 查询。":
    "Detects DNS queries to public cryptocurrency mining pools and common out-of-band interaction domains.",
  "内置 · 内网服务滥用与横向探测":
    "Built-in · Internal service abuse and lateral movement",
  "识别未授权 Redis 写文件/主从复制利用、MySQL 越权连接拒绝及遗留 SMB1 协议协商。":
    "Detects unauthenticated Redis file write or rogue replication, rejected MySQL connections and legacy SMB1 negotiation.",
};

const system: Readonly<Record<string, string>> = {
  未接入: "Not connected",
  "有正文 · 未解析": "Body present · Not parsed",
  "分段表单 · 未读取": "Multipart form · Not read",
  表单: "Form",
  本机管理员: "Local administrator",
  蜜罐联动: "Honeypot automation",
  此路径在触发时仅记录线索: "This path only logs signals when triggered.",
  脚本上报的线索不在封禁条件中:
    "The reported signal did not match the blocking conditions.",
};

function lookup(labels: Readonly<Record<string, string>>, value = "") {
  return locale() === "en" && Object.hasOwn(labels, value)
    ? labels[value]
    : value;
}

// Keep the full name in the tooltip and on the detail view.
const chartNames: Readonly<Record<string, string>> = {
  "跨站脚本 (XSS)": "Cross-site scripting",
  目录穿越与任意文件读取: "Path traversal / file read",
  "服务端请求伪造 (SSRF)": "SSRF",
  "服务端模板与表达式注入 (SSTI)": "Template injection",
  "XML 外部实体注入 (XXE)": "XXE",
};
export function chartCategory(name: string) {
  return locale() === "en" && Object.hasOwn(chartNames, name)
    ? chartNames[name]
    : categoryName(name);
}

export const categoryName = (name?: string) => lookup(classNames, name);
export const builtInLabel = (name?: string) => lookup(templates, name);
export const systemLabel = (name?: string) => lookup(system, name);
