import { locale } from "./locale.ts";

// The local API also serves command-line clients. Preserve its wire format,
// including the original error text, and localize only recognized diagnostics.
const diagnostics: Readonly<Record<string, string>> = {
  // Local console
  "不支持的蜜罐监听地址":"Unsupported honeypot bind address.",
  "本机代理模式不能更改监听地址":"The bind address is fixed in local proxy mode.",
  "蜜罐与管理端不能使用相同端口":"Use a different port from the management console.",
  "监听端口应为 1 到 65535 的整数":"Enter a port from 1 to 65535.",
  "不支持的蜜罐页面":"Unsupported honeypot page.",
  "仅纯蜜罐模式可设置 Web 入口":"The Web endpoint is only available in standalone honeypot mode.",
  "无法监听该端口，请检查端口占用或权限":"Cannot listen on this port. Check whether it is in use and whether you have permission.",
  "请填写有效 IP 或 CIDR，不支持全网地址段":
    "Enter a valid IP or CIDR. A range covering all addresses is not supported.",
  "请先更新本机 Edge 以支持入口策略":
    "Update the local Edge to use access policies.",
  "请先接入可控制请求的业务入口，仅读取日志不能执行入口策略":
    "Connect a gateway that handles requests first. Log monitoring alone cannot enforce access policies.",
  "网站已变更，请刷新": "Site changed. Refresh to continue.",
  "来源 IP 无效": "Invalid source IP.",
  请核对当前网站并确认变更: "Check the current site and confirm the change.",
  自动封禁仅可由蜜罐触发: "Only a honeypot can trigger an automatic block.",
  自动封禁仅可由系统联动触发:
    "Automatic blocks can only be triggered by system policies.",
  "本机 NDR 模块未初始化": "The local NDR module is not initialized.",
  "启用实时旁路抓包前请先选择监听网卡":
    "Select a network interface before enabling live passive capture.",
  "文件格式无效，仅支持标准 PCAP 或 PCAPNG 抓包文件":
    "Invalid file format. Only standard PCAP or PCAPNG captures are supported.",
  "抓包文件大小超过 200 MiB 限制":
    "Capture file exceeds the 200 MiB size limit.",
  "离线分析任务队列已满，请稍后重试":
    "The offline analysis queue is full. Try again shortly.",
  "该抓包任务正在回放分析中，请等待完成后再删除":
    "Wait for replay analysis to finish before deleting this task.",
  "请使用 multipart/form-data 上传抓包文件":
    "Upload the capture file using multipart/form-data.",
  "未收到有效的 file 上传字段": "Missing valid file field in upload.",
  "本机规则校验繁忙，请稍后重试":
    "Rule validation is busy. Try again shortly.",
  "未解析出任何可执行的有效 Suricata alert 规则":
    "No executable Suricata alert rules were found.",
  "内置规则集不可删除，可将其停用":
    "Built-in rulesets cannot be deleted. Disable them instead.",
  "内置规则集只允许启用或停用，如需扩展请新建自定义规则集":
    "Built-in rulesets can only be enabled or disabled. Create a custom ruleset to extend rules.",
  "记录不存在": "Record not found.",
  "配置版本冲突，请刷新后重试":
    "Configuration version conflict. Refresh and try again.",
  "名单所属网站已变更，请刷新":
    "The site for this list changed. Refresh to continue.",
  "记录已变更，请刷新": "Record changed. Refresh to continue.",
  "规则已移除，请刷新": "Rule removed. Refresh to continue.",
  未知操作来源: "Unknown action source.",
  "请核对规则类型、有效期和备注": "Check the rule type, duration and note.",
  "生效中的规则已达 2048 条":
    "The limit of 2,048 active rules has been reached.",
  不支持的名单操作: "Unsupported list operation.",
  "配置检测进行中，请稍后重试":
    "Configuration check in progress. Try again shortly.",
  "配置正在更新，请稍后重试": "Updating configuration. Try again shortly.",
  请确认网站防护模式变更: "Confirm the change to site protection mode.",
  "请核对当前 WAF 网站": "Check the current WAF site.",
  当前接入方式不支持切换防护模式:
    "The current setup does not support switching protection modes.",
  请确认要移除的站点: "Confirm which site to remove.",
  "已有 Nginx 计划，请先取消或恢复原配置":
    "An Nginx plan already exists. Cancel it or restore the original configuration first.",
  "社区版仅支持一个网站，请先移除原网站":
    "Community Edition supports one site. Remove the current site first.",
  回源地址不能指向本机管理端或业务端:
    "The origin must not point to a local management or traffic port.",
  "无法连接上游，请检查端口、协议和证书":
    "Cannot connect to the upstream. Check the port, protocol and certificate.",
  请确认站点与防护范围: "Confirm the site and protection scope.",
  "请先关闭入口自动封禁，再切换模式": "Disable automatic bans on this entry before switching modes.",
  请核对当前蜜罐入口: "Check the active honeypot entry.",
  请先卸载现有蜜罐再切换网站类型:
    "Unmount existing honeypots before changing the site type.",
  "最多挂载 3 个蜜罐": "You can mount up to three honeypots.",
  该路径已经挂载: "This path is already mounted.",
  "社区版只允许一个网站，请先移除当前站点":
    "Community Edition supports one site. Remove the current site first.",
  已有待处理或已接入的网站: "A site is already connected or pending.",
  "未在本机检测到该 Nginx 域名，请重新检测":
    "Nginx does not list this domain locally. Run discovery again.",
  "接入计划已变更，请刷新": "Setup plan changed. Refresh to continue.",
  "请核对当前 Nginx 计划和诱导路径":
    "Check the current Nginx plan and honeypot path.",
  请确认本次配置变更: "Confirm this configuration change.",
  不支持此操作: "Unsupported action.",
  接入状态异常: "Unexpected connection state.",
  不支持该巡检频率: "Unsupported patrol interval.",
  "请使用 HTTPS 网关或本机 HTTP 地址":
    "Use an HTTPS gateway or a local HTTP address.",
  更换网关需要重新填写或清除密钥:
    "Enter a new key or clear the saved key when changing gateways.",
  "需要一个问题，最多保留六轮对话":
    "Enter a question. Up to six conversation turns are supported.",
  "无效对话或单条消息超过 16 KiB":
    "Invalid conversation or a message exceeds 16 KiB.",
  本机助手正在处理另一个任务: "The local assistant is handling another task.",
  "模型未返回有效回答，请检查网关、模型、密钥与调用协议":
    "No valid response from the model. Check the gateway, model, key and API protocol.",
  本机巡检正在进行: "A local patrol is already running.",
  "请先配置 AI 模型": "Configure an AI model first.",
  "翻页位置已失效，请刷新列表": "Page position expired. Refresh the list.",
  日志已轮转或不属于当前站点: "The log has rotated or belongs to another site.",
  请检查分析范围和筛选条件: "Check the analysis range and filters.",
  请核对网站与捕获条件: "Check the site and capture filters.",
  请刷新捕获列表: "Refresh the capture list.",
  "请输入非空的 FireTpl YAML，最大 48 KiB":
    "Enter a nonempty FireTpl YAML document up to 48 KiB.",
  "请输入独立的规则 ID，不可使用 SecVec 前缀":
    "Enter a unique rule ID without the SecVec prefix.",
  "检测策略已更新，请刷新后再修改":
    "Detection policy changed. Refresh before editing.",
  仅允许修改自定义规则: "Only custom rules can be edited.",
  "规则 ID 冲突或发生变化":
    "Rule ID conflicts with another rule or has changed.",
  "最多保存 64 条本机规则": "You can save up to 64 local rules.",
  无效的规则操作: "Invalid rule action.",
  "请输入有效的文本或 HTTP 请求，最多 128 KiB":
    "Enter valid text or an HTTP request up to 128 KiB.",
  未知测试格式: "Unknown test format.",
  "封装后超过 128 KiB，请缩短内容":
    "The wrapped request exceeds 128 KiB. Shorten the input.",
  "编辑时不能更改规则 ID": "You cannot change the ID of an existing rule.",
  "请选择现有规则或输入 YAML": "Select an existing rule or enter YAML.",
  "此规则没有请求阶段，单个 HTTP 请求无法验证响应条件":
    "This rule has no request stage. A single HTTP request cannot test response conditions.",
  本机蜜罐挂载超出限制: "Local honeypot mount limit exceeded.",
  蜜罐策略与站点不匹配: "The honeypot policy does not match the site.",
  "已有多个挂载，请在蜜罐列表逐条调整":
    "Multiple paths are mounted. Adjust them individually in Honeypots.",
  "请使用英文字母、数字、点号、斜线、下划线或短横线":
    "Use letters A–Z, digits, dots, slashes, underscores or hyphens.",
  请使用无须转义的路径: "Choose a path that needs no escaping.",
  "无法验证原站路径，请检查地址和证书":
    "Cannot verify the origin path. Check the address and certificate.",
  "原站未返回 404，已保留业务路径":
    "The origin did not return 404. The site keeps this path.",
  "请先核对 Nginx 接入状态": "Check the Nginx connection first.",
  该入口不能验证原站路径: "This entry point cannot verify the origin path.",
  "配置正在更新，请重试": "Configuration is being updated. Try again.",
  "请核对当前网站、版本和挂载路径":
    "Check the current site, version and mount path.",
  "请按 Yak 脚本上报的线索设置封禁":
    "Choose blocking signals reported by the Yak script.",
  缺少包部署配置: "Missing package deployment settings.",
  "最多同时挂载 3 个蜜罐": "You can mount up to three honeypots at once.",
  "蜜罐脚本已变更，请刷新后重新选择":
    "Honeypot script changed. Refresh and select it again.",
  "挂载或封禁设置已变更，请刷新":
    "Mount or blocking settings changed. Refresh to continue.",
  "挂载已变更，请刷新": "Mount changed. Refresh to continue.",
  未知挂载操作: "Unknown mount action.",
  无法读取本机账号状态: "Cannot read local account status.",
  "本机尚未初始化，请先创建管理员":
    "This host has not been initialized. Create an administrator first.",
  "写入恢复文件失败，请检查本机数据目录权限":
    "Could not write the recovery file. Check permissions on the local data directory.",
  "恢复码已失效，请重新获取": "Recovery code expired. Request another one.",
  "恢复码不正确，请核对本机文件":
    "Incorrect recovery code. Check the local file.",
  "本机账号状态已变更，请重新登录":
    "Local account status changed. Sign in again.",
  请检查本机管理员账号: "Check the local administrator account.",
  "未找到本站语义记录，可能已轮转":
    "No semantic record found for this site. Older records may have rotated out.",
  请检查研判时间和筛选条件: "Check the time range and filters.",
  "翻页位置无效，请刷新列表": "Invalid page position. Refresh the list.",
  "已有 Nginx 接入计划，不能同时运行第二个站点":
    "An Nginx plan is already active. You cannot run a second site.",
  请检查输入格式与大小: "Check the input format and size.",
  请检查本机管理令牌: "Check the local management token.",
  "本机已有账号，请使用用户名和密码登录":
    "Local accounts already exist. Sign in with your username and password.",
  请先通过本机恢复文件创建管理员:
    "Create an administrator using the local recovery file first.",
  "尝试次数过多，请稍后再试": "Too many attempts. Try again later.",
  用户名或密码错误: "Incorrect username or password.",
  本机会话已满: "Local session limit reached.",
  无法读取本机管理员状态: "Cannot read the local administrator status.",
  请先在本机控制台创建管理员:
    "Create an administrator in the local console first.",
  请重新登录: "Sign in again.",
  监控用户仅可查看和进行离线研判:
    "Viewers can only view data and run offline tests.",
  请刷新后重试: "Refresh and try again.",
  本机正在校验脚本: "This host is validating a script.",
  "脚本校验繁忙，请稍后重试": "Script validation is busy. Try again shortly.",
  "测试繁忙，请稍后再试": "Testing is busy. Try again shortly.",
  监控用户仅可测试已有规则: "Viewers can only test existing rules.",
  用户名无效: "Invalid username.",
  不能移除或降级当前管理员:
    "You cannot remove or demote the current administrator.",
  请选择管理员或监控用户: "Select Administrator or Viewer.",
  请至少保留一名本机管理员: "Keep at least one local administrator.",
  无效操作: "Invalid action.",
  "保存失败，请检查用户名是否重复":
    "Could not save the account. Check whether the username is already taken.",
  用户不存在: "User not found.",
  "密码需要 12 至 72 字节，不能全为空格":
    "Use 12–72 bytes for the password and include a non-space character.",
  "初始化请求过多，请稍后再试": "Too many setup requests. Try again shortly.",
  无法读取本机用户: "Cannot read the local user.",
  "生成验证码失败，请重试":
    "Could not generate the verification code. Try again.",
  "验证已失效，请重新开始": "Verification expired. Start again.",
  两次输入的密码不一致: "Passwords do not match.",
  "验证码已失效，请换一张": "Verification code expired. Request a new image.",
  "验证码错误次数过多，请重新开始": "Too many incorrect codes. Start again.",
  "验证码错误，请重新输入": "Incorrect verification code. Try again.",
  "保存失败，请重新验证": "Save failed. Verify again.",
  "管理员账号已变更，请重新开始": "Administrator account changed. Start again.",
  "无法创建管理员，请检查本机数据库后重新登录":
    "Could not create the administrator. Check the local database and sign in again.",
  "本机已完成初始化，请重新登录": "Setup is already complete. Sign in again.",
  请先接入网站: "Connect a site first.",
  "蜜罐包、版本或路由前缀不一致，请刷新":
    "Honeypot package, version or route prefix mismatch. Refresh to continue.",
  请核对响应入口的路径范围:
    "Check the path scope for the response entry point.",
  请至少启用一种入口或直接访问路径:
    "Enable at least one entry point or direct access path.",
  "单包最多启用 24 条诱饵路径":
    "You can enable up to 24 decoy paths per package.",
  "请更新本机 Edge 以支持响应入口":
    "Update the local Edge to use response entry points.",
  "网站模式的公开路径请使用精确匹配，避免接管业务目录":
    "Use exact matches for public paths on a site so they do not take over existing directories.",
  "Yak 脚本未获本机信任": "This host does not trust the Yak script.",
  "部署或封禁设置已变更，请刷新后再操作":
    "Deployment or blocking settings changed. Refresh first.",
  请确认蜜罐变更: "Confirm the honeypot changes.",
  未知蜜罐操作: "Unknown honeypot action.",
  "请填写 1–28 字的名称和最多 120 字的描述":
    "Use 1–28 characters for the name and up to 120 for the description.",
  "内置脚本只能复制，不能覆盖":
    "Built-in scripts can be copied but cannot be overwritten.",
  "脚本已变更或为内置蜜罐，请刷新":
    "The script changed or is built in. Refresh to continue.",
  "该蜜罐正在使用，请先卸载或另存副本":
    "Honeypot in use. Unmount it or save a copy.",
  "请刷新，最多保留 24 个自定义蜜罐":
    "You can keep up to 24 custom honeypots. Refresh to continue.",
  "名称已存在，请换一个名称": "Name already in use. Choose another one.",
  "请上传不超过 8 MiB 的蜜罐 ZIP 包": "Upload a honeypot ZIP up to 8 MiB.",
  "ZIP 文件路径不规范": "Invalid path in ZIP archive.",
  "单站点社区版仅支持 HTTP 蜜罐，不能启用虚拟网络":
    "Single-site Community Edition supports HTTP honeypots only. Virtual networking is unavailable.",
  "本机最多支持 64 个测试和 24 条诱饵路径":
    "This host supports up to 64 tests and 24 decoy paths.",
  本机蜜罐包标识或哈希冲突: "Local honeypot package ID or hash conflict.",
  "蜜罐包最多 8 MiB": "Honeypot packages can be up to 8 MiB.",
  "文件有变动或该 Yak 脚本未经本机信任，请核对脚本指纹":
    "The file changed or the script is untrusted. Check the script fingerprint.",
  请选择验证或安装: "Choose validation or installation.",
  "本机最多安装 24 个自定义包": "This host supports up to 24 custom packages.",
  "原安装包已移除，请刷新": "Original package removed. Refresh to continue.",
  "内置包不能覆盖，请更改 meta.json 的 id 后另存":
    "Cannot overwrite a built-in package. Change id in meta.json and save a copy.",
  "同 ID 的蜜罐包已变更，请重新核对版本":
    "The package with this ID changed. Check the version again.",
  "蜜罐正在使用，请先卸载挂载或另存副本":
    "Honeypot in use. Unmount it or save a copy.",
  未找到蜜罐包: "Honeypot package not found.",
  "请选择触发线索，自动封禁时长为 1 分钟至 30 天":
    "Choose a blocking signal and a duration between 1 minute and 30 days.",
  请核对敏感线索类型: "Check the sensitive signal type.",
  "Yak 执行失败或超时，请检查脚本":
    "Yak execution failed or timed out. Check the script.",
  "每次请求最多上报 4 条线索":
    "Up to four signals can be reported per request.",
  "脚本返回了无效 JSON": "The script returned invalid JSON.",
  请核对模拟请求: "Check the simulated request.",
  未知线索类别: "Unknown signal category.",
  "Yak 脚本须为 UTF-8 文本，最大 16 KiB":
    "Use UTF-8 text up to 16 KiB for the Yak script.",
  "请用 w.WriteHeader 或 w.Write 定义响应":
    "Define a response with w.WriteHeader or w.Write.",
  "只允许定义一个 honeypotRouter": "Only one honeypotRouter can be defined.",
  请使用双引号或反引号字符串: "Use double-quoted or backtick strings.",
  字符串无效: "Invalid string.",
  "一个条件最多组合 8 项": "A condition can combine up to eight terms.",
  "req 只提供 method 和已脱敏的线索标记":
    "req only provides method and redacted signal flags.",
  "method 只支持 == 或 !=": "method supports only == and !=.",
  "请使用大写 HTTP 方法": "Use an uppercase HTTP method.",
  "条件最多嵌套 6 层": "Conditions can be nested up to six levels.",
  "最多 64 条语句": "Up to 64 statements are allowed.",
  "report 首项必须是 kind": "The first report entry must be kind.",
  未知的线索类型: "Unknown signal type.",
  "线索说明最多 512 字节，不能换行":
    "Signal notes can contain up to 512 bytes and no line breaks.",
  "仅允许添加静态 notes 和 fields": "Only static notes and fields are allowed.",
  "仅支持 200、201、202、400、401、403、404、405、409、429、503":
    "Only 200, 201, 202, 400, 401, 403, 404, 405, 409, 429 and 503 are supported.",
  "响应正文合计最多 4 KiB": "Response bodies can total up to 4 KiB.",
  "只允许设置 Content-Type": "Only Content-Type can be set.",
  "只允许 JSON 或纯文本响应": "Only JSON or plain text responses are allowed.",
  "只支持 Write、WriteHeader 和 Header().Set":
    "Only Write, WriteHeader and Header().Set are supported.",
  "只支持 if / else、report、w 写入响应和 return":
    "Only if / else, report, responses written with w, and return are supported.",
  "fields 最多 16 项，键名不可重复且最长 64 字节，值最长 1024 字节":
    "Use up to 16 fields with unique keys of at most 64 bytes and values up to 1,024 bytes.",
  // Edge
  请求格式错误: "Invalid request format.",
  读取事件失败: "Could not read events.",
  需要本机管理令牌: "Local management token required.",
  仅限本机: "Local access only.",
  来源不匹配: "Origin mismatch.",
  已关闭: "Closed.",
  "值守需要 HTTPS 或本机模型地址、模型名以及至少一分钟间隔":
    "Patrols require an HTTPS or local model URL, a model name and an interval of at least one minute.",
  值守已运行: "A patrol is already running.",
  模型服务暂不可用: "Model service temporarily unavailable.",
  找不到本机命中记录: "No local detection record found.",
  只能从检测命中标注误报: "Only detections can be marked as false positives.",
  漏报请直接选择检测覆盖情况:
    "For missed detections, select the detection coverage directly.",
  请选择检测覆盖情况: "Select detection coverage.",
  未知标注类型: "Unknown annotation type.",
  "--local-proxy 需要独立的回环业务监听地址":
    "--local-proxy requires a separate loopback traffic listener",
  "管理端仅允许绑定本机回环 IP":
    "The management address must use a loopback IP.",
  "已绑定其他站点，不能追加第二个网站":
    "This instance already protects another site. You cannot add a second site.",
  "使用已保存的站点配置，首次配置参数不再覆盖本机策略":
    "Using the saved site configuration. Initial setup flags no longer override local policy.",
  "首次配置需要 --site": "Initial setup requires --site.",
  "该数据目录已有运行中的 Edge":
    "An Edge instance is already running in this data directory.",
  "本机数据由更高版本创建，请使用兼容版本或恢复备份":
    "This data directory was created by a newer version. Use a compatible version or restore a backup.",
  "配置已变更，请刷新后重试": "Configuration changed. Refresh and try again.",
  // Site setup
  重复的网站块: "Duplicate site block.",
  域名不在客户端认证网站内:
    "This domain is not part of a site using client authentication.",
  "日志观察需要明确的 HTTP / HTTPS TCP 入口":
    "Log monitoring requires explicit HTTP or HTTPS TCP listeners.",
  日志配置修改范围重叠: "Overlapping log configuration changes.",
  "请显式配置 http access_log 后再接入客户端认证网站，以保留业务日志策略":
    "Configure http access_log explicitly before connecting a site with client authentication to preserve its log policy.",
  "未找到 HTTP 日志策略": "HTTP logging policy not found.",
  "Nginx http 配置块未找到": "Nginx http block not found.",
  客户端证书网站只允许不可拦截的日志观察:
    "Sites using client certificates support non-blocking log monitoring only.",
  "尚未收到全部 HTTP / HTTPS 入口的本机观察日志":
    "Still waiting for local logs from all HTTP and HTTPS listeners.",
  "上次部署被中断，已恢复原配置":
    "The last deployment was interrupted. Original configuration restored.",
  "Edge 正在停止": "Edge is shutting down.",
  网站防护模式无效: "Invalid site protection mode.",
  "接入计划不存在，请重新选择网站":
    "Setup plan not found. Select a site again.",
  请选择网站防护模式: "Choose a site protection mode.",
  "此网站由 Nginx 日志旁路观察，保留客户端证书认证，只支持观察放行":
    "Nginx is monitoring logs and retaining client certificate authentication. Only observe mode is available.",
  当前接入状态不能切换模式: "Cannot switch modes in this connection state.",
  未知的网站接入操作: "Unknown site setup action.",
  "Windows Nginx 请使用手动接入；自动上线需要原子配置替换":
    "Use manual setup for Nginx on Windows. Automatic deployment requires atomic file replacement.",
  "请选择具体域名或 IP 网站": "Choose a specific domain or IP site.",
  社区版只允许一个网站: "Community Edition supports one site.",
  "Edge 网站发现未启用": "Site discovery is disabled on Edge.",
  "请重新检测，获取最新网站状态": "Run discovery again to refresh site status.",
  "域名入口已变化，请重新检测后确认接入范围":
    "The entry points changed. Run discovery again and confirm the scope.",
  "请将同一域名的所有 HTTP / HTTPS 入口一并接入":
    "Connect all HTTP and HTTPS listeners for this domain together.",
  "此网站已由其他 Edge 接入，请到对应节点管理，避免重复代理":
    "Another Edge already manages this site. Use that node to avoid proxying twice.",
  "自动上线当前支持 Nginx；其他服务器仍可查看详情并手动接入":
    "Automatic setup supports Nginx. You can view details and set up other servers manually.",
  选择的域名与网站记录不一致:
    "The selected domain does not match the site record.",
  "IP 网站不能包含未选择的域名":
    "An IP site cannot include unselected domains.",
  "IP 不属于所选监听入口": "The IP does not belong to this listener.",
  "该网站尚未观察到监听，不能直接上线":
    "No active listener was observed. The site cannot go live yet.",
  "客户端证书网站支持日志观察；如需拦截，请单独配置入口以保留客户端认证":
    "Sites with client certificates support log monitoring. For enforcement, configure a separate entry point that preserves client authentication.",
  "网站记录过期或跨越多个 Nginx 实例，请重新检测并确认入口":
    "Site record expired or covers multiple Nginx instances. Run discovery again and confirm the listeners.",
  "未识别 Nginx 主配置文件": "Nginx main configuration not found.",
  "检测后配置已变化，请重新检测":
    "Configuration changed after discovery. Run discovery again.",
  配置快照超出自动接入上限: "Snapshot exceeds the automatic setup limit.",
  主配置未被完整检测: "Discovery did not cover the full main configuration.",
  "未找到可执行的 Nginx": "Nginx executable not found.",
  "root Edge 只能接管 root 启动的 Nginx；请使用与 Nginx 主进程相同的用户运行 Edge":
    "Run Edge as the same user as the Nginx master process. Root Edge can only manage Nginx started by root.",
  "无法识别本机 Nginx 构建参数": "Cannot determine local Nginx build options.",
  "未识别 Nginx prefix，不能安全校验":
    "Cannot safely validate an unknown Nginx prefix.",
  "Nginx prefix 必须是已识别的绝对路径":
    "The Nginx prefix must be a known absolute path.",
  "无法确认 Nginx pid 路径": "Cannot determine the Nginx PID file path.",
  "同一域名和端口在不同地址使用不同配置，请分开确认后接入":
    "This domain and port use different configurations on different addresses. Confirm each separately.",
  网站配置超出自动接入预览上限:
    "Site configuration exceeds the automatic setup preview limit.",
  "include 文件集合已变化，请重新检测":
    "Included files changed. Run discovery again.",
  "当前计划不能重复检查，请重新生成":
    "Generate a new plan before checking again.",
  "接入计划已过期，请重新生成": "Setup plan expired. Generate a new one.",
  "Edge 防护规则": "Edge protection rules",
  "尚无有效规则，请先在规则管理中发布并等待节点加载":
    "No active rules. Publish rules and wait for the node to load them.",
  "未加载有效防护规则，不能上线新网站":
    "Load active protection rules before connecting a new site.",
  "内存策略已加载，断连后继续执行；命中结果由 Edge 上报":
    "Policy loaded in memory. Edge continues enforcement offline and reports matches.",
  "SecVec 已加载，回源前拦截高可信攻击":
    "SecVec loaded. High-confidence attacks are blocked before reaching the origin.",
  "仅观察，检测命中只记录，正文仅采样前 64 KiB":
    "Observe only. Matches are logged and only the first 64 KiB of each body is sampled.",
  "保留 Nginx 原有 TLS 客户端认证与路由；异步观察请求元数据和真实响应状态，不采集正文，不经过 Edge 代理":
    "Nginx retains TLS client authentication and routing. Request metadata and response status are monitored asynchronously, without collecting bodies or proxying through Edge.",
  原配置一致性: "Original configuration integrity",
  "域名的所有入口及完整 include 快照未变化":
    "All domain listeners and the full include snapshot are unchanged.",
  "Nginx 完整配置": "Full Nginx configuration",
  "本机 nginx -t 已通过，生产配置尚未切换":
    "Local nginx -t passed. Production configuration has not switched yet.",
  "Edge 本机端口": "Local Edge port",
  请先完成配置校验: "Validate the configuration first.",
  "防护规则已撤回或到期，请加载有效规则后再上线":
    "Protection rules expired or were withdrawn. Load active rules before going live.",
  "所有入口均已通过 Nginx → Edge → 原网站回源验证":
    "All listeners passed the Nginx → Edge → origin check.",
  "全部入口的请求日志已到达本机观察器；原有认证、响应与路由继续由 Nginx 执行":
    "Local monitor received logs from all listeners. Nginx continues to handle authentication, responses and routing.",
  "HTTP / HTTPS 入口": "HTTP / HTTPS listeners",
  当前状态不能恢复: "Cannot restore in the current state.",
  "Nginx PID 文件不可用，不能确认重载目标":
    "Nginx PID file unavailable. Cannot confirm the reload target.",
  "Nginx PID 无效": "Invalid Nginx PID.",
  "缺少本机 Nginx 进程证据": "No evidence of a local Nginx process.",
  "Nginx 重载目标程序与检测不一致":
    "The Nginx reload target differs from the detected executable.",
  "Nginx PID 与本次检测实例不一致，请重新检测，未执行重载":
    "The Nginx PID no longer matches the detected instance. Reload skipped. Run discovery again.",
  "配置修改范围重叠，请重新检测":
    "Configuration changes overlap. Run discovery again.",
  "配置必须为不超过 2 MB 的普通文件":
    "Use a regular configuration file up to 2 MB.",
  "动态 include 需要手动接入": "Dynamic includes require manual setup.",
  "include 层级过深": "Includes are nested too deeply.",
  "include 未被完整检测": "Discovery did not cover all includes.",
  站点源文件不在本次配置快照内:
    "Site source file is outside the current snapshot.",
  "无法唯一定位 server 块（同一行多个块需先分行）":
    "Cannot identify a unique server block. Put blocks on separate lines.",
  重复的配置块: "Duplicate configuration block.",
  客户端证书认证: "Client certificate authentication",
  "监听或域名位于共享 include 中，请先使用独立 server 块":
    "A shared include defines the listener or domain. Use a separate server block first.",
  "请显式配置 listen 后重新检测":
    "Set listen explicitly and run discovery again.",
  "域名不在所选 server_name 中":
    "The domain is missing from the selected server_name.",
  "IP 默认入口仍含其他域名，不能整体接管":
    "The default IP listener includes other domains and cannot be taken over as a whole.",
  "特殊 TLS 配置需手动处理": "Custom TLS settings require manual setup.",
  "listen 参数不完整": "Incomplete listen parameters.",
  "PROXY protocol 和 Unix 入口需要手动接入":
    "PROXY protocol and Unix listeners require manual setup.",
  监听配置无法确定: "Cannot determine listener configuration.",
  "Windows 不支持自动 Nginx 上线":
    "Automatic Nginx setup is unavailable on Windows.",
  "自动 Nginx 上线当前需要 Unix 文件原子替换语义":
    "Automatic Nginx setup requires Unix atomic file replacement.",
  网站证书无法解析: "Cannot parse the site certificate.",
  该域名未纳入此接入计划: "This domain is outside the selected plan.",
  入口不属于当前接入计划: "This entry point is outside the current plan.",
  "新 Nginx worker 尚未接入 Edge":
    "New Nginx workers have not connected to Edge yet.",
  入口稳定性验证尚未完成: "Listener stability check is still running.",
  "原网站 worker 尚未完成恢复": "Origin workers have not finished recovering.",
  原网站恢复稳定性验证尚未完成:
    "Origin recovery stability check is still running.",
  // Honeypot packages
  "report 必须是非空 map": "report must be a nonempty map.",
  "report.kind 必须是 credential/download/beacon/anomaly/custom/vpn_tunnel_up/vpn_probe":
    "report.kind must be credential, download, beacon, anomaly, custom, vpn_tunnel_up or vpn_probe.",
  "report.notes 超过 512 字节": "report.notes exceeds 512 bytes.",
  "report.fields 最多 16 项": "report.fields allows up to 16 entries.",
  "Header 名称不能为空": "Header name cannot be empty.",
  "Header 名称不能超过 64 个字符": "Header name cannot exceed 64 characters.",
  "Header 名称必须是 RFC 7230 token": "Header name must be an RFC 7230 token.",
  "regex 模式必须提供 pattern": "Regex mode requires pattern.",
  "pattern 不能超过 256 个字符": "pattern cannot exceed 256 characters.",
  "pattern 必须恰好包含一个捕获组":
    "pattern must contain exactly one capture group.",
  "规则标识需要 1–64 个字符": "Use 1–64 characters for the rule ID.",
  缺少蜜罐包标识: "Missing honeypot package ID.",
  "包哈希必须是 64 位十六进制":
    "The package hash must contain 64 hexadecimal digits.",
  "meta.json 必须恰好包含一个 JSON 对象":
    "meta.json must contain exactly one JSON object.",
  "id 必须匹配 ^[a-z0-9][a-z0-9._-]{0,63}$":
    "id must match ^[a-z0-9][a-z0-9._-]{0,63}$.",
  "name 需要 1–160 个字符": "name must contain 1–160 characters.",
  "version 无效": "Invalid version.",
  "description 不能超过 1200 个字符":
    "description cannot exceed 1,200 characters.",
  缺少漏洞类型: "Missing vulnerability type.",
  "severity 必须是 low/medium/high/critical":
    "severity must be low, medium, high or critical.",
  "retentionDays 必须为 1–30": "retentionDays must be 1–30.",
  "tests 最多 32 条": "tests allows up to 32 cases.",
  测试名称不能为空或重复: "Test names must be unique and nonempty.",
  "测试路径必须以 / 开头": "Test paths must start with /.",
  "测试缺少 HTTP 方法": "Missing HTTP method for test.",
  "tokenSource 必须是 path/header/body/decoy":
    "tokenSource must be path, header, body or decoy.",
  "期望状态码必须为 200–599": "Expected status must be 200–599.",
  "bodyContains 不能超过 1024 个字符":
    "bodyContains cannot exceed 1,024 characters.",
  "reports 必须为 0–8": "reports must be 0–8.",
  "entry.mode 必须是 header 或 html-comment":
    "entry.mode must be header or html-comment.",
  "html-comment 模式下 headerName 必须为空":
    "Leave headerName empty in html-comment mode.",
  "pathScope 必须是同站绝对路径":
    "pathScope must be an absolute path on this site.",
  "match 必须是 exact 或 prefix": "match must be exact or prefix.",
  "injectOn 必须是 html 或 all2xx": "injectOn must be html or all2xx.",
  "excludePaths 最多 16 条": "excludePaths allows up to 16 entries.",
  排除路径必须是同站绝对路径:
    "Excluded paths must be absolute paths on this site.",
  "basePath 非法或与保留路径冲突":
    "basePath is invalid or conflicts with a reserved path.",
  "methods 需要 1–8 个方法": "methods must contain 1–8 methods.",
  "HTTP 方法无效": "Invalid HTTP method.",
  "v1 只支持 ip 绑定": "v1 only supports IP binding.",
  "token TTL 必须为 300–86400 秒": "Token TTL must be 300–86,400 seconds.",
  "maxSessions 必须为 128–16384": "maxSessions must be 128–16,384.",
  "crossIP 只支持 link-session；跨 IP 请求必须归并，不能拒绝":
    "crossIP only supports link-session. Requests from different IPs must be linked, not rejected.",
  "mergeLimit 必须为 1–100": "mergeLimit must be 1–100.",
  "token prefix 必须为 1–32 位字母/数字/._-，且不能包含 --":
    "Use 1–32 letters, digits, dots, underscores or hyphens for the token prefix. Double hyphens are disallowed.",
  "token base length 必须为 6–8 位":
    "Token base length must be 6–8 characters.",
  "token suffix length 必须为 2–4 位":
    "Token suffix length must be 2–4 characters.",
  "至少需要 path 或 header 触发":
    "At least one path or header trigger is required.",
  请求体永远不能用于触发: "The request body cannot trigger a match.",
  "denyBody 必须为 true": "denyBody must be true.",
  "headerTriggers 最多 8 项": "headerTriggers allows up to eight entries.",
  "headerTriggers 与 headerNames/headerExtract 互斥":
    "Choose either headerTriggers or headerNames/headerExtract.",
  "header 触发需要配置 headerTriggers 或 headerNames":
    "Header triggers require headerTriggers or headerNames.",
  "Header 名称重复": "Duplicate header name.",
  "extract 必须是 raw/path/auto/regex":
    "extract must be raw, path, auto or regex.",
  "headerNames 最多 8 个": "headerNames allows up to eight names.",
  "headerExtract 必须是 raw/path/auto/regex":
    "headerExtract must be raw, path, auto or regex.",
  "v1 只支持 yak": "v1 only supports yak.",
  "必须配置 honeypotEntry 和 honeypotRouter":
    "Configure both honeypotEntry and honeypotRouter.",
  "timeoutMs 必须为 50–5000": "timeoutMs must be 50–5,000.",
  "v1 只支持 pool=1": "v1 only supports pool=1.",
  "bodyPrefixBytes 必须为 0–8192": "bodyPrefixBytes must be 0–8,192.",
  "capture.headers 最多 16 个": "capture.headers allows up to 16 headers.",
  "secretFields 最多 32 个": "secretFields allows up to 32 fields.",
  "storeCredentials 必须是 encrypted 或 redacted":
    "storeCredentials must be encrypted or redacted.",
  "assets 最多 64 个": "assets allows up to 64 entries.",
  "asset 必须是 assets/ 下的相对路径":
    "Use relative asset paths under assets/.",
  "asset 路径重复": "Duplicate asset path.",
  "包内路径诱饵最多 16 条": "Each package allows up to 16 decoy paths.",
  "诱饵标识需要 1–56 个字母/数字/._- 字符":
    "Use 1–56 letters, digits, dots, underscores or hyphens for the decoy ID.",
  诱饵标识重复: "Duplicate decoy ID.",
  "诱饵路径必须是站内合法绝对路径且不能为 / 或包含 ..":
    "Use an absolute path on this site, excluding / and paths containing ..",
  诱饵路径重复: "Duplicate decoy path.",
  "诱饵匹配模式仅支持 exact 或 prefix":
    "Decoy matching supports only exact and prefix.",
  "诱饵 HTTP 方法最多 8 个": "Each decoy allows up to eight HTTP methods.",
  "包含无效的 HTTP 方法": "Invalid HTTP method in list.",
  "entryMode 必须是空、html-comment 或 header":
    "entryMode must be empty, html-comment or header.",
  "disabledDecoys 最多 32 项": "disabledDecoys allows up to 32 entries.",
  "WireGuard 公网接入地址必须是合法的 host:port":
    "Use a valid host:port for the public WireGuard endpoint.",
  "OpenVPN 公网接入地址必须是合法的 host:port":
    "Use a valid host:port for the public OpenVPN endpoint.",
  "vpn.networkName 必须匹配 ^[a-z0-9][a-z0-9._-]{0,63}$":
    "vpn.networkName must match ^[a-z0-9][a-z0-9._-]{0,63}$.",
  "vpn.subnet 必须是私网或 CGNAT IPv4 CIDR（掩码长度 16–28）":
    "vpn.subnet must be a private or CGNAT IPv4 CIDR with a prefix length of 16–28.",
  "vpn.protocols 至少需要 wireguard 或 openvpn 之一":
    "vpn.protocols requires wireguard or openvpn.",
  "vpn.protocols 仅支持 wireguard 或 openvpn":
    "vpn.protocols supports only wireguard and openvpn.",
  "vpn.nodes 需要 1–32 个虚拟内网节点":
    "vpn.nodes requires 1–32 virtual network nodes.",
  "虚拟节点 id 无效或重复": "Invalid or duplicate virtual node ID.",
  "虚拟节点名称需要 1–80 个字符":
    "Use 1–80 characters for a virtual node name.",
  "虚拟节点 address 必须是子网内的可用 IPv4 地址":
    "Use an available IPv4 address within the subnet for each virtual node.",
  "虚拟节点 IP 地址重复": "Duplicate virtual node IP.",
  "每个虚拟节点需要 1–16 个端口服务": "Each node requires 1–16 services.",
  "端口必须在 1–65535 之间且不能在同一节点重复":
    "Ports must be unique per node and within 1–65,535.",
  "服务协议仅支持 http/ssh-banner/redis-resp/mysql-greeting/tcp-banner":
    "Supported protocols are http, ssh-banner, redis-resp, mysql-greeting and tcp-banner.",
  "banner 不能超过 512 字节": "banner cannot exceed 512 bytes.",
  "蜜罐包解压后超过 16 MiB": "Extracted honeypot package exceeds 16 MiB.",
  "蜜罐包超过 8 MiB": "Honeypot package exceeds 8 MiB.",
  "meta.json 超过 1 MiB": "meta.json exceeds 1 MiB.",
  "honeypot.yak 超过 256 KiB": "honeypot.yak exceeds 256 KiB.",
  "蜜罐包只能包含 honeypot.yak 或 honeypot.yakc 之一":
    "Include either honeypot.yak or honeypot.yakc, not both.",
  "honeypot.yakc 超过 256 KiB": "honeypot.yakc exceeds 256 KiB.",
  "蜜罐包资源超过 64 个": "Honeypot package contains more than 64 assets.",
  "蜜罐包缺少 meta.json": "Missing meta.json in honeypot package.",
  "蜜罐包缺少 honeypot.yak": "Missing honeypot.yak in honeypot package.",
  "edgeID 不能为空": "edgeID cannot be empty.",
  "token signer 不能为空": "Token signer is required.",
  蜜罐包为空: "Empty honeypot package.",
  "蜜罐 registry 已关闭": "Honeypot registry closed.",
  "社区版支持 HTTP 蜜罐包":
    "Community Edition supports HTTP honeypot packages.",
  蜜罐绑定配置无效: "Invalid honeypot binding.",
  蜜罐包哈希与绑定不一致: "Package hash does not match the binding.",
  "蜜罐包 ID 与绑定不一致": "Package ID does not match the binding.",
  "蜜罐 Yak 引擎暂不可用": "Yak engine temporarily unavailable.",
  "蜜罐 runtime 已关闭": "Honeypot runtime closed.",
  "honeypotEntry 必须返回 string": "honeypotEntry must return a string.",
  "honeypotEntry 返回内容没有 token":
    "honeypotEntry returned content without a token.",
  "HTML 注释内容非法或超过 4 KiB":
    "Invalid HTML comment or content exceeds 4 KiB.",
  "Header 内容非法或超过 1024 字节":
    "Invalid header value or content exceeds 1,024 bytes.",
  "Link 入口必须是同站绝对路径":
    "Link entry points must be absolute paths on this site.",
  未知的入口模式: "Unknown entry mode.",
  "蜜罐 runtime 关闭超时": "Honeypot runtime timed out while closing.",
  "无法生成唯一蜜罐 token": "Could not generate a unique honeypot token.",
  "token key 至少需要 16 字节": "Token keys must be at least 16 bytes.",
  "token 缺少 edge/rule/session": "Token is missing edge, rule or session.",
  "蜜罐 runtime 未注册": "Honeypot runtime not registered.",
  蜜罐视图未启用: "Honeypot view disabled.",
  "observe 模式必须返回 404，不能落入源站":
    "Observe mode must return 404 without reaching the origin.",
  "token 路径未被识别": "Token path not recognized.",
  "trigger 未命中": "Trigger did not match.",
  "没有配置 header 触发": "No header trigger configured.",
  "预期不触发，但 router 被调用": "Unexpected router call.",
  "预期触发，但 router 未调用": "Router was not called as expected.",
  "会话不存在或 token 已过期": "Session not found or token expired.",
  会话不存在: "Session not found.",
  "已选择 asset 响应，不能再写 body":
    "An asset response is selected. Cannot write a body.",
  下载文件名无效: "Invalid download name.",
  "已写 body，不能再选择 asset 响应":
    "A body has already been written. Cannot select an asset response.",
  没有可用的蜜罐包: "No honeypot package available.",
  "Location 必须是同站绝对路径":
    "Location must be an absolute path on this site.",
};

// Anchored service formats. Do not translate file names, IPs or the original
// text of nested tool errors. A few errors wrap another known diagnostic.
const formats: [RegExp, string][] = [
  [
    /^网段应从网络地址开始，请核对 (.+)$/u,
    "Start the range at its network address. Check $1.",
  ],
  [
    /^(.+) 已有生效规则，请在黑白名单中调整$/u,
    "$1 already has an active rule. Edit it in IP access lists.",
  ],
  [
    /^与 (.+) 的生效规则冲突，请先解除相反规则$/u,
    "This conflicts with an active rule for $1. Remove the opposing rule first.",
  ],
  [
    /^路径 (.+) 与 (.+) 重叠，请先核对挂载$/u,
    "Path $1 overlaps with $2. Check the mounts first.",
  ],
  [/^请核对隔离路径 (.+)$/u, "Check the isolated path $1."],
  [
    /^内置蜜罐 (.+) 加载失败 · (.+)$/u,
    "Could not load built-in honeypot $1 · $2",
  ],
  [
    /^自定义蜜罐 (.+) 加载失败 · (.+)$/u,
    "Could not load custom honeypot $1 · $2",
  ],
  [/^Yak 校验失败 · (.+)$/u, "Yak validation failed · $1"],
  [/^Yak 第 (\d+) 行 · (.+)$/u, "Yak line $1 · $2"],
  [/^需要 (.+)$/u, "Expected $1"],
  [/^请勿重复填写 (.+)$/u, "Duplicate field $1"],
  [
    /^配置已被其他操作修改：(.+)。请重新检测，不会覆盖现有更改$/u,
    "Configuration changed elsewhere: $1. Run discovery again. Existing changes will be kept.",
  ],
  [
    /^恢复网站 (.+) 的 Edge 端口失败：(.+)$/u,
    "Could not restore the Edge port for $1: $2",
  ],
  [
    /^恢复中断的网站事务失败：(.+)$/u,
    "Could not restore the interrupted site operation: $1",
  ],
  [
    /^该配置文件已有 (.+) 的接入计划。请先恢复原配置，或将域名拆分为独立配置文件后重新检测$/u,
    "This file already has a plan for $1. Restore the original configuration or separate the domains into different files and run discovery again.",
  ],
  [/^Nginx 配置校验失败：(.+)$/u, "Nginx configuration check failed: $1"],
  [
    /^127\.0\.0\.1:(\d+) 已启动，仅接收本机 Nginx 流量$/u,
    "127.0.0.1:$1 is listening for local Nginx traffic only.",
  ],
  [/^Nginx 重载失败：(.+)$/u, "Nginx reload failed: $1"],
  [/^自动恢复未完成：(.+)$/u, "Automatic recovery incomplete: $1"],
  [
    /^上线验证失败，已恢复原配置：(.+)$/u,
    "Deployment check failed. Original configuration restored: $1",
  ],
  [
    /^(.+) 存在外部更改，保留现场并停止自动恢复$/u,
    "$1 changed externally. Automatic recovery stopped to preserve the current files.",
  ],
  [
    /^配置文件还承载 (.+)，请先恢复或取消该网站，再恢复 (.+)$/u,
    "This configuration file also serves $1. Restore or cancel that site before restoring $2.",
  ],
  [/^include 文件不存在：(.+)$/u, "Included file not found: $1"],
  [
    /^检测未完整覆盖 include：(.+)，请重新检测$/u,
    "Discovery missed part of an include: $1. Run discovery again.",
  ],
  [
    /^该网站使用 (.+)，自动接入无法保持原语义，请使用手动接入$/u,
    "Automatic setup cannot preserve $1 on this site. Use manual setup.",
  ],
  [
    /^root Edge 不能执行非 root 所有或可被其他用户修改的 Nginx 路径：(.+)$/u,
    "Root Edge cannot execute Nginx paths owned by other users or writable by them: $1",
  ],
  [/^Edge 端口不可用：(.+)$/u, "Edge port unavailable: $1"],
  [/^原网站返回 HTTP (\d+)$/u, "Origin returned HTTP $1"],
  [
    /^原网站本机端口已被占用，请重新生成：(.+)$/u,
    "Local origin port in use. Generate a new plan: $1",
  ],
  [/^report\.fields\[(.+)\] 过长$/u, "report.fields[$1] is too long."],
  [/^Header (.+) 在禁止列表中$/u, "Header $1 is not allowed."],
  [
    /^Header (.+) 使用了禁止前缀 (.+)$/u,
    "Header $1 uses a disallowed prefix $2.",
  ],
  [/^pattern 编译失败：(.+)$/u, "Could not compile pattern: $1"],
  [/^schema 必须为 (.+)$/u, "schema must be $1"],
  [
    /^蜜罐包不允许符号链接：(.+)$/u,
    "Symbolic links are not allowed in a honeypot package: $1",
  ],
  [
    /^蜜罐包根目录不允许目录：(.+)$/u,
    "Directory not allowed at the package root: $1",
  ],
  [
    /^蜜罐包只允许普通文件：(.+)$/u,
    "Honeypot packages allow regular files only: $1",
  ],
  [/^蜜罐包不是有效的 zip：(.+)$/u, "Invalid honeypot ZIP: $1"],
  [/^蜜罐包包含不安全路径：(.+)$/u, "Unsafe path in honeypot package: $1"],
  [/^蜜罐包包含重复文件：(.+)$/u, "Duplicate file in honeypot package: $1"],
  [/^蜜罐包文件超过 4 MiB：(.+)$/u, "Package file exceeds 4 MiB: $1"],
  [/^资源超过 4 MiB：(.+)$/u, "Asset exceeds 4 MiB: $1"],
  [/^蜜罐包根目录包含未知文件：(.+)$/u, "Unknown file at package root: $1"],
  [/^meta\.json 无效：(.+)$/u, "Invalid meta.json: $1"],
  [
    /^meta\.assets 声明的资源不存在：(.+)$/u,
    "Asset listed in meta.assets is missing: $1",
  ],
  [
    /^资源未在 meta\.assets 中声明：(.+)$/u,
    "Asset not declared in meta.assets: $1",
  ],
  [/^蜜罐包未就绪：(.+)$/u, "Honeypot package not ready: $1"],
  [/^蜜罐脚本初始化异常：(.+)$/u, "Honeypot script initialization failed: $1"],
  [/^蜜罐脚本字节码加载失败：(.+)$/u, "Could not load script bytecode: $1"],
  [/^蜜罐脚本编译失败：(.+)$/u, "Could not compile honeypot script: $1"],
  [/^蜜罐脚本缺少函数 (.+)$/u, "Missing honeypot script function $1"],
  [/^蜜罐脚本执行异常：(.+)$/u, "Honeypot script execution failed: $1"],
  [
    /^蜜罐脚本使用了禁用能力 (.+)；只能做纯渲染$/u,
    "The script uses a disabled capability $1. Only rendering is allowed.",
  ],
  [/^非法来源 IP：(.+)$/u, "Invalid source IP: $1"],
  [/^状态 (\d+)，期望 (\d+)$/u, "Status $1, expected $2"],
  [/^正文缺少 (.+)$/u, "Body is missing $1"],
  [
    /^report (\d+) 条，期望至少 (\d+) 条$/u,
    "Got $1 reports, expected at least $2.",
  ],
  [/^crossIP=(.+)，期望 (.+)$/u, "crossIP=$1, expected $2"],
  [/^响应超过 (\d+) 字节$/u, "Response exceeds $1 bytes."],
  [/^asset 不存在：(.+)$/u, "Asset not found: $1"],
  [/^asset 超过 4 MiB：(.+)$/u, "Asset exceeds 4 MiB: $1"],
  [/^非法响应状态码 (\d+)$/u, "Invalid response status $1"],
  [/^report\.kind=(.+)，期望 (.+)$/u, "report.kind=$1, expected $2"],
  [
    /^无法在网卡 (.+) 启动抓包（请核对 CAP_NET_RAW 权限与网卡名称）: (.+)$/u,
    "Cannot start capture on interface $1 (check CAP_NET_RAW on firebreak-cap and the interface name): $2",
  ],
  [
    /^监听网卡 (.+) 位于 (.+)管理接口拒绝列表中$/u,
    "Interface $1 is denied by the $2 management interface denylist.",
  ],
  [/^未指定实时抓包网卡$/u, "No capture interface was selected."],
  [/^本地实时采集源已在运行$/u, "The local live capture source is already running."],
  [/^Suricata 引擎尚未就绪$/u, "The Suricata engine is not ready."],
];

export function diagnostic(message: string): string {
  if (locale() !== "en" || !message) return message;
  if (Object.hasOwn(diagnostics, message)) return diagnostics[message];
  for (const [pattern, translation] of formats) {
    if (pattern.test(message)) return message.replace(pattern, translation);
  }
  return message;
}
