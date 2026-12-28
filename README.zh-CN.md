<p align="center">
  <a href="https://firebreak.yaklang.com/ce/"><img src="./firebreak-frontend/static/mark.svg" width="60" alt="FireBreak"></a>
</p>

<h1 align="center">FireBreak 社区版 · 万径止戈</h1>

<p align="center">
  <strong>面向单站的自托管 Web 主动防御平台</strong><br>
  保护现有网站，或独立运行蜜罐。在本机追踪自动化访问，按策略处置。
</p>

<p align="center">
  <a href="https://firebreak.yaklang.com/ce/"><strong>社区版官网</strong></a> ·
  <a href="#快速上手">快速上手</a> ·
  <a href="https://firebreak.yaklang.com/ce/#start">在线体验</a> ·
  <a href="https://firebreak.yaklang.com/docs/community/">部署与使用指南</a> ·
  <a href="#许可证">AGPLv3</a> ·
  <a href="./README.md">English</a>
</p>

[![FireBreak 社区版防御态势，展示模拟站点的流量、检测命中和实际拦截情况](./docs/images/ce-overview.webp)](https://firebreak.yaklang.com/ce/)

*本机控制台的「防御态势」页面，图中为演示数据。也可查看[英文界面](./README.md)。*

无需登录即可[查询 1 号演示订单](https://shop.firebreak.yaklang.com/?order=1)。访问[社区版控制台](https://ce.firebreak.yaklang.com/)需要已获授权的演示账号。

FireBreak 将网关、检测引擎和本机控制台打包成一个程序。同一站点既能接入业务流量，也能在隔离路径上挂载蜜罐。你可以复核触发告警的请求字段、查看蜜罐会话，再决定是否临时封禁来源 IP。

| 想弄清什么 | 在社区版里怎么做 |
| --- | --- |
| 一条请求到底有没有被拦截？ | 按来源 IP 查看访问记录，对照 Web 应用防火墙（WAF）的实际动作。用 [SecVec](https://github.com/yaklang/secvec) 定位命中字段，在本机测试自定义 FireTpl 规则。 |
| 自动化访客接下来做了什么？ | 通过隔离的仿真服务，观察自动化工具和 AI 智能体如何与蜜罐交互。沿同一会话的时间线查看每一步上报的线索。 |
| 确认异常后怎么处置？ | 人工复核后设置有时限的 IP 规则，或指定哪些蜜罐线索可以触发本站的临时封禁。 |
| 离线期间发生了什么？ | 查看流量趋势和事件记录。按需启用 AI 巡检，获取运行摘要与只读建议。检测和蜜罐无需配置大模型。 |

## 快速上手

构建一次，任选**[保护已有网站](#保护已有网站)**或**[运行独立蜜罐](#运行独立蜜罐)**。两个示例只监听本机回环地址，无需修改 DNS。它们使用不同的数据目录和相同的端口，请一次运行一个。

**构建环境**　Linux 或 macOS，Git、Make、Go 1.22.12 或兼容的更高版本、支持 CGO 的 C 编译工具链、Node.js 22.12+ 和 npm。首次构建会下载依赖，运行编译好的程序无需 Node.js。验证请求用到 curl，临时源站用到 Python 3。

```sh
git clone https://github.com/yaklang/firebreak.git
cd firebreak
make build
```

两个示例都使用 `127.0.0.1:28080` 接收业务请求。[本机控制台](http://127.0.0.1:29080/) 独立监听 `127.0.0.1:29080`。

### 保护已有网站

**启动测试源站。** 在另一个终端新建临时目录，只让测试服务器提供这个目录中的内容，避免暴露工作文件。

```sh
origin_dir="$(mktemp -d)" &&
printf 'FireBreak origin OK\n' > "$origin_dir/index.html" &&
python3 -m http.server 13000 --bind 127.0.0.1 --directory "$origin_dir"
```

**启动 FireBreak。** 回到仓库根目录，用新数据目录接入测试站点，先开启仅观察模式。

```sh
./bin/firebreak-community --data .data/demo \
  --listen 127.0.0.1:28080 --admin 127.0.0.1:29080 \
  --site demo.test --origin http://127.0.0.1:13000 --enforce=false
```

**验证转发。** 在第三个终端向业务入口发送一条请求。

```sh
curl -fsS -H 'Host: demo.test' http://127.0.0.1:28080/
```

看到 **`FireBreak origin OK`**，说明请求已经经过 FireBreak 到达源站。[登录控制台](#登录控制台)后，在「防御态势」查看访问请求数。普通请求会增加访问计数，通常不会产生告警。体验结束后，在两个运行服务的终端分别按 `Ctrl+C` 停止服务。

### 运行独立蜜罐

无需业务上游。先停止占用相同端口的实例，然后在仓库根目录运行独立蜜罐。

```sh
./bin/firebreak-community --data .data/honeypot \
  --listen 127.0.0.1:28080 --admin 127.0.0.1:29080 \
  --mode honeypot
```

在另一个终端验证默认响应。

```sh
curl -fsS http://127.0.0.1:28080/
```

独立蜜罐无需 `--site`。它接受发往监听端口的任意域名或 IP 的 HTTP 请求。上例仅供本机验证。如需允许其他设备访问，可在「蜜罐态势 → 入口设置」选择「全部 IPv4 接口」，或在首次启动时使用 `--listen 0.0.0.0:28080`。通过服务器实际 IP 或解析到它的域名访问，例如 `http://<服务器 IP>:28080/`。管理端 `--admin` 只能绑定回环 IP。启用 `--local-proxy` 时请保留回环监听。

全新实例应直接返回 **`{"service":"documentation","status":"maintenance"}`**。这条维护响应由 FireBreak 在本机生成。继续[挂载蜜罐包](#跟踪一次蜜罐会话)，就能观察后续交互。

### 登录控制台

首次打开时，控制台按浏览器的语言偏好选择简体中文或英文。点击登录页或控制台顶部的 **EN** 或 **中文** 即可切换，当前页面和未提交的输入都会保留。浏览器会记住这个地址的语言选择。

1. 打开 [`http://127.0.0.1:29080/`](http://127.0.0.1:29080/)。首次登录时，在运行 FireBreak 的机器上打开本次使用的 `.data/demo/` 或 `.data/honeypot/` 目录，查看 `admin.token`，将内容填入「管理令牌」。
2. 为 `admin` 设置 12 至 72 字节的密码并填写图片验证码。以后用账号和密码登录。
3. 接入网站后，从「安全分析」查看请求，进入「SecVec 攻击检测」对照命中字段与实际处置动作。使用蜜罐时，进入「诱导蜜罐」。

每个数据目录独立保存账号和站点策略。站点、上游、模式和拦截参数只用于首次初始化。

**语言设置**会改变界面文案。自定义名称、原始证据和已有报告保持原文。新发起的助手对话和手动巡检跟随界面语言。Linux 安装程序、命令行帮助和定时巡检默认读取主机语言环境，也可在启动相应进程时设置 `FIREBREAK_LANG=zh-CN` 或 `FIREBREAK_LANG=en`。默认拦截页按访客的 `Accept-Language` 选择语言。

## 跟踪一次蜜罐会话

已有网站可以继续提供正常服务，把专用路径交给蜜罐。独立蜜罐则可以接管整个站点。两种方式都能在控制台管理蜜罐包。

1. 在「诱导蜜罐 → 部署管理」选择内置包。四种场景分别模拟智能体预检服务、调试接口、VPN 门户和包含虚构凭据的服务。
2. 选择不占用业务路由的隔离路径，先使用「仅记录」。按控制台提示在自己的测试实例上验证。
3. 打开「捕获记录」，沿会话时间线复核脚本上报的线索。确认处置范围后，再按需要启用限时封禁。共用 IP 或同一链接本身不足以证明访问者身份。

[![诱导蜜罐的部署管理，展示四个内置包和仅记录模式，图中为演示数据](./docs/images/ce-traps.webp)](https://firebreak.yaklang.com/docs/community/#honeypot)

部署步骤见[蜜罐使用指南](https://firebreak.yaklang.com/docs/community/#honeypot)。开发者还可以参考[内置 Yak 脚本](./internal/community/builtin/)和[其他内置包](./internal/honeypot/builtin/)，编写自己的蜜罐包。

## 接入真实业务

停止测试实例后，换用独立的数据目录。下面的命令会启动一个尚未绑定站点的控制台。

```sh
./bin/firebreak-community --data .data/community
```

默认业务入口为 **`127.0.0.1:8080`**，管理入口为 **[`127.0.0.1:9080`](http://127.0.0.1:9080/)**。端口被占用时，可像上面的示例一样指定 `--listen` 和 `--admin`。每个新数据目录都有独立的 `admin.token` 和账号。

- 在「网站接入」选择「手动接入 WAF」，填写网站域名和 HTTP 或 HTTPS 上游地址。点击「验证上游」，核对结果后确认接入。
- 新站点默认拦截 SecVec 判定的高可信攻击。想先观察时，关闭「拦截高可信攻击」。自定义 FireTpl 规则需手动启用。「拟拦截」表示 WAF 记录了判定，没有据此拦截。
- 由现有反向代理处理公网 TLS，向业务入口转发请求时保留原始 `Host`。管理端口仅绑定回环地址。Nginx 接入与回退步骤见[部署与使用指南](https://firebreak.yaklang.com/docs/community/)。

> **单独检查 IP 策略。** WAF 的「仅观察」只控制检测结果是否触发拦截。已生效的 IP 封禁仍会执行。蜜罐的「封禁联动」有独立开关，关闭后已经生效的封禁仍需等到期或手动解除。

<details>
<summary><strong>远程管理与可信代理设置</strong></summary>

如果程序部署在远程服务器上，且管理端口使用默认值，在自己的电脑上执行下列命令，然后打开[转发后的控制台](http://127.0.0.1:19080/)。

```sh
ssh -N -L 127.0.0.1:19080:127.0.0.1:9080 user@server
```

默认使用 TCP 对端地址。仅当业务端口绑定回环地址，且前面有可信的本机反向代理时，才启用 `--local-proxy`。代理必须覆盖写入客户端地址。Nginx 可配置 `proxy_set_header X-Real-IP $remote_addr;`。

</details>

<details>
<summary><strong>Linux 发行包安装与升级</strong></summary>

有适配的[正式发行包](https://github.com/yaklang/firebreak/releases)后，可在 Linux x86-64 或 ARM64 上使用以下步骤。此前请按上文从源码构建。从同一版本下载 `install.sh`、`VERSION`、`SHA256SUMS` 和对应架构的 `.tar.gz`。检查安装脚本后，在下载目录运行。脚本会核对安装包校验和与程序版本。

```sh
bash install.sh --offline . --no-service --bin-dir "$HOME/.local/bin"
```

如果需要 systemd 服务，请改用 `sudo bash install.sh --offline . --service`。脚本会创建专用用户并启动 `firebreak-ce.service`。数据保存在 `/var/lib/firebreak-ce`，覆盖配置写入 `/etc/default/firebreak-ce`。首次登录所需的管理令牌位于 `/var/lib/firebreak-ce/admin.token`。用 `systemctl status firebreak-ce` 查看状态。

升级前请停服，完整备份数据目录和配置。回滚程序不会恢复数据文件。在线、指定版本和离线安装方式见[安装脚本](./install.sh)。

</details>

### 向 OpenXDR 外发检测结果

外发默认关闭。在 OpenXDR 启用连接器接入，为绑定单个资产组的集成签发带 `events:write` 权限的令牌，保存到仅服务账号可读的文件。启动 `firebreak-community` 前设置以下环境变量，设备名填写与资产记录一致的源站主机名或 IP。

```sh
export FIREBREAK_OPENXDR_URL=https://xdr.example.org
export FIREBREAK_OPENXDR_DEVICE=web-1
export FIREBREAK_OPENXDR_TOKEN_FILE=/etc/firebreak/openxdr.token
```

令牌文件优先于环境变量 `FIREBREAK_OPENXDR_TOKEN`。使用证书可信的 HTTPS，仅回环地址可用 HTTP。若前面有可信的本机反向代理，业务端口应绑定回环地址，启用 `--local-proxy`，并由代理用客户端地址覆盖 `X-Real-IP`，否则来源 IP 可能全是反代地址。

WAF 命中与蜜罐捕获按分钟、来源 IP、规则和动作合并。OCSF 2004 记录包含源站、站点、来源 IP、规则、动作、次数、首末时间、方法和脱敏路径。普通蜜罐互动只作证据。原始报文、查询串、请求体、Cookie、Authorization 和提交的口令均不外发。

内存队列最多容纳 1,024 次命中。批量写入 `openxdr.sqlite3` 后可重启续传。发件箱最多保留 50,000 条记录，超限先丢最旧的，超过七天的记录自动清理。登录后查看 `GET /local/status` 的 `openxdr` 字段可了解积压数、丢弃数、最近成功时间和最近错误。遇到 HTTP 401、403、404 等重试无法解决的响应会停止发送，修正配置后重启即可续传。发件箱文件损坏时会改名为 `openxdr.sqlite3.corrupt-<时间>` 并新建一个空的。

### 接收已批准的 IP 封禁和 IP 情报

两项功能均默认关闭，可独立启用，共用上面的 `FIREBREAK_OPENXDR_URL`。令牌文件优先于 `FIREBREAK_OPENXDR_ACTIONS_TOKEN` 和 `FIREBREAK_OPENXDR_INTEL_TOKEN`。修改环境变量后重启 FireBreak。

**批准后封禁**。在 OpenXDR 为当前网站登记执行器，单独签发仅授权一个资产组、具有 `actions:execute` 权限且无写权限的令牌。从 OpenXDR 控制台复制集成 UUID 和 base64 编码的 Ed25519 公钥。保持两台主机时钟同步。

```sh
export FIREBREAK_OPENXDR_ACTIONS=1
export FIREBREAK_OPENXDR_ACTIONS_TOKEN_FILE=/etc/firebreak/actions.token
export FIREBREAK_OPENXDR_EXECUTOR_ID='<集成 UUID>'
export FIREBREAK_OPENXDR_ACTION_KEY='<base64 公钥>'
```

**只有访客直接连接本机时**才设置 `FIREBREAK_OPENXDR_DIRECT_CLIENTS=1`。经过 CDN 或反向代理时，全站访客可能共用一个来源地址。未确认直连或开启了 `--local-proxy` 时，FireBreak 拒绝新增封禁，仍接收带签名的解封任务。

FireBreak 主动领取管理员已批准的任务，先验签再解析，仅接受单个公网 IP。默认封禁 4 小时，最长 24 小时。离线、重启或处于观察模式时，规则仍按签名中的绝对时间到期。白名单优先，已有封禁保留原有效期。规则变更和回执在同一 SQLite 事务中保存，同一执行器的重复任务返回原结果。待发送回执可在重启后续传。任务超过 30 天后，已送达或已被永久拒收的记录会自动清理。

在**黑白名单**中可查看 OpenXDR 来源、手动解封或续期为本地规则。同一执行器的签名解封仅移除原任务创建的规则，切换网站或时钟偏移时仍可解封。设置 `FIREBREAK_OPENXDR_ACTIONS=0` 并重启可停止领取和发送回执，已有规则仍会在本机到期。切换网站时请重新配置对应的执行器。

**IP 情报**。用具备 `intel:read` 权限的令牌设置 `FIREBREAK_OPENXDR_INTEL_TOKEN_FILE=/etc/firebreak/intel.token`。FireBreak 每分钟检查更新，将上次有效情报保存在数据目录的 `openxdr-intel.cache`（权限 `0600`），仅在端点和令牌相同时复用。单个 IP 和 CIDR 网段均在到期后自动失效。遇到 `/0` 网段会拒绝整批更新。情报命中不会自动封禁。启用事件外发后，人工添加和人工确认的情报命中会通过原有发件箱上报。`openxdr:blocked` 来源仅在本机标记。

在**黑白名单**或登录后返回的 `GET /local/status` 中查看 `openxdr.actions` 和 `openxdr.intel`，了解领取、回执与验签错误及近期命中情报的访客。

## 其他使用方式

### 纯命令行

`make edge` 无需 Node.js。先停止占用相同端口的 FireBreak 实例，按[网站接入示例](#保护已有网站)启动测试源站。在仓库根目录执行以下命令。

```sh
make edge
./bin/firebreak --data .data/cli \
  --listen 127.0.0.1:28080 --admin 127.0.0.1:29080 \
  --site demo.test --origin http://127.0.0.1:13000 --enforce=false
```

另开一个终端，进入同一仓库，发送测试请求并读取本机计数与事件。命令行程序会从数据目录读取管理令牌。

```sh
curl -fsS -H 'Host: demo.test' http://127.0.0.1:28080/
./bin/firebreak --data .data/cli --admin 127.0.0.1:29080 --read status
./bin/firebreak --data .data/cli --admin 127.0.0.1:29080 --read events
```

<details>
<summary><strong>本机管理 API</strong></summary>

纯命令行模式的管理接口需要本机 Bearer 令牌。请妥善保管返回内容与配置快照。

| 接口 | 用途 |
| --- | --- |
| `GET /api/status` | 读取当前策略版本、计数和队列状态 |
| `GET /api/events` | 读取最近的本机事件摘要 |
| `PUT /api/policy` | 按当前版本号替换完整策略，版本冲突返回 HTTP 409 |
| `POST /api/reviews` | 保存本机标注并预览脱敏摘要 |

`--discover <目录>` 可以离线解析本机配置快照。报告可能包含站点名称与路径。

</details>

如需用命令行运行独立蜜罐，先停止 WAF 实例，换用独立的数据目录。该模式返回维护提示。如需管理蜜罐包，请使用[带控制台的程序](#运行独立蜜罐)。

```sh
./bin/firebreak --data .data/decoy --mode honeypot \
  --listen 127.0.0.1:28080 --admin 127.0.0.1:29080
```

### 嵌入 Go 应用

[嵌入示例](./examples/embedded/main.go)用 `gateway.New` 创建 HTTP 处理器。[`gateway`](./gateway/) 负责代理转发，[`engine`](./engine/) 和 [`policy`](./policy/) 提供检测与策略接口，[`contracts`](./contracts/) 定义配置和事件结构。

## 数据与隐私

- 请保护好 `admin.token`、数据目录和备份。其中可能包含账号、策略、凭据和请求报文。请勿将令牌放入网址、终端录屏或公开 Issue。
- 复核标注保存在本机。分享脱敏摘要前，请逐项检查内容。内置蜜罐示例中的凭据为模拟数据。
- AI 功能按需启用。配置的模型服务可能收到运行摘要和你提交的对话文本。使用助手前，请移除密钥和个人信息。
- 观察模式有资源限制。解读零告警时，请同时检查是否出现事件丢弃或截断。

## 参与开发

[控制台](./firebreak-frontend/)使用 React、TypeScript 和 Vite。`make frontend` 单独构建前端资源。执行 `make build` 将资源嵌入程序，重启后生效。

[英文词表](./firebreak-frontend/src/i18n/en.ts)以中文界面文案为键。新增译文时请保留占位符，在展示时翻译标签，保留接口原值。前端构建会自动执行[国际化测试](./firebreak-frontend/tests/i18n.test.mjs)。

```sh
make test
GOWORK=off CGO_ENABLED=1 go test -race -mod=readonly -tags minirehs_regions ./...
```

仓库随附合成的站点发现样例。如需运行额外兼容测试，可将 `FIREBREAK_UPSTREAM_FIXTURES` 指向已获授权的测试语料目录。

[反馈问题](https://github.com/yaklang/firebreak/issues)时请附上 `--version` 输出、运行平台、运行模式，以及最小化的合成示例、预期结果和实际表现。请勿附上真实请求、Cookie、令牌、客户域名或未经脱敏的截图。

## 许可证

FireBreak 社区版采用 [GNU Affero 通用公共许可证第 3 版](./LICENSE)（`AGPL-3.0-only`，仅限第 3 版）。使用发行包时，可在[源码仓库](https://github.com/yaklang/firebreak)查找与 `firebreak-ce --version` 输出对应的版本标签。

第三方组件与数据保留各自的许可条款，包括 [DB-IP Lite 数据库](./internal/geoip/data/LICENSE)与[随附字体](./firebreak-frontend/branding/OFL.txt)。
