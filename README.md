# FireBreak · 万径止戈

单站 HTTP 防护与本机蜜罐。社区版包含 [Web 控制台源码](firebreak-frontend)、本机管理接口和 Edge。可以构建一个带页面的程序，也可以单独使用命令行或将检测引擎嵌入 Go 程序。无需企业 Core、外部登录或额外的前端服务器。

> 私有预览。发布前仍需维护者确认依赖与资源授权、支持平台和最终发行版本。请勿上传真实流量、密钥或用户资料。

## Linux 一键安装

首个稳定标签发布后，Linux x86_64 和 ARM64 用户可直接安装预编译的 `firebreak-ce`。安装机需要 Bash、curl、tar、gzip 和 sha256sum，无需 Go 或 Node.js。在首个版本发布前，请使用下方的源码构建步骤。

~~~sh
curl -fsSL https://aliyun-oss.yaklang.com/firebreak-ce/install.sh -o install.sh && sudo bash install.sh
~~~

脚本先下载本机架构的安装包，核对 SHA-256 和程序版本，然后询问是否安装 `firebreak-ce.service`。

- 选择「是」会创建低权限系统用户 `firebreak-ce`，启动服务并开启开机自启。管理地址为 [http://127.0.0.1:9080](http://127.0.0.1:9080)，业务入口默认 `127.0.0.1:8080`。如需修改业务端口，可在 `/etc/default/firebreak-ce` 中设置 `FIREBREAK_LISTEN=127.0.0.1:18080` 后重启服务。
- 新安装首次启动成功后，交互终端显示管理令牌。请立即在本机控制台设置 `admin` 密码并完成验证码。无交互终端时只提示文件路径，可在服务器上用 `sudo cat /var/lib/firebreak-ce/admin.token` 查看。已有账号后使用用户名和密码。
- 选择「否」只安装程序并打印前台启动命令。普通用户默认装入 `~/.local/bin`，root 默认装入 `/usr/local/bin`。非交互执行时需要显式指定 `--service` 才会安装服务。

在自己的电脑上访问远程服务器的本机控制台，可运行 `ssh -N -L 19080:127.0.0.1:9080 user@server`，再打开 [http://127.0.0.1:19080](http://127.0.0.1:19080)。请保留管理端口的回环限制。服务默认无权改写系统 Nginx 配置，需要管理员按站点接入提示配置反向代理。

~~~sh
# 指定版本，示例版本号请替换为已发布的标签
sudo bash install.sh --version v0.1.0 --service

# 改从 GitHub Release 下载，或只安装程序到自定义目录
sudo bash install.sh --github --service
bash install.sh --no-service --bin-dir "$HOME/.local/bin"

# 状态、日志、重启和停止
systemctl status firebreak-ce
sudo journalctl -u firebreak-ce -n 100
sudo systemctl restart firebreak-ce
sudo systemctl disable --now firebreak-ce
~~~

**离线安装**　从同一个 [GitHub Release](https://github.com/yaklang/firebreak/releases) 下载 `install.sh`、`VERSION`、`SHA256SUMS` 和本机架构的 `.tar.gz`，放在同一目录，执行 `sudo bash install.sh --offline . --service`。也可以直接解压运行 `./firebreak-ce --data .data/community`。

**升级**　备份 `/var/lib/firebreak-ce` 后重新执行安装命令，或加 `--service` 直接升级已有服务。脚本保留数据目录和 `/etc/default/firebreak-ce`，启动检查失败时尝试恢复原程序、服务文件和启用状态。数据文件不会自动回滚。已有手写的同名服务需要单独维护。

## 构建并运行社区版

构建机需要 Git、Make、Go 1.22.12 或兼容版本、支持 CGO 的 C 编译工具链，以及 Node.js 22.12+ 和 npm。首次构建会下载 Go 模块和 npm 依赖。

~~~sh
git clone https://github.com/yaklang/firebreak.git
cd firebreak
make build
./bin/firebreak-community --data .data/community
~~~

1. 用本机浏览器打开 [http://127.0.0.1:9080](http://127.0.0.1:9080)。首次安装时，在本机读取 `.data/community/admin.token`，在页面中验证令牌。
2. 设置 `admin` 密码（12 至 72 字节），填写图片验证码。创建账号后使用用户名和密码登录。不要把令牌放入 URL、镜像或日志。
3. 在「网站接入」中配置唯一的站点和上游。接入完成后可在「防御态势」查看流量，在「安全分析」和「SecVec 攻击检测」中复核命中。

默认业务入口是 `127.0.0.1:8080`，管理端口只允许回环地址。端口冲突时可分别指定 `--listen` 和 `--admin`。部署到远端主机时，可从自己的电脑执行 `ssh -N -L 19080:127.0.0.1:9080 user@server`，然后访问 [http://127.0.0.1:19080](http://127.0.0.1:19080)。只对外转发业务端口。

前端资源、字体和 DB-IP Lite 离线地理库会随程序一起打包。运行机器无需安装 Node.js。数据目录包含账号、策略和可能含敏感信息的请求报文，请限制目录权限，升级时保留原目录并在停机后完整备份。AI 巡检和助手需在系统设置中配置模型后使用。

### 单独构建前端

[前端入口](firebreak-frontend/src/community/main.tsx) 使用 React、TypeScript 和 Vite。只修改页面时，可在仓库根目录执行 `make frontend`，等价于在 `firebreak-frontend/` 中执行 `npm ci` 和 `npm run build`。完整构建也可以跳过 Make，依次运行下列命令。

~~~sh
cd firebreak-frontend
npm ci
npm run build
cd ..
CGO_ENABLED=1 GOWORK=off go build -mod=readonly -trimpath -tags minirehs_regions -o bin/firebreak-community ./cmd/firebreak-community
~~~

`static/assets/` 是生成目录。[本机 HTTP 入口](firebreak-frontend/web.go) 在编译时嵌入资源，运行时填入带版本的脚本、样式地址和每次请求的安全随机值。更新页面后需要重新构建并重启程序。登录和站点设置依赖同源的 `/local/` 接口，单独托管静态文件无法提供完整控制台。

## 仅使用命令行

不需要 Web 控制台时，在仓库根目录执行 `make edge` 或以下 Go 构建命令。这一路径无需 Node.js。以下示例使用独立的数据目录和令牌管理接口。请先停止使用相同端口的实例。

~~~sh
CGO_ENABLED=1 go build -trimpath -tags minirehs_regions -o bin/firebreak ./cmd/firebreak
./bin/firebreak --version
./bin/firebreak --site demo.test --origin http://127.0.0.1:3000
~~~

把示例上游换为已启动的本地 HTTP 服务。用另一个终端检查转发与本机状态。

~~~sh
curl -H 'Host: demo.test' http://127.0.0.1:8080/
./bin/firebreak --read status
./bin/firebreak --read events
~~~

新接入的 WAF 默认拦截 SecVec 高可信攻击（T3/T4，校准可信度至少 80%），不加载任何内置 FireTpl 规则。HTTP 旁路建议和待复核结果不会触发拦截。使用 `--enforce=false` 可显式选择仅观察。观察只读取已转发流的有限副本，资源不足会记录跳过或截断，不能根据零命中推断全部请求安全。请求量与事件数分别统计。上游证书由标准 HTTPS 客户端验证，公网入口 TLS 由现有反向代理处理。

停止前一个实例后，可用独立目录试运行蜜罐。蜜罐不接业务上游，只返回静态维护信息，按临时匿名会话记录访问。WAF 内的诱导路径需要单独指定 `--decoy-path /.well-known/firebreak-decoy/manual`，只允许该命名空间里的精确路径，上游预检须返回 404。

~~~sh
./bin/firebreak --data .data/decoy --site docs.test --mode honeypot
~~~

### 命令行版的本机配置

- `--site`、`--mode`、`--origin`、`--enforce` 只初始化新数据目录。以后按已保存的策略重启。更换站点将原子替换当前配置。
- 仅在受信任的本机反向代理后使用 `--local-proxy`。该选项要求业务端绑定回环 IP，代理必须覆盖写入 `proxy_set_header X-Real-IP $remote_addr`。没有唯一有效地址的请求将被拒绝。默认使用 TCP 对端地址。
- `--listen` 配置业务入口。只向业务流量开放这个端口。`--admin` 默认 `127.0.0.1:9080`，仅允许回环 IP。管理请求需携带本地数据目录中 `admin.token` 对应的 Bearer 令牌。不要将令牌打入日志、浏览器链接或镜像。
- `GET /api/status` 读取策略代次、计数、队列与值守状态。`PUT /api/policy` 提交完整配置，版本冲突返回 409。独立蜜罐请移除上游、诱导路径和处置开关。
- `GET /api/events` 查最近 60 条本机摘要。本地事件最多 10,000 条，按七天轮转。异步写入失败或过载时可在状态中查看丢弃数。本机 SQLite 文件需按敏感数据保护。备份前停机并完整复制数据目录。
- `POST /api/reviews` 仅保存本地标注并返回脱敏预览。误报提供命中 ID，漏报只需说明采集和检测的覆盖情况。默认不上传样本，不授予训练权限。
- 独立 CLI 只在主动设置 `FIREBREAK_MODEL_URL`、`FIREBREAK_MODEL` 和可选 `FIREBREAK_MODEL_KEY` 后，每十分钟向指定的对话接口发送数值计数。模型地址必须是完整 HTTPS 地址或回环 HTTP 地址。输出仅作为只读建议。
- `--discover <目录>` 离线解析指定配置快照。发现报告保留在本机，可能包含站点名称和路径。

首次写入本机配置的请求体示例。更新时使用状态接口返回的最新 revision。

~~~json
{"revision":0,"site":"demo.test","mode":"waf","origin":"http://127.0.0.1:3000","enforce":true}
~~~

## 嵌入与验证

`gateway.New` 接受单站配置和事件接收器，返回可挂载的 HTTP handler。示例见 [examples/embedded](examples/embedded/main.go)。`engine` 和 `policy` 提供底层检测及策略 API，`contracts` 描述站点与脱敏事件。导入这些包不会自动启动监听。嵌入应用也可实现 `edge.Console`，由 `Mount` 在回环和来源校验之后接管本机管理请求，并自行实现身份与权限校验。接入同一引擎时使用 `gateway.NewWithEngine`，由调用方统一管理策略与命中计数。归因字段的 SQ8 指纹只进入本机事件，反馈摘要不含向量或原始内容。

~~~sh
GOWORK=off go mod verify
GOWORK=off go test -mod=readonly ./...
GOWORK=off go test -race -mod=readonly -tags minirehs_regions ./...
~~~

仓库只包含合成的发现测试样本。可设置 `FIREBREAK_UPSTREAM_FIXTURES` 指向另行取得且有权使用的上游测试语料目录，运行额外的兼容测试。未配置时这些测试会明确跳过。

## 发布社区版

在确认待发布提交后推送一个新标签，例如 `v0.1.0`。预发布标签支持 `-alpha.N`、`-beta.N` 和 `-rc.N` 后缀。只合并到主分支不会发布。

~~~sh
git tag -a v0.1.0 -m "FireBreak CE v0.1.0"
git push origin refs/tags/v0.1.0
~~~

[发布工作流](.github/workflows/release.yml) 在两种 Linux 架构上构建静态程序并验证 systemd 安装。通过后将两个安装包、`install.sh`、`VERSION` 和 `SHA256SUMS` 发布到 GitHub Release，再镜像到 `oss://yaklang/firebreak-ce/<版本号>/`。目录版本不带 `v`。只有稳定版通过下载域名回读校验后才更新 `install.sh` 和 `latest.txt`，补发旧版本不会降低默认版本。

仓库需要可用的 Actions Secrets `OSS_KEY_ID` 和 `OSS_KEY_SECRET`，允许读取和写入 `yaklang` 桶中的 `firebreak-ce/` 前缀。下载域名为 `https://aliyun-oss.yaklang.com/firebreak-ce/`。GitHub Release 使用工作流自带的凭据。镜像中断时可以重跑发布任务，已存在且内容不同的版本文件会阻止覆盖。
