# FireBreak · 万径止戈

单站 HTTP 防护与本机蜜罐。既可以运行独立 Edge，也可以将检测引擎嵌入 Go 程序。无需外部控制服务、企业节点证书或在线账号。

> 私有预览。发布前仍需维护者确认依赖与资源授权、支持平台和最终发行版本。请勿上传真实流量、密钥或用户资料。

## 运行

Go 1.22.12 或兼容版本，启用 CGO，准备 C 编译工具链。先在本机测试。业务监听与管理接口默认都在回环地址。数据目录按实例隔离。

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

### 本机配置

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
