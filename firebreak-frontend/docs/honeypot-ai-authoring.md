# 给 AI 的 FireBreak 诱导蜜罐编写任务

请为 FireBreak 编写或更新一个能在本机开发节点验证的诱导蜜罐安装包。使用合成请求、静态响应和演示数据。

## 我的需求

- 要演示的场景：[描述合成页面和预期行为]
- 包 ID、名称与版本：[填写。更新已有包时沿用 ID，更新版本]
- 入口范围与触发方式：[填写路径和入口类型。触发来源使用 Path 或配置允许的 Header]
- 希望观察的事件：[填写需要记录的测试行为及期望结果]

## 先核对现有契约

1. 阅读开发套件中的 `honeypot/README.md` 和 `honeypot/status-preview/`，运行 `firebreakdev honeypot schema` 查看当前版本的元数据字段。
2. 输出固定文件系统。根目录包含 `meta.json` 和 `honeypot.yak`，资源放在 `assets/` 并逐一登记在 `meta.assets`。在 `meta.json` 中填写 `firebreak.honeypot.v1`、包身份、入口、路由和测试样本。
3. `honeypotEntry(token, ctx)` 返回携带 Token 的入口文本，宿主负责放入 HTML 注释或响应头。`honeypotRouter(token, req, w, report, ctx)` 通过受控 writer 返回合成响应，必要时用 `report` 写入脱敏观察事件。让正常响应与诱饵响应各走自己的路径。
4. 为命中、未匹配路径和请求体中携带 Token 的情况写正反样本。验证矩阵检查有效 Token 请求的 `/login`，本机探针也访问 Token 根路径。可以为两个路径提供同一个无表单的合成页面。对同一 Token 的多来源请求核对会话关联。

## 验证、调试、交付

下列命令从开发套件根目录执行。把 `./honeypot/status-preview` 换成实际包目录，把 `./custom-honeypot.zip` 换成实际输出文件。Windows 使用 `.\firebreakdev.exe`。

```sh
./firebreakdev honeypot verify --package ./honeypot/status-preview
./firebreakdev honeypot run --package ./honeypot/status-preview --listen 127.0.0.1:18080 --watch
# 另开终端验证本机模拟节点
./firebreakdev honeypot probe --package ./honeypot/status-preview --url http://127.0.0.1:18080
./firebreakdev honeypot build --dir ./honeypot/status-preview --output ./custom-honeypot.zip
./firebreakdev honeypot verify --package ./custom-honeypot.zip
```

验证失败时，指出 `runtime` 中失败的样本、期望和实际表现，修改后重跑。通过以真实退出码 0 和 `valid: true` 为准。请交付文件树、示例、安装 ZIP 和验证摘要。最后说明在「诱导蜜罐 → 部署管理 → 导入 ZIP」上传哪个 ZIP，以及如何核对版本、内容哈希和目标网站。
