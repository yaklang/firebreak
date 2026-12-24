# 诱导蜜罐编写与调试

开发套件内的 `firebreakdev` 使用和 Edge 一致的蜜罐运行时。解压后从套件根目录执行以下命令。Windows 把 `./firebreakdev` 换成 `.\firebreakdev.exe`。

## 编写安装包

`honeypot/status-preview` 是可运行的示例。先修改 `name` 和 `version`。创建另一种蜜罐时，为它使用独立的 `id` 和 `router.basePath`。

| 文件 | 职责 |
| --- | --- |
| `meta.json` | 声明包身份、入口范围、触发方式、资源和测试样本。 |
| `honeypot.yak` | `honeypotEntry` 生成带 Token 的入口文本，`honeypotRouter` 返回合成响应并记录声明的事件。 |
| `assets/` | 存放静态资源。每个资源都要列在 `meta.assets` 中。 |

当前运行时矩阵用 `/login` 验证有效 Token 请求，本机探针也访问 Token 根路径。示例把两个路径映射为同一个纯文本状态页。修改响应时，在 `meta.tests` 中同步更新期望状态码、正文和事件类型，并为未匹配路径保留一个反例。`honeypot schema` 会输出当前版本的元数据 schema。

## 验证与调试

先在进程内执行运行时矩阵。它使用合成请求验证入口、触发、事件和观察模式。

```sh
./firebreakdev honeypot verify --package ./honeypot/status-preview
```

退出码 0 且 `valid: true` 表示通过。退出码 1 时看 `runtime` 中第一个 `pass: false` 的样本及其 `detail`。退出码 2 时检查标准错误中的文件或参数问题。校验结果给出的 `packageSha256` 是包内容哈希。

需要观察完整本地响应或验证修改时，启动带热加载的模拟节点。

```sh
./firebreakdev honeypot run --package ./honeypot/status-preview --listen 127.0.0.1:18080 --watch
```

在另一终端运行以下探针，检查本机模拟节点的入口、命中和会话证据。节点也会在 `http://127.0.0.1:18080/__firebreak/honeypot/status` 提供本地状态。

```sh
./firebreakdev honeypot probe --package ./honeypot/status-preview --url http://127.0.0.1:18080
```

## 打包并导入

```sh
./firebreakdev honeypot build --dir ./honeypot/status-preview --output ./status-preview.zip
./firebreakdev honeypot verify --package ./status-preview.zip
```

`.zip` 和 `.fbh` 都是 ZIP 容器。归档的根目录直接包含 `meta.json` 和 `honeypot.yak`，也可使用 `honeypot.yakc`，两种脚本保留其一。开发套件是外层归档，上传的是上面生成的安装包。

在控制台打开「新建诱导蜜罐」，上传安装包，核对包名、版本、内容哈希和目标网站，然后创建草稿。前端 Mock 展示结构预检、安装与激活的状态流转。实际包的脚本编译和运行时校验以本机开发节点及 Edge 回执为准。
