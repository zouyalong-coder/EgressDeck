# EgressDeck

为团队脚本管理一组自建 SOCKS5 出口。管理服务 **S** 登记节点、收取心跳并签发短期凭证。节点 **A** 运行 agent，由 agent 监管部署方安装的代理后端。调用方 **C** 先查询 S，再通过 TLS 直连选中的 A。目标服务看到的是 A 实际使用的公网出口 IP。要有多个出口 IP，部署时需要给不同节点安排不同的公网出口。

## 构建

```sh
cargo build --release --locked
```

将 `target/release/egressdeck` 放到 S、A 和使用 CLI 的 C 的 `PATH`。A 的 agent 和 C 的 `client proxy`、`client probe` 命令需要 [GOST v3.3.3 或更新的 v3 稳定版](https://github.com/go-gost/gost/releases)，也可以使用符合下方接口的代理适配器。GOST 可以通过 `--gost /path/to/gost` 指定。S 只需要 EgressDeck。

## 启动管理服务和节点

在 S 上准备覆盖管理服务域名或 IP 的 HTTPS 证书及私钥。让 A 和 C 信任该证书的签发者。若团队使用自己的 CA，在 A 和 C 设置 `EGRESSDECK_CA=/path/to/ca.pem`，或传 `--ca /path/to/ca.pem`。

在 S 上设置 `EGRESSDECK_DB`，用同一个系统账户运行服务和管理命令。SQLite 文件包含节点签发密钥，请将它和备份保存在该账户的私有目录中。

```sh
export EGRESSDECK_DB="$HOME/.egressdeck/server.sqlite"
egressdeck server serve --listen 0.0.0.0:8443 --cert server.pem --key server-key.pem
```

在 S 上另开终端，使用同一个数据库为每台节点生成入池命令。下面的命令会打印一条可直接在 A 上执行的命令，令牌有效期 10 分钟。

```sh
egressdeck server invite --node east \
  --server https://pool.example.com:8443 --advertise east.example.com:1080
```

`--advertise` 是 C 能直接访问的地址，接受域名、IPv4 或带方括号的 IPv6。A 默认监听与该地址相同的端口，必要时在入池命令末尾添加 `--listen 0.0.0.0:1080`。A 会生成包含对外地址的节点证书，并将私钥和节点凭证保存在本地私有状态目录中。节点证书有效期为一年。更换地址、状态丢失或需要换证时，在 S 吊销旧节点并生成新入池命令，再使用新的 `--state-dir` 入池。

部署后可由系统服务启动 S 和 A。A 已入池时可直接恢复已保存的身份，证书和监听配置。自定义后端路径仍由启动参数或环境变量指定。

```sh
egressdeck agent run --state-dir .egressdeck-agent
```

## 让脚本使用代理

在 S 上各生成一个查询令牌和签发令牌，为每个需要独立撤销的调用方分别发放。将它们存入 C 上脚本使用的密钥存储，再通过环境变量传给 CLI。

```sh
egressdeck server token list
egressdeck server token issue
```

在 C 配置 `EGRESSDECK_SERVER`、`EGRESSDECK_LIST_TOKEN`、`EGRESSDECK_ISSUE_TOKEN`，必要时配置 `EGRESSDECK_CA`。

```sh
egressdeck client list
egressdeck client probe --node east --url https://health.example.com/ip
egressdeck client proxy --node east --listen 127.0.0.1:1080
```

- `list` 返回可用节点的 JSON 数组。脚本可按节点 ID 自行选择。
- `probe` 通过选定的节点请求团队指定的公网 HTTPS 地址，输出节点 ID、状态码和最多 4 KiB 的响应。若检查地址回显来源 IP，可分别探测两个节点并比较响应。
- `proxy` 前台监管本地代理，在标准输出写出一行 JSON，包含 `proxy_url` 和凭证到期时间 `expires_at`（Unix 秒）。把该 URL 传给脚本的 SOCKS5 配置，或用 `curl --proxy "$PROXY_URL" https://health.example.com/ip`。其中的 `socks5h` 会把目标域名交给 A 解析。URL 含本地临时凭证，请避免写入公开日志。

每组代理凭证签发后 5 分钟内可建立多条连接。到期后已有连接可以自然结束。S 暂时失联时，A 仍能校验尚未到期的凭证。A 定期检查本地代理是否能完成 TLS 和 SOCKS5 认证。S 在最后一次心跳约 30 秒后摘除失联节点。

```sh
egressdeck server revoke-node --node east
egressdeck server revoke-token    # 通过 EGRESSDECK_REVOKE_TOKEN 提供要撤销的令牌
```

吊销节点会立即停止发现和签发。A 收到下次心跳响应后拒绝该节点的新代理认证。吊销调用方令牌会使其后续查询或签发请求失败，已签出的短期代理凭证仍按各自的到期时间失效。

## Python SDK

在仓库根目录安装 SDK，需要 Python 3.10 或更新版本。Python 调用方直接和 S、A 通信，只需安装 SDK 及其 Python 依赖。

```sh
python -m pip install .
```

沿用 CLI 的 `EGRESSDECK_SERVER`、`EGRESSDECK_LIST_TOKEN`、`EGRESSDECK_ISSUE_TOKEN` 和可选的 `EGRESSDECK_CA`。下面的示例选中 `east` 节点，并通过它请求团队提供的 HTTPS 检查地址。

```python
from egressdeck import Client

with Client.from_env() as pool:
    node = next((node for node in pool.list_nodes() if node.id == "east"), None)
    if node is None:
        raise RuntimeError("east 节点当前不可用")

    with pool.http_client(node) as http:
        response = http.get("https://health.example.com/ip")
        response.raise_for_status()
        print(response.text)
```

`http_client()` 返回同步 HTTPX 客户端。它使用 S 提供的证书校验 A，并把目标域名交给 A 解析。目标 HTTPS 服务使用私有 CA 时，可以向 `http_client()` 传入 `target_ca`。`http_client()` 默认申请一组短期凭证，也可以用 `issue_grant(node.id)` 单独申请后传入 `grant`。凭证到期后，创建新的 HTTP 客户端即可申请新凭证。

## 用 HTTPS API 集成

使用 `Authorization: Bearer <token>`。所有返回时间使用 Unix 秒。

| 方法和路径 | 令牌权限 | 响应 |
| --- | --- | --- |
| `GET /v1/nodes` | `list` | 节点数组。每项包含 `id`、`address`（`HOST:PORT`）、`protocol`、`certificate_pem`。 |
| `POST /v1/nodes/{id}/grants` | `issue` | SOCKS5 的 `username`、`password`、`expires_at`。 |

API 调用方自行接入代理时，用查询结果中的证书校验所连 A 的 TLS 证书与地址，并在 TLS 内进行标准 SOCKS5 用户名密码认证。需要普通 SOCKS5 客户端兼容时，可用本地 `client proxy` 命令。

## 接入其他代理后端

在 A 或 C 使用 `--adapter /path/to/executable`。EgressDeck 传入一个角色参数 `node` 或 `client`，并将 `EGRESSDECK_CONTEXT` 指向仅当前用户可访问的 JSON 文件。适配器以前台模式运行，若需要派生代理进程，在 Unix 上可用 `exec` 让工具直接监管实际服务进程。

- `node` 上下文包含 `listen`、`certificate`、`private_key`、`auth_url`、`resolver_url` 和 `destination_policy`。后端监听 SOCKS5 over TLS，每次认证以 JSON `{ "username": "...", "password": "..." }` POST 到 `auth_url`。只在收到 `ok: true` 后允许代理。TCP CONNECT 目标仅限公网。对域名，POST `{ "host": "...", "network": "ip" }` 到 `resolver_url`。后端应连接返回的已校验 IP，解析失败时拒绝请求。字面 IP 也必须符合公网地址策略。
- `client` 上下文包含 `listen`、`address`、`server_name`、`certificate`、`username`、`password`、`local_username`、`local_password`。后端在本地回环端口提供标准 SOCKS5，使用本地凭证认证脚本，使用上游凭证经 TLS 连接 A，并校验节点证书和名称。

内置 GOST 适配器与外部代理进程对接。首版支持 SOCKS5 TCP CONNECT。节点使用所在机器的网络和公网出口。
