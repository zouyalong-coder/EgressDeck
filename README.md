# EgressDeck

EgressDeck 管理一组自建 SOCKS5 出口。调用方通过 HTTPS 向管理服务查询可用节点和申请短期凭证，然后通过 TLS 直连选中的代理节点。目标服务看到该节点实际使用的公网出口 IP。

- [部署管理服务和节点](#部署)
- [让客户端使用代理](#客户端接入)
- [运行管理与维护](#运行管理与维护)

## 部署

下例用 `POOL_URL` 表示管理服务地址，用 `east` 表示节点 ID。将示例中的域名、端口、私网 IP 和证书路径换成你的部署值。启用管理页后，页面里的接入命令会自动填入浏览器当前使用的管理服务地址和节点实际发布的入口。

| 角色 | 需要安装 | 网络与监听 |
| --- | --- | --- |
| 管理服务 | EgressDeck | HTTPS，示例用 TCP 8443。代理节点和调用方都需要能访问。 |
| 代理节点 | EgressDeck、GOST | SOCKS5 over TLS，示例用公网 TCP 9443，按需另设内网端口。 |
| 调用方 | CLI 配合 GOST，或 Python SDK，或支持 SOCKS5 over TLS 的客户端 | 能访问管理服务，以及所选节点发布的 IP 或域名和端口。 |

管理服务与代理节点可以在同一台机器上，分别使用不同的端口。为每台代理机器使用一个固定的节点 ID。需要不同的公网出口时，为节点安排相应的公网出站地址。

### 1. 安装程序

从仓库根目录构建，并将生成的二进制文件安装到相应机器。不同操作系统或架构使用对应的构建产物。

```sh
cargo build --release --locked
sudo install -m 0755 target/release/egressdeck /usr/local/bin/egressdeck
```

在运行 agent 或使用 CLI 的 `probe`、`proxy` 命令的机器上，安装 [GOST v3.3.3 或更新的 v3 稳定版](https://github.com/go-gost/gost/releases)。将 `gost` 放入 `PATH`，或通过 `--gost /path/to/gost` 指定。仅运行管理服务、执行 `client list` 或使用 Python SDK 时，所用机器无需安装 GOST。

### 2. 启动管理服务

准备服务端 PEM 证书及私钥。证书的 SAN 应覆盖节点和调用方所用的管理服务域名或 IP。使用团队自签 CA 时，将 CA 证书分发给需要访问管理服务的节点、调用方和浏览器。

以下命令在管理服务器上，以运行服务的系统账户执行。选择该账户可写的私有目录作为数据库位置。启动服务和执行管理命令时使用同一个数据库。

```sh
export EGRESSDECK_DB="$HOME/.egressdeck/server.sqlite"
export POOL_URL='https://pool.example.com:8443'
# 混合内网和公网入口时，取消注释并填写可达节点内网入口的调用方网段
# export EGRESSDECK_PRIVATE_CLIENT_CIDRS='10.20.0.0/24'

egressdeck server serve --listen 0.0.0.0:8443 \
  --cert /etc/egressdeck/server.pem \
  --key /etc/egressdeck/server-key.pem
```

云安全组和主机防火墙应允许节点及调用方访问管理服务的 TCP 8443。如果修改端口，同时更新 `--listen`、安全组或防火墙规则，以及客户端使用的 HTTPS 地址。

混合部署时，可以用 `--private-client-cidr` 指定可访问节点内网入口的客户端网段，也可通过 `EGRESSDECK_PRIVATE_CLIENT_CIDRS` 传入逗号分隔的 CIDR。管理服务使用 HTTPS 连接的实际 TCP 来源 IP 匹配网段，适合由客户端直连。未配置网段时，所有调用方都使用公网发现视图。

### 3. 让代理节点入池

在管理服务器上另开终端，设置同一个 `EGRESSDECK_DB`，再为每台代理机器生成入池命令。邀请有效期为 10 分钟。

```sh
export EGRESSDECK_DB="$HOME/.egressdeck/server.sqlite"
export POOL_URL='https://pool.example.com:8443'

egressdeck server invite --node east \
  --server "$POOL_URL" --advertise east.example.com:9443
```

把输出的 `agent run` 命令复制到代理机器执行。首次运行时，请追加一个固定的 `--state-dir`，例如 `--state-dir "$HOME/.egressdeck/east"`。先用 `mkdir -p "$HOME/.egressdeck"` 创建上级目录，再执行入池命令。使用私有 CA 时，在代理机器上先设置 `EGRESSDECK_CA=/path/to/ca.pem`，或在命令末尾追加 `--ca /path/to/ca.pem`。

- `--advertise` 指定调用方能直连的代理入口，接受域名、IPv4 或带方括号的 IPv6。代理节点会以发布的主机名或 IP 生成节点证书。
- `--listen` 默认监听发布地址所用的端口。若云平台将公网 IP 或端口映射到节点网卡，可追加 `--listen 0.0.0.0:9443` 或绑定节点实际拥有的地址及映射端口。
- 需要向内网调用方发布内网入口或在管理页切换公网入口时，首次入池就追加 `--private-listen 10.20.0.11:1080`。使用节点实际拥有的内网 IP，内网和公网监听端口需不同。公网启用时两个入口同时监听。
- 允许调用方访问已发布代理端口的 TCP 入站。使用内网入口时，调用方需要对应的内网路由。当前版本需要可达的 TCP 入口，暂无 NAT 打洞支持。
- 同一管理服务可以有内网和公网访问地址。入池命令的 `--server` 可使用节点能访问的内网 HTTPS 地址，客户端环境变量则填客户端能访问的管理服务地址。证书需覆盖各自的访问名称。

节点之后使用同一个状态目录启动，沿用已保存的身份、证书和监听配置。

```sh
egressdeck agent run --state-dir "$HOME/.egressdeck/east"
```

### 4. 打开管理页并检查节点

在管理服务器上用同一个数据库签发管理令牌。

```sh
egressdeck server token manage
```

在信任管理服务证书的浏览器中打开 `https://pool.example.com:8443/admin`，输入管理令牌。顶部「客户端令牌」用于管理调用方凭据。「客户端接入」提供 CLI、HTTPS API 和 Python SDK 示例。选中可用节点可查看当前代理入口。

可在管理服务器上填写节点列表的公网和内网 IP。先将 `NODE_PUBLIC_IP` 和 `NODE_PRIVATE_IP` 设为这台节点的实际地址。只有其中一种 IP 时可省略另一项。

```sh
egressdeck server node-ips --node east \
  --public-ip "$NODE_PUBLIC_IP" --private-ip "$NODE_PRIVATE_IP"
```

`node-ips` 用于填写列表里的 IP 信息。调用方仍连接节点实际发布的入口。

### 5. 设置开机启动

Linux 使用 systemd 时，可以按下例配置。创建专用的 `egressdeck` 系统账户，使它能读取所需证书和私钥，并读写自己的状态目录。用实际路径替换下面的示例值，从前台切换到 systemd 时，先结束前台实例，确保 `--db` 和 `--state-dir` 指向已在使用的文件或目录。管理命令使用同一账户和数据库。

在管理服务器上保存为 `/etc/systemd/system/egressdeck-server.service`。

```ini
[Unit]
Description=EgressDeck management
After=network-online.target
Wants=network-online.target

[Service]
User=egressdeck
# Environment=EGRESSDECK_PRIVATE_CLIENT_CIDRS=10.20.0.0/24
ExecStart=/usr/local/bin/egressdeck server --db /var/lib/egressdeck/server.sqlite serve --listen 0.0.0.0:8443 --cert /etc/egressdeck/server.pem --key /etc/egressdeck/server-key.pem
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

在代理节点上保存为 `/etc/systemd/system/egressdeck-agent.service`。使用首次入池时的状态目录，已入池的服务凭保存的身份启动。

```ini
[Unit]
Description=EgressDeck node
After=network-online.target
Wants=network-online.target

[Service]
User=egressdeck
ExecStart=/usr/local/bin/egressdeck agent run --state-dir /var/lib/egressdeck/east --gost /usr/local/bin/gost
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

保存后在各自机器上执行 `sudo systemctl daemon-reload`。管理服务器运行 `sudo systemctl enable --now egressdeck-server.service`，代理节点运行 `sudo systemctl enable --now egressdeck-agent.service`。

## 客户端接入

用 `manage` 令牌登录 `/admin`，打开顶部「客户端令牌」。列表显示已有令牌的名称、状态和可用的签发、轮换时间。旧记录会标为未命名，可以在列表中补填名称。一个调用方可长期复用同一枚 `client` 令牌，用于发现可用节点和申请短期代理凭证。

签发或轮换时请复制明文并保存到调用方的密钥管理系统。服务端只保存哈希，关闭窗口后无法再次查看明文。重命名保持令牌可用。轮换保留原记录和名称，旧令牌立即失效，请及时更新调用方配置。吊销会立即停止该令牌的查询和签发权限。已经签出的短期代理凭证按各自的有效期失效。

也可以在管理服务器上使用服务的同一个数据库签发令牌。

```sh
egressdeck server token client
```

在调用方设置以下环境变量。管理页的「客户端接入」已填入当前部署地址，可以复制后将令牌占位符替换为部署方发放的值。实际令牌建议由脚本的密钥存储提供。Rust CLI 也接受 `--client-token`。

```sh
export EGRESSDECK_SERVER='https://pool.example.com:8443'
export EGRESSDECK_CLIENT_TOKEN='替换为客户端令牌'
# 使用私有 CA 时，取消下一行注释并填写本机路径
# export EGRESSDECK_CA='/path/to/ca.pem'
```

### 命令行与本地 SOCKS5

```sh
egressdeck client list
egressdeck client probe --node east --url https://ifconfig.me/ip
```

`client list` 返回当前可用节点及其代理入口。`client probe` 通过指定节点访问 HTTPS 目标，输出节点 ID、HTTP 状态码和最多 4 KiB 的响应。上例返回目标服务看到的出口 IP，也可将 URL 换成你的公网 HTTPS 检查地址。探测目标使用另一套私有 CA 时，可给 `client probe` 添加 `--target-ca`。

如果应用需要标准 SOCKS5 代理，在调用方启动本地监听。1080 被占用时，可在 `--listen` 中换一个回环端口。

```sh
egressdeck client proxy --node east --listen 127.0.0.1:1080
```

保持这个命令运行，将输出 JSON 中的 `proxy_url` 设为应用的代理 URL。也可以在另一个终端用 `curl` 验证。

```sh
PROXY_URL='替换为 JSON 中的 proxy_url'
curl -fsS --proxy "$PROXY_URL" https://ifconfig.me/ip
```

`socks5h` 代理 URL 会把目标域名交给节点解析。该 URL 包含本地临时凭证，请存放在调用方自己的进程环境中。

### Python SDK

需要 Python 3.10 或更新版本。在仓库根目录执行 `python -m pip install ./sdks/python`。设置上方环境变量后，用 `Client.from_env()` 创建 SDK 客户端。调用 `pool.http_client()` 时默认随机选择可用节点，通过 `Client.from_env(strategy="round_robin")` 可开启轮询。SDK 会自动获取所选节点的证书、申请代理凭证并直连节点。固定节点的用法见管理页的 Python 示例或 [Python SDK 文档](sdks/python/README.md)。

### HTTPS API

HTTP 请求使用 `Authorization: Bearer <token>`。所有返回时间使用 Unix 秒。下例沿用上方的环境变量。

```sh
curl -fsS -H "Authorization: Bearer $EGRESSDECK_CLIENT_TOKEN" \
  "$EGRESSDECK_SERVER/v1/nodes"

curl -fsS -X POST -H "Authorization: Bearer $EGRESSDECK_CLIENT_TOKEN" \
  "$EGRESSDECK_SERVER/v1/nodes/east/grants"
```

管理服务使用私有 CA 时，为 `curl` 请求添加 `--cacert "$EGRESSDECK_CA"`。

| 方法和路径 | 令牌权限 | 响应 |
| --- | --- | --- |
| `GET /v1/nodes` | `client` | 节点数组。每项包含 `id`、`address`、`protocol`、`certificate_pem`。 |
| `POST /v1/nodes/{id}/grants` | `client` | SOCKS5 的 `username`、`password` 和 `expires_at`。 |

配置网段内的调用方优先取得节点已就绪的内网入口，只有公网入口的节点仍返回公网地址。其他调用方只发现已启用公网且就绪的节点。凭证签发使用相同的可用范围。管理页的接入弹窗也按浏览器所在网络显示入口。

直接接入时，通过 `address` 建立到所选节点的 TLS 连接，用 `certificate_pem` 校验节点证书及发布的主机名或 IP，然后在 TLS 连接内执行 SOCKS5 用户名密码认证。代理节点当前支持 TCP CONNECT。

每组代理凭证可在签发后的 5 分钟内建立多条连接，到期时已建立的连接可以自然结束。CLI 的 `client proxy` 或 Python 的 HTTP 客户端需要获取新凭证时，重新启动对应的命令或客户端。管理服务暂时失联时，节点仍能校验尚未到期的凭证。

## 运行管理与维护

### 公网入口开关

首次入池配置过 `--private-listen` 的 GOST 节点可在管理页切换公网入口。使用 `egressdeck server token manage` 签发管理令牌，登录后操作。切换会重启节点的代理监听，页面显示「切换中」，直到节点确认就绪。关闭公网后，配置网段内的调用方可以继续从内网接入。安全组和防火墙端口规则由部署方配置。

### 心跳与流量

管理页每 5 秒刷新，支持按节点名、地址和状态筛选。节点定期上报心跳。管理服务在最后一次心跳约 30 秒后将节点标记为离线，并从可用节点列表移除。

GOST 节点报告当前连接数、累计连接数、累计上传下载和最近 5 分钟上传下载。统计以成功建立的代理会话为准。节点将收到的会话统计写入状态目录的 `traffic.sqlite`，重启后继续计数。升级时先更新管理服务，旧版最后一次保存的累计值会接续到新统计。节点离线或撤销后，管理页可查看最后保存的累计值及采样时间。

管理页切换到「按令牌」可跨节点查看每枚客户端令牌的当前连接、累计连接、累计上传和累计下载。统计按令牌记录编号累计，重命名或轮换后仍归入原记录。先升级管理服务，再升级使用 GOST v3.3.3 或更新版本的代理节点，并保留各自的状态目录。升级后新签发的短期代理凭证才会归因，历史节点用量无法回填。页面显示可用节点的上报覆盖范围。当前连接仅汇总近期上报的可用节点，累计值保留已收到的数据。

管理页登录和 `GET /v1/admin/nodes` 均使用 `manage` 令牌。旧 `monitor` 令牌升级后会被拒绝。`server_time`、`last_seen_at` 和 `connections.sampled_at` 使用 Unix 秒。累计字节见 `connections.upload_bytes` 和 `connections.download_bytes`，最近 5 分钟字节见 `connections.recent_traffic`。

### 吊销、更换地址与备份

```sh
egressdeck server revoke-node --node east
egressdeck server revoke-token
```

执行 `revoke-token` 前通过 `EGRESSDECK_REVOKE_TOKEN` 提供将被撤销的令牌。吊销节点会停止发现和签发。节点收到后续心跳响应后拒绝新代理认证。吊销客户端令牌会禁止该令牌继续查询节点和申请凭证，已签出的代理凭证仍按各自的到期时间失效。

节点证书有效期为一年。需要变更发布地址、替换身份或换证时，在管理服务器吊销旧节点，沿用节点 ID 生成新邀请，再使用新状态目录入池。更换身份相当于替换节点，累计统计从新身份开始。常规重启和升级继续使用原数据库和原状态目录。备份时保留管理数据库及各节点的整个状态目录，它们包含节点凭证、私钥和统计数据。

## 接入其他代理后端

在节点或 CLI 调用方使用 `--adapter /path/to/executable`。EgressDeck 传入一个角色参数 `node` 或 `client`，并将 `EGRESSDECK_CONTEXT` 指向仅当前用户可访问的 JSON 文件。适配器以前台模式运行，若需要派生代理进程，在 Unix 上可用 `exec` 让工具直接监管实际服务进程。

- `node` 上下文包含 `listen`、`certificate`、`private_key`、`auth_url`、`resolver_url` 和 `destination_policy`。后端监听 SOCKS5 over TLS，每次认证以 JSON `{"username":"...","password":"..."}` POST 到 `auth_url`。只在收到 `ok: true` 后允许代理。对域名，POST `{"host":"...","network":"ip"}` 到 `resolver_url`。后端应连接返回的已校验地址，解析失败时拒绝请求。字面 IP 也必须符合公网地址策略。
- `client` 上下文包含 `listen`、`address`、`server_name`、`certificate`、`username`、`password`、`local_username`、`local_password`。后端在本地回环端口提供标准 SOCKS5，使用本地凭证认证脚本，使用上游凭证经 TLS 连接节点，并校验节点证书和名称。
