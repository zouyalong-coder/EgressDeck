# EgressDeck Python SDK

Python 脚本可以查询可用节点、申请短期凭证，并通过选定的代理节点发出 HTTP 和 HTTPS 请求。SDK 直接连接代理节点。

## 安装

需要 Python 3.10 或更新版本。在仓库根目录运行以下命令。

```sh
python -m pip install ./sdks/python
```

## 使用

从部署好的管理页打开「客户端接入」，复制包含实际管理地址的环境变量，把部署方发放的客户端令牌填入 `EGRESSDECK_CLIENT_TOKEN`。直接构造 `Client(...)` 时可传入 `token=`。管理服务使用私有 CA 时设置 `EGRESSDECK_CA`。令牌签发方式见 [客户端接入](../../README.md#客户端接入)。

省略节点时，`http_client()` 默认从当前可用节点中随机选择一个。请求成功后输出目标服务看到的公网出口 IP。

```python
from egressdeck import Client

with Client.from_env() as pool:
    with pool.http_client() as http:
        response = http.get("https://ifconfig.me/ip")
        response.raise_for_status()
        print(response.text.strip())
```

### 节点选择

`Client(...)` 和 `Client.from_env(...)` 都接受 `strategy` 参数。

| 策略 | 行为 |
| --- | --- |
| `random`（默认） | 每次从当前可用节点中等概率选取一个。 |
| `round_robin` | 在同一个 `Client` 实例内按节点 ID 循环。每次读取最新列表，从上次选中的 ID 之后继续，抵达末尾后回到开头。 |

使用 `Client.from_env(strategy="round_robin")` 开启轮询。调用 `pool.select_node()` 可单独取得选中的 `Node`。当前没有可用节点时，自动选择会抛出 `RuntimeError`。需要固定出口时，可从 `pool.list_nodes()` 找到对应的 `Node`，再调用 `pool.http_client(node)`。

`http_client()` 返回同步 HTTPX 客户端，同一个 HTTPX 客户端的所有请求都经过选中的节点。它用管理服务提供的证书校验节点，并把目标域名交给节点解析。目标 HTTPS 服务使用私有 CA 时，可以传入 `target_ca`。`http_client()` 默认申请一组短期凭证。也可以用 `issue_grant(node.id)` 单独申请，再调用 `pool.http_client(node, grant=grant)`。凭证到期后，创建新的 HTTP 客户端即可申请新凭证。
