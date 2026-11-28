# EgressDeck Python SDK

Python 脚本可以查询管理服务 S 上的可用节点、申请短期凭证，并通过选定的 A 节点发出 HTTP 和 HTTPS 请求。

## 安装

需要 Python 3.10 或更新版本。在 Python SDK 目录中运行以下命令。

```sh
python -m pip install .
```

## 使用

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
