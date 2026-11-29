# EgressDeck Python SDK

Python 脚本可以查询可用节点、申请短期凭证，并通过选定的代理节点发出 HTTP 和 HTTPS 请求。SDK 直接连接代理节点。

## 安装

需要 Python 3.10 或更新版本。在仓库根目录运行以下命令。

```sh
python -m pip install ./sdks/python
```

## 使用

从部署好的管理页打开「客户端接入」，复制包含实际管理地址的环境变量，填入部署方发放的 `list` 和 `issue` 令牌。管理服务使用私有 CA 时设置 `EGRESSDECK_CA`。令牌签发方式见 [客户端接入](../../README.md#客户端接入)。

把示例中的 `east` 换成可用节点的 ID。请求成功后输出目标服务看到的公网出口 IP。

```python
from egressdeck import Client

with Client.from_env() as pool:
    node = next((node for node in pool.list_nodes() if node.id == "east"), None)
    if node is None:
        raise RuntimeError("east 节点当前不可用")

    with pool.http_client(node) as http:
        response = http.get("https://ifconfig.me/ip")
        response.raise_for_status()
        print(response.text.strip())
```

`http_client()` 返回同步 HTTPX 客户端。它用管理服务提供的证书校验所选节点，并把目标域名交给节点解析。目标 HTTPS 服务使用私有 CA 时，可以向 `http_client()` 传入 `target_ca`。`http_client()` 默认申请一组短期凭证，也可以用 `issue_grant(node.id)` 单独申请后传入 `grant`。凭证到期后，创建新的 HTTP 客户端即可申请新凭证。
