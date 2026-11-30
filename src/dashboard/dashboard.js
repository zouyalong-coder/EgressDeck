"use strict";

const element = (id) => document.getElementById(id);
const statuses = { ready: "可用", not_ready: "未就绪", offline: "离线", revoked: "已撤销" };
const timestamp = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});
const number = new Intl.NumberFormat("zh-CN");
const trafficNumber = new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 2 });
const pollMs = 5000;
const accessGuide = element("access-guide");
const generateTokenButton = element("generate-client-token");
let token = "";
let snapshot = null;
let request = null;
let tokenRequest = null;
const exposureChanges = new Set();

function notice(id, text) {
  const box = element(id);
  box.textContent = text;
  box.hidden = !text;
}

function setTime(time, seconds) {
  const date = new Date(seconds * 1000);
  time.dateTime = date.toISOString();
  time.textContent = timestamp.format(date);
}

function age(seconds) {
  if (seconds < 60) return `${seconds} 秒前`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟前`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} 小时前`;
  return `${Math.floor(seconds / 86400)} 天前`;
}

function addCell(row, text, className = "") {
  const cell = row.insertCell();
  cell.textContent = text;
  cell.className = className;
  return cell;
}

function showBytes(element, bytes) {
  if (bytes == null) {
    element.textContent = "—";
    return;
  }
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  element.textContent = `${trafficNumber.format(value)} ${units[unit]}`;
  element.title = `${number.format(bytes)} B`;
}

function trafficCell(row, bytes, recentBytes) {
  const total = document.createElement("span");
  total.className = "traffic-total";
  showBytes(total, bytes);
  const recent = document.createElement("span");
  recent.className = "subline traffic-recent";
  showBytes(recent, recentBytes);
  addCell(row, "", "count").append(total, recent);
}

function exposureCell(row, node) {
  const exposure = node.exposure;
  if (!exposure || node.status === "revoked") {
    addCell(row, "—");
    return;
  }
  const changing = exposure.public_active !== exposure.public_enabled;
  const label = node.status === "offline" ? "待节点确认" :
    changing ? "切换中" : exposure.public_enabled ? "开启" : "已关闭";
  const cell = addCell(row, label);
  if (snapshot.can_manage) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "exposure-action";
    button.textContent = exposure.public_enabled ? "关闭公网" : "开启公网";
    button.setAttribute("aria-label", `${node.id} ${button.textContent}`);
    button.disabled = exposureChanges.has(node.id);
    button.addEventListener("click", () => setExposure(node, button));
    cell.append(button);
  }
}

async function setExposure(node, button) {
  exposureChanges.add(node.id);
  button.disabled = true;
  const session = token;
  notice("exposure-error", "");
  try {
    const response = await fetch(`/v1/admin/nodes/${encodeURIComponent(node.id)}/exposure`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${session}`, "Content-Type": "application/json" },
      body: JSON.stringify({ public_enabled: !node.exposure.public_enabled }),
      credentials: "omit",
      redirect: "error",
      signal: AbortSignal.timeout(8000),
    });
    if (session !== token) return;
    if (!response.ok) throw new Error("Exposure update failed");
    await refresh();
  } catch {
    if (session === token) notice("exposure-error", "未能更新公网代理，请刷新后重试。");
  } finally {
    exposureChanges.delete(node.id);
    if (session === token && snapshot) renderRows();
  }
}

function nodeRow(node) {
  const row = document.createElement("tr");
  const name = document.createElement("th");
  name.scope = "row";
  name.textContent = node.id;
  const address = document.createElement("span");
  address.className = "address";
  address.textContent = node.address;
  name.append(address);
  row.append(name);
  addCell(row, node.public_ip ?? "—", "count");
  addCell(row, node.private_ip ?? "—", "count");
  exposureCell(row, node);

  const badge = document.createElement("span");
  badge.className = `badge ${node.status}`;
  badge.textContent = statuses[node.status];
  addCell(row, "").append(badge);

  const contact = document.createElement("time");
  setTime(contact, node.last_seen_at);
  const relative = document.createElement("span");
  relative.className = "subline";
  relative.textContent = age(Math.max(0, snapshot.server_time - node.last_seen_at));
  addCell(row, "").append(contact, relative);
  addCell(row, number.format(node.heartbeat_count), "count");

  const sample = node.connections;
  addCell(row, node.status === "ready" && sample ? number.format(sample.current) : "—", "count");
  addCell(row, sample ? number.format(sample.total) : "—", "count");
  trafficCell(row, sample?.upload_bytes, sample?.recent_traffic?.upload_bytes);
  trafficCell(row, sample?.download_bytes, sample?.recent_traffic?.download_bytes);
  const sampleCell = addCell(row, "—");
  if (sample) {
    const time = document.createElement("time");
    setTime(time, sample.sampled_at);
    sampleCell.replaceChildren(time);
  }
  return row;
}

function renderRows() {
  const query = element("search").value.trim().toLowerCase();
  const status = element("status-filter").value;
  const nodes = snapshot.nodes.filter((node) =>
    (status === "all" || status === node.status) &&
    [node.id, node.address, node.public_ip, node.private_ip]
      .some((value) => value?.toLowerCase().includes(query)));
  element("node-rows").replaceChildren(...nodes.map(nodeRow));
  element("result-count").textContent = `${number.format(nodes.length)} / ${number.format(snapshot.nodes.length)}`;
  notice("empty", nodes.length ? "" : snapshot.nodes.length ? "没有符合筛选条件的节点。" : "暂无已登记的节点。");
}

function shellQuote(value) {
  return "'" + value.replaceAll("'", "'\"'\"'") + "'";
}

function setGuideText(id, text) {
  const field = element(id);
  if (field.textContent !== text) field.textContent = text;
}

const accessOrigin = window.location.origin;
const probeUrl = "https://ifconfig.me/ip";
setGuideText("access-origin", accessOrigin);
setGuideText("access-env", [
  "export EGRESSDECK_SERVER=" + shellQuote(accessOrigin),
  "export EGRESSDECK_CLIENT_TOKEN='替换为客户端令牌'",
  "# 管理服务使用私有 CA 时，取消下一行注释并填写本机路径",
  "# export EGRESSDECK_CA='/path/to/ca.pem'",
].join("\n"));

function updateNodeOptions(selector, ids) {
  if (selector.options.length === ids.length &&
      ids.every((id, index) => selector.options[index].value === id)) return;
  const selected = selector.value;
  selector.replaceChildren(...ids.map((id) => new Option(id || "请选择节点", id)));
  if (ids.includes(selected)) selector.value = selected;
}

function renderPythonGuide() {
  const strategy = element("access-python-strategy").value;
  const fixed = strategy === "fixed";
  const roundRobin = strategy === "round_robin";
  const nodeId = element("access-python-node").value;
  element("access-python-node-field").hidden = !fixed;
  element("access-python-snippet").hidden = fixed && !nodeId;
  if (fixed && !nodeId) {
    setGuideText("access-python", "");
    return;
  }

  const strategyArgument = roundRobin ? 'strategy="round_robin"' : "";
  const lines = ["from egressdeck import Client", "", `with Client.from_env(${strategyArgument}) as pool:`];
  if (fixed) {
    lines.push(
      "    node = next(",
      `        (item for item in pool.list_nodes() if item.id == ${JSON.stringify(nodeId)}),`,
      "        None,",
      "    )",
      "    if node is None:",
      '        raise RuntimeError("节点当前不可用")',
    );
  }
  if (roundRobin) lines.push("    for _ in range(2):");
  const indent = roundRobin ? "        " : "    ";
  lines.push(
    `${indent}with pool.http_client(${fixed ? "node" : ""}) as http:`,
    `${indent}    response = http.get(${JSON.stringify(probeUrl)})`,
    `${indent}    response.raise_for_status()`,
    `${indent}    print(response.text.strip())`,
  );
  setGuideText("access-python", lines.join("\n"));
}

function renderAccessGuide() {
  element("client-token-tools").hidden = !snapshot.can_manage;
  element("access-token-hint").hidden = snapshot.can_manage;
  const selector = element("access-node");
  const pythonNode = element("access-python-node");
  const nodes = snapshot.nodes.filter((node) => node.client_address);
  const ids = nodes.map((node) => node.id);
  updateNodeOptions(selector, ids);
  updateNodeOptions(pythonNode, ["", ...ids]);
  pythonNode.disabled = !nodes.length;
  renderPythonGuide();

  const node = nodes.find((candidate) => candidate.id === selector.value);
  selector.disabled = !node;
  element("access-unavailable").hidden = Boolean(node);
  element("access-endpoint").hidden = !node;
  element("access-cli-method").hidden = !node;
  element("access-api-method").hidden = !node;
  if (!node) return;

  const privateEntry = node.client_address !== node.address || node.exposure?.public_active === false;
  setGuideText("access-endpoint", "代理入口 " + node.client_address +
    (privateEntry ? "（内网入口）" : ""));
  const nodeId = shellQuote(node.id);
  setGuideText("access-cli", [
    "egressdeck client list",
    "egressdeck client probe --node " + nodeId + " --url " + shellQuote(probeUrl),
    "",
    "# 如需本地 SOCKS5 代理，取消下一行注释",
    "# egressdeck client proxy --node " + nodeId + " --listen 127.0.0.1:1080",
  ].join("\n"));
  setGuideText("access-api", [
    'curl -fsS -H "Authorization: Bearer $EGRESSDECK_CLIENT_TOKEN" \\',
    "  " + shellQuote(accessOrigin + "/v1/nodes"),
    "",
    'curl -fsS -X POST -H "Authorization: Bearer $EGRESSDECK_CLIENT_TOKEN" \\',
    "  " + shellQuote(accessOrigin + "/v1/nodes/" + encodeURIComponent(node.id) + "/grants"),
  ].join("\n"));
}

async function generateClientToken() {
  if (!accessGuide.open || !snapshot?.can_manage || tokenRequest) return;
  const controller = new AbortController();
  tokenRequest = controller;
  const timer = setTimeout(() => controller.abort(), 8000);
  generateTokenButton.disabled = true;
  notice("copy-status", "正在生成客户端令牌…");
  try {
    const response = await fetch("/v1/admin/tokens", {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      signal: controller.signal,
    });
    if (tokenRequest !== controller || !accessGuide.open) return;
    if (response.status === 401 || response.status === 403) {
      signOut("管理令牌无效或已撤销，请重新登录。");
      return;
    }
    if (!response.ok) throw new Error("Token creation failed");
    const data = await response.json();
    if (tokenRequest !== controller || !accessGuide.open) return;
    setGuideText("client-token-value", data.token);
    element("client-token-result").hidden = false;
    notice("copy-status", "已生成客户端令牌。");
  } catch {
    if (tokenRequest === controller && accessGuide.open) {
      notice("copy-status", "未能获取客户端令牌，请检查管理服务连接。");
    }
  } finally {
    clearTimeout(timer);
    if (tokenRequest === controller) {
      tokenRequest = null;
      generateTokenButton.disabled = false;
    }
  }
}

function clearClientToken() {
  tokenRequest?.abort();
  tokenRequest = null;
  generateTokenButton.disabled = false;
  element("client-token-result").hidden = true;
  setGuideText("client-token-value", "");
}

function renderSnapshot() {
  const counts = { ready: 0, not_ready: 0, offline: 0, revoked: 0 };
  for (const node of snapshot.nodes) counts[node.status]++;
  element("count-total").textContent = number.format(snapshot.nodes.length);
  for (const status of Object.keys(statuses)) {
    element(`count-${status}`).textContent = number.format(counts[status]);
  }
  setTime(element("server-time"), snapshot.server_time);
  element("schedule").textContent = `每 ${pollMs / 1000} 秒刷新 · 节点每 ${snapshot.heartbeat_interval_seconds} 秒上报 · 超过 ${snapshot.offline_after_seconds} 秒未收到心跳判为离线`;
  renderRows();
  if (accessGuide.open) renderAccessGuide();
}

function signOut(message = "") {
  token = "";
  snapshot = null;
  accessGuide.close();
  clearClientToken();
  request?.abort();
  request = null;
  element("node-rows").replaceChildren();
  element("dashboard").hidden = true;
  element("sign-out").hidden = true;
  element("authenticate").hidden = false;
  element("sign-in").disabled = false;
  element("token").value = "";
  element("search").value = "";
  element("status-filter").value = "all";
  element("access-node").replaceChildren();
  element("access-python-strategy").value = "random";
  element("access-python-node").replaceChildren();
  notice("login-error", message);
  notice("refresh-error", "");
  notice("exposure-error", "");
  notice("copy-status", "");
  element("token").focus();
}

async function refresh() {
  if (!token || request) return;
  const controller = new AbortController();
  request = controller;
  const timer = setTimeout(() => controller.abort(), 8000);
  const opening = !snapshot;
  try {
    const response = await fetch("/v1/admin/nodes", {
      headers: { Authorization: `Bearer ${token}` },
      signal: controller.signal,
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
    });
    if (request !== controller) return;
    if (response.status === 401 || response.status === 403) {
      signOut("监控令牌无效或已撤销，请输入有效令牌。");
      return;
    }
    if (!response.ok) throw new Error("Node snapshot request failed");
    const data = await response.json();
    if (request !== controller) return;
    snapshot = data;
    renderSnapshot();
    notice("refresh-error", "");
    if (opening) {
      element("authenticate").hidden = true;
      element("dashboard").hidden = false;
      element("sign-out").hidden = false;
      element("dashboard-title").focus();
    }
  } catch {
    if (request !== controller) return;
    if (opening) {
      signOut("无法读取节点状态，请检查管理服务连接后重试。");
    } else {
      notice("refresh-error", "刷新失败，当前显示上次成功获取的数据。");
    }
  } finally {
    clearTimeout(timer);
    if (request === controller) request = null;
    element("sign-in").disabled = false;
  }
}

element("login").addEventListener("submit", (event) => {
  event.preventDefault();
  if (request) return;
  const input = element("token");
  const candidate = input.value.trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(candidate)) {
    notice("login-error", "请输入完整的监控令牌。");
    return;
  }
  token = candidate;
  input.value = "";
  element("sign-in").disabled = true;
  notice("login-error", "");
  refresh();
});
element("time-zone").textContent = timestamp.resolvedOptions().timeZone;
element("search").addEventListener("input", renderRows);
element("status-filter").addEventListener("change", renderRows);
element("open-access-guide").addEventListener("click", () => {
  clearClientToken();
  renderAccessGuide();
  accessGuide.showModal();
});
element("close-access-guide").addEventListener("click", () => accessGuide.close());
accessGuide.addEventListener("close", () => {
  if (accessGuide.open) return;
  clearClientToken();
  notice("copy-status", "");
  if (snapshot) element("open-access-guide").focus();
});
generateTokenButton.addEventListener("click", generateClientToken);
element("access-node").addEventListener("change", () => {
  notice("copy-status", "");
  renderAccessGuide();
});
for (const id of ["access-python-strategy", "access-python-node"]) {
  element(id).addEventListener("change", () => {
    notice("copy-status", "");
    renderPythonGuide();
  });
}
for (const button of document.querySelectorAll("[data-copy]")) {
  button.addEventListener("click", async () => {
    const code = element(button.dataset.copy);
    const content = code.textContent;
    try {
      await navigator.clipboard.writeText(content);
      if (accessGuide.open && code.textContent === content) {
        notice("copy-status", "已复制" + button.dataset.label + "。");
      }
    } catch {
      if (!accessGuide.open || code.textContent !== content) return;
      window.getSelection()?.selectAllChildren(code);
      notice("copy-status", "剪贴板不可用，已选中文字，可手动复制。");
    }
  });
}
element("refresh").addEventListener("click", refresh);
element("sign-out").addEventListener("click", () => signOut());
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
setInterval(() => { if (!document.hidden) refresh(); }, pollMs);
