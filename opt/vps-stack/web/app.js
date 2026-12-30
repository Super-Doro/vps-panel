"use strict";

(() => {
  const GB = 1000 ** 3;
  const GiB = 1024 ** 3;
  const $ = (id) => document.getElementById(id);
  const model = {
    csrf: "",
    state: null,
    metrics: null,
    authenticated: false,
    sessionVersion: 0,
    editingId: null,
    sharingUser: null,
    deletingUser: null,
    settingsDirty: false,
    pollTimer: null,
    rulesSyncTimer: null,
    speedtestTimer: null,
    speedtestMode: "server",
    speedtestBusy: false,
    polling: false,
    toastTimer: null,
    history: []
  };
  const dateFormatter = new Intl.DateTimeFormat("zh-CN", { timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit" });
  const timeFormatter = new Intl.DateTimeFormat("zh-CN", { timeZone: "Asia/Shanghai", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  const clientImports = {
    clashverge: ["Clash Verge", (url, title) => `clash://install-config?url=${encodeURIComponent(url)}&name=${title}`],
    singbox: ["sing-box", (url, title) => `sing-box://import-remote-profile?url=${encodeURIComponent(url)}#${title}`],
  };

  function formatBytes(value, suffix = "") {
    const bytes = Math.max(0, Number(value) || 0);
    const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    const index = bytes ? Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1) : 0;
    return `${(bytes / 1024 ** index).toLocaleString("zh-CN", { maximumFractionDigits: index ? 2 : 0 })} ${units[index]}${suffix}`;
  }

  function formatBits(value) {
    const bits = Math.max(0, Number(value) || 0);
    const units = ["b/s", "Kb/s", "Mb/s", "Gb/s", "Tb/s"];
    const index = bits ? Math.min(Math.floor(Math.log(bits) / Math.log(1000)), units.length - 1) : 0;
    return `${(bits / 1000 ** index).toLocaleString("zh-CN", { maximumFractionDigits: index ? 2 : 0 })} ${units[index]}`;
  }

  function formatMonthlyBytes(value) {
    const bytes = Math.max(0, Number(value) || 0);
    if (bytes > 0 && bytes < 10_000) return "< 0.01 MB";
    const [unit, divisor] = bytes >= GB ? ["GB", GB] : ["MB", 1_000_000];
    return `${(bytes / divisor).toLocaleString("zh-CN", { maximumFractionDigits: 2 })} ${unit}`;
  }

  function dateInput(value) {
    if (!value) return "";
    const date = new Date(typeof value === "number" ? value * 1000 : value);
    if (!Number.isFinite(date.getTime())) return "";
    const parts = Object.fromEntries(dateFormatter.formatToParts(date).map((part) => [part.type, part.value]));
    return `${parts.year}-${parts.month}-${parts.day}`;
  }

  function displayDate(value) {
    return dateInput(value) || "未设置";
  }

  function toast(message, error = false) {
    window.clearTimeout(model.toastTimer);
    $("toast").textContent = message;
    $("toast").classList.toggle("error", error);
    $("toast").hidden = false;
    model.toastTimer = window.setTimeout(() => { $("toast").hidden = true; }, 4500);
  }

  function showLogin(message = "") {
    const wasAuthenticated = model.authenticated;
    model.sessionVersion += 1;
    model.authenticated = false;
    model.csrf = "";
    model.state = null;
    model.metrics = null;
    model.history = [];
    model.settingsDirty = false;
    window.clearTimeout(model.pollTimer);
    window.clearTimeout(model.rulesSyncTimer);
    window.clearTimeout(model.speedtestTimer);
    model.speedtestBusy = false;
    $("speedtest-run").disabled = false;
    $("user-dialog").close();
    $("share-dialog").close();
    $("delete-dialog").close();
    $("boot").hidden = true;
    $("dashboard").hidden = true;
    $("login-view").hidden = false;
    $("login-error").textContent = message;
    if (wasAuthenticated) $("password").focus();
  }

  async function request(path, method = "GET", body) {
    const sessionVersion = model.sessionVersion;
    const headers = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (method !== "GET" && path !== "/api/login") headers["X-CSRF-Token"] = model.csrf;
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 12000);
    let response;
    try {
      response = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin", cache: "no-store", signal: controller.signal });
    } catch (error) {
      if (error.name === "AbortError") throw new Error("服务器响应超时，请稍后重试。");
      throw new Error("无法连接服务器，请检查网络后重试。");
    } finally {
      window.clearTimeout(timeout);
    }
    const data = await response.json().catch(() => ({}));
    if (response.status === 401 && path !== "/api/login") {
      if (sessionVersion === model.sessionVersion) showLogin("登录已失效，请重新登录。");
      throw new Error("登录已失效，请重新登录。");
    }
    if (!response.ok) throw new Error(typeof data.error === "string" ? data.error : `请求失败（${response.status}）`);
    return data;
  }

  async function withBusy(button, action) {
    if (button.disabled) return;
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    try { await action(); } finally {
      button.disabled = false;
      button.removeAttribute("aria-busy");
    }
  }

  function setMeter(id, percent, available = true) {
    const meter = $(id);
    const value = Math.max(0, Math.min(100, Number(percent) || 0));
    meter.firstElementChild.style.width = `${value}%`;
    meter.classList.toggle("warn", value >= 75 && value < 90);
    meter.classList.toggle("danger", value >= 90);
    if (available) {
      meter.setAttribute("aria-valuenow", String(Math.round(value)));
      meter.removeAttribute("aria-valuetext");
    } else {
      meter.removeAttribute("aria-valuenow");
      meter.setAttribute("aria-valuetext", "未限制");
    }
  }

  function resourceMetric(name, used, total) {
    const percent = total > 0 ? Math.min(100, used / total * 100) : 0;
    $(`${name}-value`).textContent = total > 0 ? `${percent.toFixed(1)}%` : "未启用";
    $(`${name}-detail`).textContent = total > 0 ? `${formatBytes(used)} / ${formatBytes(total)}` : (name === "swap" ? "当前未分配交换空间" : "暂无数据");
  }

  function renderMonthly() {
    if (!model.state) return;
    const allowance = Number(model.state.settings.monthly_bytes) || 0;
    $("month-allowance").textContent = allowance > 0 ? formatMonthlyBytes(allowance) : "未限制";
    if (!model.metrics) return;
    const metrics = model.metrics;
    const used = Number(metrics.month_tx) || 0;
    $("month-used").textContent = formatMonthlyBytes(used);
    $("month-split").textContent = `${formatMonthlyBytes(metrics.month_rx)} / ${formatMonthlyBytes(metrics.month_tx)}`;
    $("month-remaining").textContent = allowance > 0 ? formatMonthlyBytes(metrics.remaining_bytes) : "未限制";
    $("month-period").textContent = metrics.month_period_start ? `${displayDate(metrics.month_period_start)} 起` : "本结算周期";
    setMeter("allowance-bar", allowance > 0 ? used / allowance * 100 : 0, allowance > 0);
  }

  function renderMetrics(metrics) {
    model.metrics = metrics;
    const cpu = Math.max(0, Math.min(100, Number(metrics.cpu_percent) || 0));
    $("cpu-value").textContent = `${cpu.toFixed(1)}%`;
    resourceMetric("memory", metrics.memory_used, metrics.memory_total);
    resourceMetric("disk", metrics.disk_used, metrics.disk_total);
    resourceMetric("swap", metrics.swap_used, metrics.swap_total);
    $("rx-rate").textContent = formatBits(metrics.rx_bps);
    $("tx-rate").textContent = formatBits(metrics.tx_bps);
    $("rx-total").textContent = formatBytes(metrics.rx_bytes);
    $("tx-total").textContent = formatBytes(metrics.tx_bytes);
    $("connection-text").textContent = "实时连接";
    $("connection-dot").className = "status-dot online";
    $("updated-at").textContent = `${timeFormatter.format(new Date())} 更新`;
    $("metrics-error").hidden = true;
    model.history.push({ rx: Math.max(0, Number(metrics.rx_bps) || 0), tx: Math.max(0, Number(metrics.tx_bps) || 0) });
    if (model.history.length > 50) model.history.shift();
    drawChart();
    renderMonthly();
    renderServerExpiry(model.state.settings.expires_on);
  }

  function drawChart() {
    const canvas = $("network-chart");
    const bounds = canvas.getBoundingClientRect();
    if (!bounds.width || !bounds.height) return;
    const ratio = window.devicePixelRatio || 1;
    canvas.width = Math.round(bounds.width * ratio);
    canvas.height = Math.round(bounds.height * ratio);
    const context = canvas.getContext("2d");
    if (!context) return;
    context.scale(ratio, ratio);
    const width = bounds.width;
    const height = bounds.height;
    const theme = getComputedStyle(document.documentElement);
    const themeColor = (name, fallback) => theme.getPropertyValue(name).trim() || fallback;
    context.strokeStyle = themeColor("--chart-grid", "#e8ebf0");
    context.lineWidth = 1;
    context.beginPath();
    context.moveTo(0, height - 5);
    context.lineTo(width, height - 5);
    context.stroke();
    const ceiling = Math.max(1024, ...model.history.flatMap((point) => [point.rx, point.tx])) * 1.15;
    [["rx", themeColor("--chart-rx", "#14b8a6")], ["tx", themeColor("--chart-tx", "#6366f1")]].forEach(([key, color]) => {
      context.strokeStyle = color;
      context.lineWidth = 1.8;
      context.lineJoin = "round";
      context.beginPath();
      model.history.forEach((point, index) => {
        const x = width * index / 49;
        const y = height - 5 - point[key] / ceiling * (height - 12);
        if (index === 0) context.moveTo(x, y);
        else context.lineTo(x, y);
      });
      context.stroke();
    });
  }

  function scheduleMetrics(delay = 2500) {
    window.clearTimeout(model.pollTimer);
    if (model.authenticated && !document.hidden) model.pollTimer = window.setTimeout(pollMetrics, delay);
  }

  async function pollMetrics() {
    if (!model.authenticated || model.polling || document.hidden) return;
    const sessionVersion = model.sessionVersion;
    model.polling = true;
    try {
      const metrics = await request("/api/metrics");
      if (model.authenticated && sessionVersion === model.sessionVersion) renderMetrics(metrics);
    } catch (error) {
      if (model.authenticated && sessionVersion === model.sessionVersion) {
        $("connection-text").textContent = "连接中断，重试中";
        $("connection-dot").className = "status-dot offline";
        $("metrics-error").textContent = `${error.message} 显示上次采样数据。`;
        $("metrics-error").hidden = false;
      }
    } finally {
      model.polling = false;
      scheduleMetrics();
    }
  }

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function tableButton(text, label, action, className = "") {
    const button = element("button", `table-button ${className}`, text);
    button.type = "button";
    button.setAttribute("aria-label", label);
    button.addEventListener("click", () => action(button));
    return button;
  }

  function userPayload(user) {
    return { name: user.name, speed_mbps: Number(user.speed_mbps), quota_gib: Number(user.quota_bytes) / GiB, expires_on: dateInput(user.expires_at), enabled: Boolean(user.enabled), rule_mode: user.rule_mode };
  }

  function renderUsers() {
    const users = model.state.users || [];
    $("user-count").textContent = String(users.length);
    $("empty-users").hidden = users.length !== 0;
    $("users-body").replaceChildren();
    users.forEach((user) => {
      const row = element("tr");
      const nameCell = element("td");
      nameCell.append(element("span", "user-name", user.name));
      let status = user.enabled ? "已启用" : "已停用";
      let statusClass = user.enabled ? "" : "disabled";
      const usage = (Number(user.upload) || 0) + (Number(user.download) || 0);
      if (user.enabled && user.expires_at && Number(user.expires_at) * 1000 <= Date.now()) { status = "已到期"; statusClass = "expired"; }
      else if (user.enabled && user.quota_bytes > 0 && usage >= user.quota_bytes) { status = "流量已用尽"; statusClass = "exhausted"; }
      nameCell.append(element("span", `user-status ${statusClass}`, status));
      row.append(nameCell);
      const urlsCell = element("td");
      const share = tableButton("分享订阅", `分享 ${user.name}`, () => openShare(user), "share-button");
      share.setAttribute("aria-haspopup", "dialog");
      share.disabled = !user.urls?.links;
      urlsCell.append(share);
      row.append(urlsCell);
      row.append(element("td", "", user.speed_mbps > 0 ? `${user.speed_mbps} Mbps` : "未限制"));
      const quotaCell = element("td");
      quotaCell.append(element("span", "", formatBytes(usage)));
      quotaCell.append(element("span", "cell-detail", user.quota_bytes > 0 ? `共 ${formatBytes(user.quota_bytes)}` : "额度未限制"));
      if (user.quota_bytes > 0) {
        const percent = Math.min(100, usage / user.quota_bytes * 100);
        const meter = element("div", `meter quota-meter${percent >= 90 ? " danger" : ""}`);
        meter.setAttribute("aria-hidden", "true");
        const fill = element("span");
        fill.style.width = `${percent}%`;
        meter.append(fill);
        quotaCell.append(meter);
      }
      row.append(quotaCell);
      row.append(element("td", "", user.expires_at ? displayDate(user.expires_at) : "长期有效"));
      row.append(element("td", "", user.rule_mode === "blacklist" ? "黑名单" : "白名单"));
      const actionCell = element("td");
      const actions = element("div", "action-group");
      actions.append(tableButton("编辑", `编辑 ${user.name}`, () => openUser(user)));
      const toggle = tableButton(user.enabled ? "停用" : "启用", `${user.enabled ? "停用" : "启用"} ${user.name}`, (button) => withBusy(button, async () => {
        try {
          await request(`/api/users/${encodeURIComponent(user.id)}`, "PATCH", { ...userPayload(user), enabled: !user.enabled });
          await refreshState();
          toast(user.enabled ? "订阅已停用" : "订阅已启用");
        } catch (error) { toast(error.message, true); }
      }), user.enabled ? "toggle" : "toggle off");
      actions.append(toggle);
      actions.append(tableButton("换令牌", `更换 ${user.name} 的下载令牌`, (button) => rotateUser(user, button), "rotate"));
      actions.append(tableButton("删除", `删除 ${user.name}`, () => openDelete(user), "remove"));
      actionCell.append(actions);
      row.append(actionCell);
      $("users-body").append(row);
    });
  }

  function renderServerExpiry(expiresOn) {
    const expiry = $("server-expiry");
    expiry.className = "expiry-badge";
    expiry.title = expiresOn ? "按北京时间统计今天与到期日之间的完整自然日" : "";
    if (!expiresOn) { expiry.textContent = "未设置到期日"; return; }

    const today = dateInput(new Date());
    const calendarDays = (Date.parse(`${expiresOn}T00:00:00Z`) - Date.parse(`${today}T00:00:00Z`)) / 86400000;
    if (calendarDays < 0) expiry.textContent = "服务器已到期";
    else if (calendarDays === 0) expiry.textContent = "今日到期";
    else if (calendarDays === 1) expiry.textContent = "明日到期";
    else expiry.textContent = `剩余 ${calendarDays - 1} 天`;
    expiry.classList.toggle("warn", calendarDays >= 0 && calendarDays <= 15);
    expiry.classList.toggle("expired", calendarDays < 0);
  }

  function renderState() {
    const settings = model.state.settings;
    if (!model.settingsDirty) {
      $("monthly-gb").value = String(Number(settings.monthly_bytes) / GB || 0);
      $("billing-day").value = String(settings.billing_day || 1);
      $("server-expires").value = settings.expires_on || "";
    }
    renderServerExpiry(settings.expires_on);
    const rules = model.state.rules || {};
    $("rules-commit").textContent = rules.commit ? String(rules.commit).slice(0, 12) : "暂无版本信息";
    $("rules-commit").title = rules.commit || "";
    $("rules-updated").textContent = rules.updated_at ? displayDate(rules.updated_at) : "暂无更新记录";
    const source = safeUrl(rules.url);
    $("rules-source").hidden = !source;
    if (source) $("rules-source").href = source;
    const refreshButton = $("rules-refresh");
    refreshButton.disabled = !!rules.syncing;
    refreshButton.textContent = rules.syncing ? "更新中…" : "手动更新";
    const status = $("rules-status");
    if (rules.sync_error) {
      status.textContent = `更新失败：${rules.sync_error}`;
      status.classList.add("error");
      status.hidden = false;
    } else if (rules.syncing) {
      status.textContent = "正在从上游同步规则，请稍候…";
      status.classList.remove("error");
      status.hidden = false;
    } else {
      status.hidden = true;
      status.classList.remove("error");
    }
    renderUsers();
    renderMonthly();
  }

  async function refreshState() {
    const sessionVersion = model.sessionVersion;
    const state = await request("/api/state");
    if (sessionVersion !== model.sessionVersion) return;
    model.state = state;
    model.csrf = state.csrf;
    model.authenticated = true;
    $("boot").hidden = true;
    $("login-view").hidden = true;
    $("dashboard").hidden = false;
    renderState();
  }

  function openUser(user = null) {
    model.editingId = user ? user.id : null;
    $("user-form").reset();
    $("user-error").textContent = "";
    $("user-dialog-title").textContent = user ? "编辑订阅" : "创建订阅";
    $("save-user").textContent = user ? "保存更改" : "创建订阅";
    const values = user ? userPayload(user) : { name: "", speed_mbps: 100, quota_gib: 100, expires_on: "", enabled: true, rule_mode: "whitelist" };
    $("user-name").value = values.name;
    $("user-speed").value = values.speed_mbps;
    $("user-quota").value = values.quota_gib;
    $("user-expires").value = values.expires_on;
    $("user-enabled").checked = values.enabled;
    $("user-rule-mode").value = values.rule_mode;
    $("user-dialog").showModal();
    $("user-name").focus();
  }

  function safeUrl(value) {
    if (!value) return "";
    try {
      const url = new URL(value, window.location.origin);
      return ["http:", "https:"].includes(url.protocol) ? url.href : "";
    } catch { return ""; }
  }

  function openDelete(user) {
    model.deletingUser = user;
    $("delete-name").textContent = user.name;
    $("delete-dialog").showModal();
    $("cancel-delete").focus();
  }

  function openShare(user) {
    model.sharingUser = user;
    $("share-title").textContent = `分享订阅 · ${user.name}`;
    $("share-format").value = "links";
    renderShare();
    $("share-dialog").showModal();
  }

  function renderShare() {
    const user = model.sharingUser;
    if (!user) return;
    const format = $("share-format").value;
    const shadowrocket = format === "shadowrocket";
    const url = safeUrl(user.urls?.[shadowrocket ? "links" : format]);
    const qr = $("share-qr");
    const qrState = $("share-qr-state");
    let app = "";
    let importUrl = "";
    if (shadowrocket || format === "links") {
      app = "Shadowrocket";
      if (user.shadowrocket_url?.startsWith("shadowrocket://add/sub://")) importUrl = user.shadowrocket_url;
    } else if (url && clientImports[format]) {
      const [client, buildLink] = clientImports[format];
      app = client;
      importUrl = buildLink(url, encodeURIComponent(user.name));
    }
    $("share-url").value = url;
    $("share-help").textContent = shadowrocket
      ? "在 Shadowrocket 首页扫描 HTTPS 二维码，或粘贴订阅地址。"
      : "可用客户端扫码，或复制地址后在客户端添加 URL 订阅。";
    $("copy-share").disabled = !url;
    $("share-status").textContent = "";
    const launch = $("open-share-client");
    launch.hidden = !importUrl;
    if (importUrl) {
      launch.textContent = `在 ${app} 中打开`;
      launch.href = importUrl;
    } else launch.removeAttribute("href");
    qr.hidden = true;
    qrState.textContent = url ? "正在生成二维码…" : "订阅地址无效。";
    qrState.hidden = false;
    if (!url) { qr.removeAttribute("src"); return; }
    qr.src = `/api/qr${new URL(url).pathname}`;
  }

  async function copyShare() {
    const input = $("share-url");
    const url = input.value;
    if (!url) return;
    let message;
    try {
      await navigator.clipboard.writeText(url);
      message = "订阅地址已复制。";
    } catch {
      message = "请复制已选中的订阅地址。";
      if ($("share-dialog").open && input.value === url) { input.focus(); input.select(); }
    }
    if ($("share-dialog").open && input.value === url) $("share-status").textContent = message;
  }

  async function rotateUser(user, button) {
    if (!window.confirm(`更换「${user.name}」的下载令牌？\n当前订阅地址将立即失效，请将新地址重新导入客户端。`)) return;
    await withBusy(button, async () => {
      try {
        await request(`/api/users/${encodeURIComponent(user.id)}/rotate`, "POST", {});
        await refreshState();
        toast("下载令牌已更换，请复制新订阅地址");
      } catch (error) { toast(error.message, true); }
    });
  }

  $("login-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const button = event.submitter || $("login-form").querySelector("button[type=submit]");
    withBusy(button, async () => {
      $("login-error").textContent = "";
      try {
        await request("/api/login", "POST", { username: $("username").value.trim(), password: $("password").value });
        await refreshState();
        $("password").value = "";
        scheduleMetrics(0);
        setSpeedtestMode(model.speedtestMode);
      } catch (error) { $("login-error").textContent = error.message; }
    });
  });

  $("logout").addEventListener("click", () => withBusy($("logout"), async () => {
    try { await request("/api/logout", "POST", {}); showLogin(); }
    catch (error) { toast(error.message, true); }
  }));

  $("rules-refresh").addEventListener("click", async () => {
    const button = $("rules-refresh");
    if (button.disabled) return;
    button.disabled = true;
    try {
      await request("/api/rules/refresh", "POST", {});
      window.clearTimeout(model.rulesSyncTimer);
      const poll = async () => {
        if (!model.authenticated) return;
        try {
          await refreshState();
          const rules = model.state?.rules || {};
          if (rules.syncing) {
            model.rulesSyncTimer = window.setTimeout(poll, 1500);
            return;
          }
          if (rules.sync_error) toast(`规则更新失败：${rules.sync_error}`, true);
          else toast("规则同步完成");
        } catch (error) {
          toast(error.message, true);
          button.disabled = false;
        }
      };
      model.rulesSyncTimer = window.setTimeout(poll, 800);
    } catch (error) {
      toast(error.message, true);
      button.disabled = false;
    }
  });

  function speedtestSet(latency, down, up) {
    $("speedtest-latency").textContent = latency == null ? "—" : latency;
    $("speedtest-down").textContent = down == null ? "—" : down;
    $("speedtest-up").textContent = up == null ? "—" : up;
  }

  function speedtestStatus(text, error = false) {
    const el = $("speedtest-status");
    el.textContent = text;
    el.classList.toggle("error", error);
  }

  function speedtestFinish() {
    model.speedtestBusy = false;
    $("speedtest-run").disabled = false;
  }

  async function loadServerSpeedtest() {
    try {
      const data = await request("/api/speedtest");
      if (data.running) { pollServerSpeedtest(); return; }
      if (data.finished_at) {
        speedtestSet(data.latency_ms, data.down_mbps, data.up_mbps);
        speedtestStatus(data.error ? `上次测速失败：${data.error}` : "上次服务器测速结果", Boolean(data.error));
      }
    } catch (error) { /* 首次无结果时忽略 */ }
  }

  function pollServerSpeedtest() {
    window.clearTimeout(model.speedtestTimer);
    model.speedtestBusy = true;
    $("speedtest-run").disabled = true;
    const tick = async () => {
      if (!model.authenticated) { speedtestFinish(); return; }
      try {
        const data = await request("/api/speedtest");
        speedtestSet(data.latency_ms, data.down_mbps, data.up_mbps);
        if (data.running) {
          speedtestStatus(data.phase === "download" ? "正在测下载…" : data.phase === "upload" ? "正在测上传…" : "正在测延迟…");
          model.speedtestTimer = window.setTimeout(tick, 1000);
          return;
        }
        speedtestFinish();
        speedtestStatus(data.error ? `测速失败：${data.error}` : "服务器测速完成", Boolean(data.error));
      } catch (error) {
        speedtestFinish();
        speedtestStatus(error.message, true);
      }
    };
    model.speedtestTimer = window.setTimeout(tick, 600);
  }

  async function runServerSpeedtest() {
    model.speedtestBusy = true;
    $("speedtest-run").disabled = true;
    speedtestSet(null, null, null);
    speedtestStatus("正在测延迟…");
    try {
      await request("/api/speedtest", "POST", {});
      pollServerSpeedtest();
    } catch (error) {
      speedtestFinish();
      speedtestStatus(error.message, true);
    }
  }

  async function runClientSpeedtest() {
    model.speedtestBusy = true;
    $("speedtest-run").disabled = true;
    speedtestSet(null, null, null);
    try {
      speedtestStatus("正在测延迟…");
      const samples = [];
      for (let i = 0; i < 6; i++) {
        const start = performance.now();
        await fetch("/api/speedtest/ping", { credentials: "same-origin", cache: "no-store" });
        samples.push(performance.now() - start);
      }
      samples.sort((a, b) => a - b);
      const latency = Math.round(samples[Math.floor(samples.length / 2)]);
      speedtestSet(latency, null, null);

      speedtestStatus("正在测下载…");
      const downBytes = 10_000_000;
      let start = performance.now();
      const response = await fetch(`/api/speedtest/down?bytes=${downBytes}`, { credentials: "same-origin", cache: "no-store" });
      const buffer = await response.arrayBuffer();
      let elapsed = (performance.now() - start) / 1000;
      const down = elapsed > 0 ? buffer.byteLength * 8 / 1e6 / elapsed : 0;
      speedtestSet(latency, down.toFixed(2), null);

      speedtestStatus("正在测上传…");
      const upBytes = 5_000_000;
      start = performance.now();
      await fetch("/api/speedtest/up", {
        method: "POST", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/octet-stream" }, body: new Uint8Array(upBytes),
      });
      elapsed = (performance.now() - start) / 1000;
      const up = elapsed > 0 ? upBytes * 8 / 1e6 / elapsed : 0;
      speedtestSet(latency, down.toFixed(2), up.toFixed(2));
      speedtestStatus("本机测速完成");
    } catch (error) {
      speedtestStatus("测速失败，请检查网络后重试。", true);
    } finally {
      speedtestFinish();
    }
  }

  function setSpeedtestMode(mode) {
    if (model.speedtestBusy) return;
    model.speedtestMode = mode;
    $("speedtest-mode-server").classList.toggle("active", mode === "server");
    $("speedtest-mode-client").classList.toggle("active", mode === "client");
    $("speedtest-mode-server").setAttribute("aria-pressed", String(mode === "server"));
    $("speedtest-mode-client").setAttribute("aria-pressed", String(mode === "client"));
    speedtestSet(null, null, null);
    speedtestStatus(mode === "server" ? "测服务器出口网速（Cloudflare 测速点）" : "测本机到服务器的网速");
    if (mode === "server") loadServerSpeedtest();
  }

  $("speedtest-mode-server").addEventListener("click", () => setSpeedtestMode("server"));
  $("speedtest-mode-client").addEventListener("click", () => setSpeedtestMode("client"));
  $("speedtest-run").addEventListener("click", () => {
    if (model.speedtestBusy) return;
    if (model.speedtestMode === "server") runServerSpeedtest();
    else runClientSpeedtest();
  });

  $("add-user").addEventListener("click", () => openUser());
  $("empty-add-user").addEventListener("click", () => openUser());
  $("close-dialog").addEventListener("click", () => $("user-dialog").close());
  $("cancel-dialog").addEventListener("click", () => $("user-dialog").close());
  $("close-share").addEventListener("click", () => $("share-dialog").close());
  $("share-format").addEventListener("change", renderShare);
  $("copy-share").addEventListener("click", copyShare);
  $("share-qr").addEventListener("load", () => {
    if (!model.sharingUser) return;
    $("share-qr").hidden = false;
    $("share-qr-state").hidden = true;
  });
  $("share-qr").addEventListener("error", () => {
    if (model.sharingUser) $("share-qr-state").textContent = "二维码加载失败，可以复制下方地址。";
  });
  $("share-dialog").addEventListener("close", () => {
    if ($("share-dialog").open) return;
    model.sharingUser = null;
    $("share-url").value = "";
    $("share-qr").removeAttribute("src");
    $("open-share-client").removeAttribute("href");
  });
  $("user-dialog").addEventListener("cancel", (event) => {
    if ($("save-user").disabled) event.preventDefault();
  });
  $("close-delete").addEventListener("click", () => $("delete-dialog").close());
  $("cancel-delete").addEventListener("click", () => $("delete-dialog").close());
  $("delete-dialog").addEventListener("close", () => { model.deletingUser = null; });
  $("delete-dialog").addEventListener("cancel", (event) => {
    if ($("confirm-delete").disabled) event.preventDefault();
  });
  $("confirm-delete").addEventListener("click", () => {
    const user = model.deletingUser;
    if (!user) return;
    withBusy($("confirm-delete"), async () => {
      try {
        await request(`/api/users/${encodeURIComponent(user.id)}`, "DELETE");
        $("delete-dialog").close();
        await refreshState();
        toast("订阅已删除");
      } catch (error) { toast(error.message, true); }
    });
  });

  $("user-form").addEventListener("submit", (event) => {
    event.preventDefault();
    withBusy($("save-user"), async () => {
      $("user-error").textContent = "";
      const payload = { name: $("user-name").value.trim(), speed_mbps: Number($("user-speed").value), quota_gib: Number($("user-quota").value), expires_on: $("user-expires").value, enabled: $("user-enabled").checked, rule_mode: $("user-rule-mode").value };
      if (!payload.name) { $("user-error").textContent = "请输入订阅名称。"; $("user-name").focus(); return; }
      const editing = model.editingId !== null;
      try {
        await request(editing ? `/api/users/${encodeURIComponent(model.editingId)}` : "/api/users", editing ? "PATCH" : "POST", payload);
        $("user-dialog").close();
        await refreshState();
        toast(editing ? "订阅已更新" : "订阅已创建");
      } catch (error) {
        if ($("user-dialog").open) $("user-error").textContent = error.message;
        else toast(error.message, true);
      }
    });
  });

  $("settings-form").addEventListener("input", () => { model.settingsDirty = true; });
  $("settings-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const button = event.submitter || $("settings-form").querySelector("button[type=submit]");
    withBusy(button, async () => {
      $("settings-error").textContent = "";
      try {
        await request("/api/settings", "POST", { monthly_gb: Number($("monthly-gb").value), billing_day: Number($("billing-day").value), expires_on: $("server-expires").value });
        model.settingsDirty = false;
        await refreshState();
        toast("服务器设置已保存");
        scheduleMetrics(0);
      } catch (error) { $("settings-error").textContent = error.message; }
    });
  });

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) window.clearTimeout(model.pollTimer);
    else scheduleMetrics(0);
  });
  if (typeof ResizeObserver !== "undefined") new ResizeObserver(drawChart).observe($("network-chart").parentElement);
  else window.addEventListener("resize", drawChart);

  refreshState().then(() => { scheduleMetrics(0); setSpeedtestMode("server"); }).catch((error) => {
    showLogin(error.message === "登录已失效，请重新登录。" ? "" : error.message);
  });
})();
