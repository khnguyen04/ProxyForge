"""
File: proxy_tool/proxy_list_page.py
Ngày cập nhật: 2026-12-03
Chức năng: Giao diện trang /danh-sach: nhập mật khẩu -> 3 tab:
  - "Danh sách proxy": danh sách + tình trạng sử dụng + cột Fallback IPv4; copy tất cả / copy dòng đã chọn;
    bật / tắt fallback IPv4 cho các dòng đã chọn.
  - "Sức khỏe mạng": độ trễ (từ lượt kiểm tra 5 phút, so với khoảng trước đó, biểu đồ theo giờ) và tốc độ đường mạng
    (đo khi bấm nút -> POST /danh-sach/do-toc-do, so với lần đo trước). 100 proxy dùng chung 1 đường mạng nên chỉ số chung.
  - "Blacklist fallback IPv4": bảng tên miền thêm dòng được; gõ abc.com thì cột bên cạnh tự hiện *.abc.com.
  Lưu (fallback hoặc blacklist) -> POST /danh-sach/cap-nhat -> máy chủ lưu vào state rồi chạy lại 3proxy (giữ IPv6).
  Trang không chứa dữ liệu hay mật khẩu; dữ liệu chỉ được tải (POST) sau khi máy chủ kiểm tra đúng mật khẩu.
  Mật khẩu giữ trong bộ nhớ trang để gửi kèm khi lưu; rời trang -> xóa danh sách + mật khẩu, mở lại phải nhập lại.
  Trang KHÔNG tự làm mới (giữ các dòng đang chọn).
Các hàm / hằng chính:
  - LIST_PATH, LIST_DATA_PATH, LIST_UPDATE_PATH, LIST_SPEED_PATH: đường dẫn trang, lấy dữ liệu,
    cập nhật fallback / blacklist, đo tốc độ
  - render_list_html(page_style): dựng trang
  - Nút "⟳ Làm mới" cạnh tiêu đề (hiện sau khi đăng nhập): tải lại mọi tab bằng mật khẩu đang giữ, không phải nhập lại.
  - JavaScript: showTab, showLogin, applyData, refreshAll, renderList, updateSelection, copyLines, sendUpdate, setFallback,
    cleanInput / isValidDomain (giống normalize_domain phía Python), addRow, refreshBlacklist, loadBlacklist,
    renderHealth, latencyVerdict / speedVerdict, renderHourChart, runSpeedTest
  - Dữ liệu "health" trang cần (máy chủ trả kèm trong dữ liệu danh sách):
      latency: {recent, before: {label, avg_ms, spread_ms, checks, failed} | null,
                hours: [{label, avg_ms | null, spread_ms, checks, failed}] (cũ -> mới)}
      speed:   {can_run, cost_mb, running, tests: [{at, at_text, down_mbps, up_mbps, port, error}] (mới -> cũ)}
"""
from __future__ import annotations

LIST_PATH = "/danh-sach"
LIST_DATA_PATH = "/danh-sach/du-lieu"
LIST_UPDATE_PATH = "/danh-sach/cap-nhat"
LIST_SPEED_PATH = "/danh-sach/do-toc-do"

# Chuỗi thô (r"") để giữ nguyên dấu \ trong JavaScript
_PAGE = r"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Danh sách proxy</title>
<style>
__PAGE_STYLE__
  [hidden], .offTab { display: none !important; }
  td { vertical-align: middle; }
  .mono { font-family: Consolas, monospace; }
  .muted { color: #6b7280; }
  .bad { color: #b91c1c; font-weight: 600; }
  .ok, .using { color: #15803d; font-weight: 600; }
  .idle, .warn { color: #b45309; }
  button { font: inherit; font-size: 15px; padding: 8px 14px; border: 1px solid #1d4ed8; border-radius: 6px; background: #1d4ed8; color: #fff; cursor: pointer; }
  button.secondary { background: #fff; color: #1d4ed8; }
  button.icon { padding: 4px 10px; font-size: 14px; background: #fff; color: #b91c1c; border-color: #fca5a5; }
  button:disabled { border-color: #d1d5db; background: #f3f4f6; color: #6b7280; cursor: default; }
  button:focus-visible, input:focus-visible, a:focus-visible { outline: 3px solid #93c5fd; outline-offset: 1px; }
  input[type=password], input.domain { font: inherit; padding: 6px 8px; border: 1px solid #9ca3af; border-radius: 6px; box-sizing: border-box; }
  input[type=password] { width: 240px; max-width: 100%; padding: 8px 10px; }
  input.domain { width: 260px; font-family: Consolas, monospace; }
  input.domain.invalid { border-color: #b91c1c; background: #fef2f2; }
  .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .toolbar { position: sticky; top: 0; padding: 10px 0; background: #f9fafb; z-index: 1; }
  .sep { width: 1px; height: 28px; background: #d1d5db; margin: 0 4px; }
  #listTable tbody tr { cursor: pointer; user-select: none; }
  #listTable tbody tr.selected { background: #dbeafe; }
  #blTable tr.changed td:first-child { box-shadow: inset 4px 0 0 #2563eb; }
  #manualText { width: 100%; max-width: 640px; height: 160px; box-sizing: border-box; }
  .tabs { display: flex; flex-wrap: wrap; gap: 4px; border-bottom: 2px solid #d1d5db; margin: 8px 0 4px; }
  .tabs button { border-radius: 6px 6px 0 0; border: 1px solid #d1d5db; border-bottom: none; background: #f3f4f6; color: #374151; margin-bottom: -2px; }
  .tabs button[aria-selected=true] { background: #fff; color: #1d4ed8; font-weight: 600; border-color: #1d4ed8; border-bottom: 2px solid #fff; }
  .pill { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 13px; font-weight: 600; }
  .pill.on { background: #dcfce7; color: #15803d; }
  .pill.off { background: #f3f4f6; color: #6b7280; }
  .note { max-width: 780px; }
  .titleRow { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }
  .titleRow h1 { margin-right: 4px; }
  .tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 12px; max-width: 920px; margin: 12px 0; }
  .tile, .chartBox { box-sizing: border-box; }
  .tile { background: #fff; border: 1px solid #d1d5db; border-radius: 8px; padding: 12px 16px; }
  .tile h2, .chartBox h2 { font-size: 16px; margin: 0 0 4px; color: #374151; }
  .big { font-size: 30px; font-weight: 700; color: #111827; margin: 4px 0 2px; font-variant-numeric: tabular-nums; }
  .compare { margin: 8px 0 0; padding-top: 8px; border-top: 1px dashed #e5e7eb; }
  .verdict { display: inline-block; margin-top: 6px; padding: 2px 10px; border-radius: 999px; font-size: 14px; font-weight: 600; }
  .verdict.better { background: #dcfce7; color: #15803d; }
  .verdict.worse { background: #fef3c7; color: #92400e; }
  .verdict.same { background: #f3f4f6; color: #374151; }
  .chartBox { max-width: 920px; background: #fff; border: 1px solid #d1d5db; border-radius: 8px; padding: 12px 16px; margin: 12px 0; }
  .chart { position: relative; display: flex; align-items: flex-end; gap: 2px; height: 140px; margin-top: 18px;
           border-bottom: 1px solid #9ca3af; }
  .chart .grid { position: absolute; left: 0; right: 0; border-top: 1px dashed #e5e7eb; pointer-events: none; }
  .chart .grid span { position: absolute; top: -16px; left: 0; font-size: 12px; color: #6b7280; }
  .bar { position: relative; flex: 1; height: 100%; display: flex; align-items: flex-end; cursor: default; }
  .bar i { display: block; width: 100%; min-height: 2px; background: #60a5fa; border-radius: 4px 4px 0 0; }
  .bar:hover i, .bar:focus i { background: #1d4ed8; }
  .bar.nodata i { background: transparent; border-bottom: 2px dotted #d1d5db; border-radius: 0; }
  .axis { display: flex; gap: 2px; font-size: 12px; color: #6b7280; margin-top: 4px; }
  .axis span { flex: 1; text-align: center; white-space: nowrap; overflow: visible; }
  #chartTip { position: absolute; z-index: 2; pointer-events: none; background: #111827; color: #fff; font-size: 13px;
              padding: 6px 10px; border-radius: 6px; white-space: nowrap; transform: translate(-50%, -100%); }
  .tableToggle { margin-top: 8px; }
</style>
</head>
<body>
<p><a href="/">&larr; Về trang trạng thái</a></p>
<div class="titleRow">
  <h1>Danh sách proxy (SOCKS5)</h1>
  <button id="refreshAll" type="button" class="secondary" title="Tải lại danh sách, tình trạng, sức khỏe mạng (không cần nhập lại mật khẩu)" hidden>⟳ Làm mới</button>
  <span id="refreshMessage" class="muted" role="status"></span>
</div>

<section id="viewLogin">
  <form id="loginForm">
    <p><label for="password">Nhập mật khẩu để xem danh sách:</label></p>
    <div class="row">
      <input id="password" type="password" autocomplete="off" maxlength="200" required autofocus>
      <button id="loginButton" type="submit">Xem</button>
    </div>
    <p id="loginError" class="bad" role="alert"></p>
  </form>
</section>

<section id="viewMain" hidden>
  <div class="tabs" role="tablist">
    <button id="tabList" type="button" role="tab" aria-selected="true" aria-controls="paneList">Danh sách proxy</button>
    <button id="tabHealth" type="button" role="tab" aria-selected="false" aria-controls="paneHealth">Sức khỏe mạng</button>
    <button id="tabBlack" type="button" role="tab" aria-selected="false" aria-controls="paneBlack">Blacklist fallback IPv4</button>
  </div>

  <section id="paneList" role="tabpanel">
    <div class="toolbar">
      <div class="row">
        <button id="copyAll" type="button">Copy tất cả</button>
        <button id="copySelected" type="button" class="secondary" disabled>Copy đã chọn (0)</button>
        <span class="sep editOnly"></span>
        <button id="fbOn" type="button" class="secondary editOnly" disabled>Bật fallback (0)</button>
        <button id="fbOff" type="button" class="secondary editOnly" disabled>Tắt fallback (0)</button>
        <span id="listMessage" role="status"></span>
      </div>
    </div>
    <div id="manualCopy" hidden>
      <p class="bad">Trình duyệt không cho copy tự động. Bấm vào ô dưới rồi nhấn Ctrl+C:</p>
      <textarea id="manualText" class="mono" readonly></textarea>
    </div>
    <p id="emptyMessage" hidden>Chưa có proxy nào (proxy đang tắt hoặc đang được tạo lại).</p>
    <p id="selectHint" class="muted">Bấm vào dòng để chọn. Giữ Shift rồi bấm dòng khác để chọn cả đoạn.
      <b>Fallback IPv4 bật</b>: trang không có IPv6 sẽ đi bằng IPv4 chung của văn phòng (trừ tên miền trong blacklist).
      <b>Tắt</b>: chỉ đi IPv6, trang không có IPv6 sẽ không vào được.</p>
    <table id="listTable">
      <thead><tr><th><input id="checkAll" type="checkbox" aria-label="Chọn tất cả"></th><th>STT</th><th id="kindHead" hidden>Loại</th><th>Proxy</th><th>Tình trạng</th><th>Fallback IPv4</th></tr></thead>
      <tbody></tbody>
    </table>
  </section>

  <section id="paneHealth" role="tabpanel" hidden>
    <p class="note">Mọi proxy dùng <b>chung một đường mạng</b> (Wi-Fi / dây LAN → modem), nên các chỉ số này chung cho tất cả.
      Muốn so sánh trước / sau khi đổi mạng (vd cắm dây LAN): bấm <b>Đo tốc độ</b> trước khi đổi, đổi xong đo lại;
      độ trễ thì chờ khoảng 1 giờ để có số mới.</p>
    <p id="healthEmpty" class="muted" hidden>Chưa có số liệu sức khỏe mạng.</p>
    <div id="healthBody">
      <div class="tiles">
        <div class="tile">
          <h2>Độ trễ qua proxy</h2>
          <div class="muted">Tự đo trong lượt kiểm tra 5 phút, không tốn thêm mạng. Càng thấp càng tốt.</div>
          <div id="latBig" class="big"></div>
          <div id="latSub" class="muted"></div>
          <div id="latCompare" class="compare"></div>
        </div>
        <div class="tile">
          <h2>Tốc độ đường mạng</h2>
          <div id="spdCost" class="muted"></div>
          <div id="spdBig" class="big"></div>
          <div id="spdSub" class="muted"></div>
          <div id="spdCompare" class="compare"></div>
          <div class="row" style="margin-top:10px">
            <button id="speedRun" type="button">Đo tốc độ</button>
            <span id="speedMessage" role="status"></span>
          </div>
        </div>
      </div>

      <div class="chartBox">
        <h2>Độ trễ trung bình theo giờ (24 giờ qua)</h2>
        <div class="muted">Rê chuột vào cột để xem chi tiết. Cột trống = giờ đó không có lượt kiểm tra.</div>
        <div id="hourChart" class="chart" role="img"></div>
        <div id="hourAxis" class="axis" aria-hidden="true"></div>
        <details class="tableToggle">
          <summary>Xem dạng bảng</summary>
          <table id="hourTable">
            <thead><tr><th>Giờ</th><th>Độ trễ TB</th><th>Dao động</th><th>Lượt kiểm tra</th><th>Lỗi</th></tr></thead>
            <tbody></tbody>
          </table>
        </details>
      </div>

      <div class="chartBox">
        <h2>Các lần đo tốc độ gần đây</h2>
        <table id="speedTable">
          <thead><tr><th>Lúc đo</th><th>Tải xuống</th><th>Tải lên</th><th>Qua proxy</th><th>Ghi chú</th></tr></thead>
          <tbody></tbody>
        </table>
        <p id="speedNone" class="muted">Chưa đo lần nào.</p>
      </div>
    </div>
  </section>

  <section id="paneBlack" role="tabpanel" hidden>
    <p class="note">Tên miền trong bảng này <b>chỉ được đi bằng IPv6</b> (kể cả ở proxy đang bật fallback). Không có IPv6 thì proxy
      <b>chặn luôn</b>, không chuyển sang IPv4. Mỗi dòng áp dụng cho cả tên miền đó và mọi tên miền con.</p>
    <div class="toolbar">
      <div class="row">
        <button id="addRow" type="button" class="secondary editOnly">+ Thêm dòng</button>
        <button id="save" type="button" class="editOnly" disabled>Lưu &amp; áp dụng</button>
        <button id="revert" type="button" class="secondary editOnly" disabled>Bỏ thay đổi</button>
        <span id="saveMessage" role="status"></span>
      </div>
    </div>
    <table id="blTable">
      <thead><tr><th>STT</th><th>Tên miền</th><th>Tên miền con (tự thêm)</th><th>Kiểm tra</th><th class="editOnly"></th></tr></thead>
      <tbody></tbody>
    </table>
    <p class="muted editOnly">Gõ <span class="mono">abc.com</span> → cột bên cạnh tự hiện <span class="mono">*.abc.com</span>.
      Dán cả đường dẫn (vd <span class="mono">https://abc.com/trang</span>) cũng được, rời ô là tự rút gọn còn tên miền.
      Nhấn Enter ở dòng cuối để thêm dòng mới.</p>
  </section>
  <p id="applyNote" class="muted editOnly">Mỗi lần áp dụng, 3proxy chạy lại: <b>mọi proxy ngắt khoảng 2–3 giây</b>, IPv6 và danh sách proxy giữ nguyên.</p>
</section>

<script>
"use strict";
const byId = (id) => document.getElementById(id);
const listBody = byId("listTable").querySelector("tbody");
const blBody = byId("blTable").querySelector("tbody");
const KIND_LABELS = { http: "HTTP", socks5: "SOCKS5" };
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
let password = "";   // chỉ giữ trong bộ nhớ trang để gửi kèm khi lưu
let canEdit = false;
let busy = false;
let items = [];
let lastIndex = null;
let saved = [];

// ---------- tab ----------
const TABS = { list: ["tabList", "paneList"], health: ["tabHealth", "paneHealth"], black: ["tabBlack", "paneBlack"] };
function showTab(name) {
  for (const [key, [tab, pane]] of Object.entries(TABS)) {
    byId(tab).setAttribute("aria-selected", String(key === name));
    byId(pane).hidden = key !== name;
  }
  byId("applyNote").classList.toggle("offTab", name === "health");
}
for (const key of Object.keys(TABS)) byId(TABS[key][0]).addEventListener("click", () => showTab(key));

// ---------- đăng nhập / dữ liệu ----------
function showLogin() {
  password = "";
  items = [];
  saved = [];
  listBody.replaceChildren();
  blBody.replaceChildren();
  renderHealth(null);
  byId("speedMessage").textContent = "";
  byId("manualText").value = "";
  byId("manualCopy").hidden = true;
  byId("password").value = "";
  byId("loginError").textContent = "";
  byId("viewMain").hidden = true;
  byId("refreshAll").hidden = true;
  byId("refreshMessage").textContent = "";
  byId("viewLogin").hidden = false;
}

function blacklistChanged() {
  return JSON.stringify([...new Set(currentDomains())].sort()) !== JSON.stringify([...saved].sort());
}

// keepEdits: đang sửa dở blacklist thì không ghi đè bảng (vd vừa bật / tắt fallback ở tab kia)
function applyData(data, keepEdits) {
  canEdit = Boolean(data.can_edit);
  document.querySelectorAll(".editOnly").forEach((el) => { el.hidden = !canEdit; });
  items = data.items || [];
  renderList();
  if ("health" in data) renderHealth(data.health);
  if (!(keepEdits && blacklistChanged())) loadBlacklist(data.blacklist || []);
  else saved = [...(data.blacklist || [])];
  refreshBlacklist();
}

async function postJson(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return [response, await response.json()];
}

byId("loginForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = byId("loginButton");
  const typed = byId("password").value;
  byId("password").value = "";
  byId("loginError").textContent = "";
  button.disabled = true;
  button.textContent = "Đang tải...";
  try {
    const [response, data] = await postJson("__DATA_PATH__", { password: typed });
    if (response.ok) {
      password = typed;
      applyData(data, false);
      showTab("list");
      byId("listMessage").textContent = "";
      byId("saveMessage").textContent = "";
      byId("viewLogin").hidden = true;
      byId("viewMain").hidden = false;
      byId("refreshAll").hidden = false;
      byId("refreshMessage").textContent = "";
    } else {
      byId("loginError").textContent = data.error;
    }
  } catch (error) {
    byId("loginError").textContent = "Không tải được danh sách. Kiểm tra kết nối tới laptop phát proxy rồi thử lại.";
  } finally {
    button.disabled = false;
    button.textContent = "Xem";
    if (!byId("viewLogin").hidden) byId("password").focus();
  }
});

// Nút "Làm mới": tải lại mọi nội dung bằng mật khẩu đang giữ trong trang (không phải đăng nhập lại).
// Giữ tab đang mở, các dòng đang chọn và blacklist đang sửa dở.
async function refreshAll() {
  if (busy || !password) return;
  const button = byId("refreshAll");
  const message = byId("refreshMessage");
  const picked = new Set(selectedIndexes().map((i) => items[i].port));
  button.disabled = true;
  button.textContent = "⟳ Đang tải...";
  message.textContent = "";
  message.className = "muted";
  try {
    const [response, data] = await postJson("__DATA_PATH__", { password });
    if (response.ok) {
      applyData(data, true);
      rowBoxes().forEach((box, i) => { box.checked = picked.has(items[i].port); });
      updateSelection();
      message.textContent = "Đã làm mới lúc " + new Date().toLocaleTimeString("vi-VN");
    } else {
      message.className = "bad";
      message.textContent = "❌ " + data.error;
      if (response.status === 401 || response.status === 429 || response.status === 403) setTimeout(showLogin, 3000);
    }
  } catch (error) {
    message.className = "bad";
    message.textContent = "❌ Không tải được. Kiểm tra kết nối tới laptop phát proxy rồi thử lại.";
  } finally {
    button.disabled = false;
    button.textContent = "⟳ Làm mới";
  }
}
byId("refreshAll").addEventListener("click", refreshAll);

// Gửi thay đổi fallback / blacklist. Máy chủ lưu rồi chạy lại 3proxy, trả về dữ liệu mới.
async function sendUpdate(change, messageEl, keepEdits) {
  busy = true;
  updateSelection();
  refreshBlacklist();
  messageEl.textContent = "Đang áp dụng, 3proxy đang chạy lại...";
  try {
    const [response, data] = await postJson("__UPDATE_PATH__", { password, ...change });
    if (response.ok) {
      busy = false;
      applyData(data, keepEdits);
      messageEl.innerHTML = "";
      const ok = document.createElement("span");
      ok.className = "ok";
      ok.textContent = "✅ " + (data.message || "Đã áp dụng.");
      messageEl.append(ok);
      return true;
    }
    messageEl.innerHTML = "";
    const bad = document.createElement("span");
    bad.className = "bad";
    bad.textContent = "❌ " + data.error;
    messageEl.append(bad);
    if (response.status === 401 || response.status === 429) setTimeout(showLogin, 3000);
  } catch (error) {
    messageEl.textContent = "❌ Không gửi được. Kiểm tra kết nối tới laptop phát proxy rồi thử lại.";
  } finally {
    busy = false;
    updateSelection();
    refreshBlacklist();
  }
  return false;
}

// ---------- danh sách ----------
function usageCell(item) {
  const cell = document.createElement("td");
  const views = {
    using: ["using", "🟢 Đang dùng"],
    idle: ["idle", `🟡 Không kết nối – dùng lần cuối ${item.last_used}`],
    none: ["muted", "⚪ Chưa ghi nhận sử dụng"],
    no_history: ["muted", "Không kết nối – không đọc được hết log"],
  };
  const [className, text] = views[item.usage] || ["muted", "Không đọc được tình trạng"];
  cell.className = className;
  cell.textContent = text;
  return cell;
}

function fallbackCell(item) {
  const cell = document.createElement("td");
  const pill = document.createElement("span");
  pill.className = "pill " + (item.fallback ? "on" : "off");
  pill.textContent = item.fallback ? "Bật" : "Tắt – chỉ IPv6";
  cell.append(pill);
  return cell;
}

function rowBoxes() { return [...listBody.querySelectorAll("input")]; }
function selectedIndexes() { return rowBoxes().flatMap((box, i) => (box.checked ? [i] : [])); }

function renderList() {
  const showKind = new Set(items.map((item) => item.kind)).size > 1;
  lastIndex = null;
  listBody.replaceChildren(...items.map((item, index) => {
    const row = document.createElement("tr");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.setAttribute("aria-label", `Chọn proxy ${index + 1}`);
    const contents = [box, String(index + 1)];
    if (showKind) contents.push(KIND_LABELS[item.kind] || item.kind);
    contents.push(item.line);
    const cells = contents.map((content) => {
      const cell = document.createElement("td");
      cell.append(content);
      return cell;
    });
    cells[cells.length - 1].className = "mono";
    row.append(...cells, usageCell(item), fallbackCell(item));
    row.addEventListener("click", (event) => {
      if (event.target !== box) box.checked = !box.checked;
      if (event.shiftKey && lastIndex !== null) {
        const boxes = rowBoxes();
        for (let i = Math.min(lastIndex, index); i <= Math.max(lastIndex, index); i++) boxes[i].checked = box.checked;
      }
      lastIndex = index;
      updateSelection();
    });
    return row;
  }));
  const on = items.filter((item) => item.fallback).length;
  byId("tabList").textContent = `Danh sách proxy (${items.length}, ${on} bật fallback)`;
  byId("kindHead").hidden = !showKind;
  byId("emptyMessage").hidden = items.length > 0;
  byId("selectHint").hidden = byId("listTable").hidden = items.length === 0;
  byId("copyAll").textContent = `Copy tất cả (${items.length})`;
  byId("copyAll").disabled = items.length === 0;
  updateSelection();
}

function updateSelection() {
  const boxes = rowBoxes();
  const picked = selectedIndexes();
  boxes.forEach((box) => box.closest("tr").classList.toggle("selected", box.checked));
  byId("copySelected").textContent = `Copy đã chọn (${picked.length})`;
  byId("copySelected").disabled = picked.length === 0;
  const toOn = picked.filter((i) => !items[i].fallback).length;
  const toOff = picked.filter((i) => items[i].fallback).length;
  byId("fbOn").textContent = `Bật fallback (${toOn})`;
  byId("fbOff").textContent = `Tắt fallback (${toOff})`;
  byId("fbOn").disabled = busy || toOn === 0;
  byId("fbOff").disabled = busy || toOff === 0;
  byId("checkAll").checked = boxes.length > 0 && picked.length === boxes.length;
  byId("checkAll").indeterminate = picked.length > 0 && picked.length < boxes.length;
}

// navigator.clipboard bị chặn trên http:// qua IP LAN -> dùng execCommand
function copyLines(lines) {
  const text = lines.join("\n");
  const area = document.createElement("textarea");
  area.value = text;
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.append(area);
  area.select();
  let copied = false;
  try { copied = document.execCommand("copy"); } catch (error) { copied = false; }
  area.remove();
  byId("manualCopy").hidden = copied;
  byId("manualText").value = copied ? "" : text;
  byId("listMessage").textContent = copied ? `✅ Đã copy ${lines.length} proxy` : "";
  if (!copied) byId("manualText").select();
}

function setFallback(value) {
  const ports = selectedIndexes().filter((i) => items[i].fallback !== value).map((i) => items[i].port);
  const verb = value ? "BẬT" : "TẮT";
  if (!ports.length) return;
  if (!confirm(`${verb} fallback IPv4 cho ${ports.length} proxy rồi chạy lại 3proxy?\nMọi proxy sẽ ngắt khoảng 2–3 giây.`)) return;
  sendUpdate(value ? { enable: ports } : { disable: ports }, byId("listMessage"), true);
}

byId("checkAll").addEventListener("change", () => {
  rowBoxes().forEach((box) => { box.checked = byId("checkAll").checked; });
  updateSelection();
});
byId("copyAll").addEventListener("click", () => copyLines(items.map((item) => item.line)));
byId("copySelected").addEventListener("click", () => copyLines(selectedIndexes().map((i) => items[i].line)));
byId("fbOn").addEventListener("click", () => setFallback(true));
byId("fbOff").addEventListener("click", () => setFallback(false));

// ---------- sức khỏe mạng ----------
const NUM = new Intl.NumberFormat("vi-VN", { maximumFractionDigits: 1 });
const fmt = (value) => NUM.format(Number(value) || 0);
let speedRunning = false;

function verdictEl(kind, text) {
  const el = document.createElement("span");
  el.className = "verdict " + kind;
  el.textContent = text;
  return el;
}

// Độ trễ: thấp hơn = tốt hơn. Chênh dưới 10% coi như không đổi.
function latencyVerdict(now, before) {
  if (!(before > 0)) return null;
  const change = (now - before) / before;
  if (Math.abs(change) < 0.1) return verdictEl("same", "≈ Như trước");
  const pct = Math.round(Math.abs(change) * 100);
  return change < 0 ? verdictEl("better", `✅ Nhanh hơn ${pct}%`) : verdictEl("worse", `⚠️ Chậm hơn ${pct}%`);
}

// Tốc độ: cao hơn = tốt hơn. Gấp 2 lần trở lên thì nói "gấp N lần" cho dễ đọc.
function speedVerdict(now, before) {
  if (!(before > 0)) return null;
  const ratio = now / before;
  if (Math.abs(ratio - 1) < 0.1) return verdictEl("same", "≈ Như lần trước");
  if (ratio >= 2) return verdictEl("better", `✅ Tải xuống nhanh gấp ${fmt(ratio)} lần`);
  const pct = Math.round(Math.abs(ratio - 1) * 100);
  return ratio > 1 ? verdictEl("better", `✅ Tải xuống nhanh hơn ${pct}%`) : verdictEl("worse", `⚠️ Tải xuống chậm hơn ${pct}%`);
}

function fillRows(body, rows) {
  body.replaceChildren(...rows.map((values) => {
    const row = document.createElement("tr");
    row.append(...values.map((value) => {
      const cell = document.createElement("td");
      if (value instanceof Node) cell.append(value); else cell.textContent = value;
      return cell;
    }));
    return row;
  }));
}

function hourDetail(hour) {
  if (hour.avg_ms == null) return `${hour.label}: không có lượt kiểm tra`;
  const failed = hour.failed ? `, ${hour.failed} lỗi` : "";
  return `${hour.label}: TB ${fmt(hour.avg_ms)} ms, dao động ±${fmt(hour.spread_ms)} ms (${hour.checks} lượt${failed})`;
}

function renderHourChart(hours) {
  const chart = byId("hourChart");
  const max = Math.max(1, ...hours.map((h) => h.avg_ms || 0));
  const step = max > 400 ? 200 : max > 200 ? 100 : max > 80 ? 50 : 20;
  const top = Math.ceil(max / step) * step;
  const tip = document.createElement("div");
  tip.id = "chartTip";
  tip.hidden = true;
  const grids = [];
  for (let value = step; value <= top; value += step) {
    const line = document.createElement("div");
    line.className = "grid";
    line.style.bottom = `${(value / top) * 100}%`;
    const label = document.createElement("span");
    label.textContent = `${value} ms`;
    line.append(label);
    grids.push(line);
  }
  const bars = hours.map((hour) => {
    const bar = document.createElement("div");
    bar.className = "bar" + (hour.avg_ms == null ? " nodata" : "");
    bar.tabIndex = 0;
    bar.setAttribute("aria-label", hourDetail(hour));
    const fill = document.createElement("i");
    fill.style.height = hour.avg_ms == null ? "0" : `${(hour.avg_ms / top) * 100}%`;
    bar.append(fill);
    const show = () => {
      tip.textContent = hourDetail(hour);
      tip.hidden = false;
      const box = chart.getBoundingClientRect();
      const barBox = bar.getBoundingClientRect();
      const half = tip.offsetWidth / 2;
      const left = Math.min(Math.max(barBox.left - box.left + barBox.width / 2, half), box.width - half);
      tip.style.left = `${left}px`;
      tip.style.top = `${barBox.bottom - box.top - fill.offsetHeight - 6}px`;
    };
    bar.addEventListener("mouseenter", show);
    bar.addEventListener("focus", show);
    bar.addEventListener("mouseleave", () => { tip.hidden = true; });
    bar.addEventListener("blur", () => { tip.hidden = true; });
    return bar;
  });
  chart.replaceChildren(...grids, ...bars, tip);
  chart.setAttribute("aria-label", `Độ trễ trung bình theo giờ, cao nhất ${fmt(max)} ms`);
  byId("hourAxis").replaceChildren(...hours.map((hour, i) => {
    const label = document.createElement("span");
    label.textContent = i % 3 === 0 || i === hours.length - 1 ? hour.label : "";
    return label;
  }));
  fillRows(byId("hourTable").querySelector("tbody"), [...hours].reverse().map((h) => [
    h.label,
    h.avg_ms == null ? "–" : `${fmt(h.avg_ms)} ms`,
    h.avg_ms == null ? "–" : `±${fmt(h.spread_ms)} ms`,
    String(h.checks || 0),
    String(h.failed || 0),
  ]));
}

function renderLatency(latency) {
  const recent = latency && latency.recent;
  const before = latency && latency.before;
  const hasAvg = Boolean(recent) && recent.avg_ms != null;
  byId("latBig").textContent = hasAvg ? `${fmt(recent.avg_ms)} ms` : "–";
  let sub = "Chưa có lượt kiểm tra nào.";
  if (hasAvg) sub = `${recent.label}, dao động ±${fmt(recent.spread_ms)} ms` + (recent.failed ? ` · ${recent.failed}/${recent.checks} lượt lỗi` : "");
  else if (recent) sub = `${recent.label}: cả ${recent.checks} lượt kiểm tra đều lỗi.`;
  byId("latSub").textContent = sub;
  byId("latSub").className = recent && !hasAvg ? "bad" : "muted";
  const compare = byId("latCompare");
  compare.replaceChildren();
  if (hasAvg && before && before.avg_ms != null) {
    const line = document.createElement("div");
    line.textContent = `${before.label}: ${fmt(before.avg_ms)} ms (±${fmt(before.spread_ms)} ms)`;
    compare.append(line, latencyVerdict(recent.avg_ms, before.avg_ms));
  }
  compare.hidden = !compare.childNodes.length;
  renderHourChart((latency && latency.hours) || []);
}

function renderSpeed(speed) {
  const tests = (speed && speed.tests) || [];
  const done = tests.filter((t) => !t.error);
  const [last, prev] = done;
  byId("spdCost").textContent = `Chỉ đo khi bấm nút. Mỗi lần tải khoảng ${(speed && speed.cost_mb) || 25} MB qua 1 proxy, mất khoảng 20 giây.`;
  byId("spdBig").textContent = last ? `↓ ${fmt(last.down_mbps)}  ↑ ${fmt(last.up_mbps)} Mbps` : "–";
  byId("spdSub").textContent = last ? `Đo lúc ${last.at} (${last.at_text}), qua proxy ${last.port}` : "Chưa đo lần nào.";
  const compare = byId("spdCompare");
  compare.replaceChildren();
  if (tests[0] && tests[0].error) {
    const bad = document.createElement("div");
    bad.className = "bad";
    bad.textContent = `❌ Lần đo gần nhất (${tests[0].at}) lỗi: ${tests[0].error}`;
    compare.append(bad);
  }
  if (last && prev) {
    const line = document.createElement("div");
    line.textContent = `Lần đo trước (${prev.at}): ↓ ${fmt(prev.down_mbps)}  ↑ ${fmt(prev.up_mbps)} Mbps`;
    compare.append(line, speedVerdict(last.down_mbps, prev.down_mbps));
  }
  compare.hidden = !compare.childNodes.length;
  const running = speedRunning || Boolean(speed && speed.running);
  byId("speedRun").hidden = !(speed && speed.can_run);
  byId("speedRun").disabled = running;
  byId("speedRun").textContent = running ? "Đang đo..." : "Đo tốc độ";
  fillRows(byId("speedTable").querySelector("tbody"), tests.map((t) => [
    `${t.at} (${t.at_text})`,
    t.error ? "–" : `${fmt(t.down_mbps)} Mbps`,
    t.error ? "–" : `${fmt(t.up_mbps)} Mbps`,
    t.port ? String(t.port) : "–",
    t.error ? `Lỗi: ${t.error}` : "",
  ]));
  byId("speedTable").hidden = tests.length === 0;
  byId("speedNone").hidden = tests.length > 0;
}

function renderHealth(health) {
  byId("healthEmpty").hidden = Boolean(health);
  byId("healthBody").hidden = !health;
  renderLatency(health ? health.latency : null);
  renderSpeed(health ? health.speed : null);
}

async function runSpeedTest() {
  if (!confirm("Đo tốc độ đường mạng?\nSẽ tải khoảng 25 MB qua 1 proxy, mất khoảng 20 giây. Trong lúc đo, các proxy khác có thể chậm hơn một chút.")) return;
  const message = byId("speedMessage");
  speedRunning = true;
  byId("speedRun").disabled = true;
  byId("speedRun").textContent = "Đang đo...";
  message.textContent = "Đang đo, chờ khoảng 20 giây...";
  try {
    const [response, data] = await postJson("__SPEED_PATH__", { password });
    speedRunning = false;
    if (response.ok) {
      renderHealth(data.health);
      message.textContent = "";
    } else {
      message.innerHTML = "";
      const bad = document.createElement("span");
      bad.className = "bad";
      bad.textContent = "❌ " + data.error;
      message.append(bad);
      if (response.status === 401 || response.status === 429) setTimeout(showLogin, 3000);
    }
  } catch (error) {
    message.textContent = "❌ Không gửi được. Kiểm tra kết nối tới laptop phát proxy rồi thử lại.";
  } finally {
    speedRunning = false;
    byId("speedRun").disabled = false;
    byId("speedRun").textContent = "Đo tốc độ";
  }
}
byId("speedRun").addEventListener("click", runSpeedTest);

// ---------- blacklist ----------
// Giống normalize_domain() phía Python + thêm: bỏ http(s)://, đường dẫn, cổng
function cleanInput(text) {
  let value = text.trim().toLowerCase().replace(/^[a-z]+:\/\//, "");
  value = value.split(/[\/?#]/, 1)[0].replace(/:\d+$/, "");
  if (value.startsWith("*.")) value = value.slice(2);
  return value.replace(/^\.+|\.+$/g, "");
}

function isValidDomain(domain) {
  const labels = domain.split(".");
  return domain.length <= 253 && labels.length >= 2 && labels.every((l) => LABEL_RE.test(l)) && !/^\d+$/.test(labels[labels.length - 1]);
}

function addRow(value = "", focus = false) {
  const row = document.createElement("tr");
  const input = document.createElement("input");
  input.className = "domain";
  input.maxLength = 300;
  input.placeholder = "vd abc.com";
  input.value = value;
  input.readOnly = !canEdit;
  input.setAttribute("aria-label", "Tên miền");
  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "icon";
  remove.textContent = "Xóa";
  const cells = ["", input, "", "", remove].map((content) => {
    const cell = document.createElement("td");
    cell.append(content);
    return cell;
  });
  cells[2].className = "mono";
  cells[4].hidden = !canEdit;
  row.append(...cells);
  input.addEventListener("input", refreshBlacklist);
  input.addEventListener("blur", () => {
    const cleaned = cleanInput(input.value);
    if (cleaned !== input.value) { input.value = cleaned; refreshBlacklist(); }
  });
  input.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" || !canEdit) return;
    event.preventDefault();
    const rows = [...blBody.rows];
    if (row === rows[rows.length - 1]) addRow("", true);
    else rows[rows.indexOf(row) + 1].querySelector("input").focus();
  });
  remove.addEventListener("click", () => {
    row.remove();
    if (!blBody.rows.length) addRow();
    refreshBlacklist();
  });
  blBody.append(row);
  refreshBlacklist();
  if (focus) input.focus();
}

function currentDomains() {
  return [...blBody.rows].map((row) => cleanInput(row.querySelector("input").value)).filter(Boolean);
}

function refreshBlacklist() {
  const seen = new Map();
  let errors = 0;
  [...blBody.rows].forEach((row, index) => {
    const input = row.querySelector("input");
    const domain = cleanInput(input.value);
    const [noCell, , subCell, checkCell] = row.cells;
    noCell.textContent = String(index + 1);
    subCell.textContent = "";
    let text = "";
    let cls = "muted";
    let invalid = false;
    if (!domain) {
      invalid = Boolean(input.value.trim());
      text = invalid ? "Tên miền không hợp lệ" : "(dòng trống – sẽ bỏ qua)";
    } else if (!isValidDomain(domain)) {
      text = "Tên miền không hợp lệ (vd đúng: abc.com)";
      invalid = true;
    } else {
      subCell.textContent = "*." + domain;
      const parent = [...seen.keys()].find((d) => domain.endsWith("." + d));
      if (seen.has(domain)) { text = `Trùng dòng ${seen.get(domain)}`; invalid = true; }
      else if (parent) { text = `Đã nằm trong *.${parent} (dòng ${seen.get(parent)})`; cls = "warn"; }
      else { text = "✓"; cls = "ok"; }
      if (!seen.has(domain)) seen.set(domain, index + 1);
    }
    checkCell.textContent = text;
    checkCell.className = invalid ? "bad" : cls;
    input.classList.toggle("invalid", invalid);
    row.classList.toggle("changed", Boolean(domain) && !saved.includes(domain));
    if (invalid) errors++;
  });
  const changed = blacklistChanged();
  byId("save").disabled = busy || !changed || errors > 0;
  byId("revert").disabled = busy || !changed;
  if (!busy && changed) byId("saveMessage").textContent = errors ? `❗ ${errors} dòng cần sửa` : "Có thay đổi chưa lưu";
  byId("tabBlack").textContent = `Blacklist fallback IPv4 (${saved.length})` + (changed ? " •" : "");
}

function loadBlacklist(domains) {
  saved = [...domains];
  blBody.replaceChildren();
  saved.forEach((domain) => addRow(domain));
  if (!saved.length) addRow();
  if (!busy) byId("saveMessage").textContent = "";
  refreshBlacklist();
}

byId("addRow").addEventListener("click", () => addRow("", true));
byId("revert").addEventListener("click", () => loadBlacklist(saved));
byId("save").addEventListener("click", () => {
  const domains = [...new Set(currentDomains())];
  if (!confirm(`Lưu ${domains.length} tên miền và chạy lại 3proxy?\nMọi proxy sẽ ngắt khoảng 2–3 giây.`)) return;
  sendUpdate({ blacklist: domains }, byId("saveMessage"), false);
});

// Bấm Back của trình duyệt có thể khôi phục trang cũ từ bộ nhớ -> xóa danh sách + mật khẩu khi rời trang
window.addEventListener("pagehide", showLogin);
</script>
</body>
</html>
"""


def render_list_html(page_style: str) -> str:
    return (
        _PAGE.replace("__PAGE_STYLE__", page_style)
        .replace("__DATA_PATH__", LIST_DATA_PATH)
        .replace("__UPDATE_PATH__", LIST_UPDATE_PATH)
        .replace("__SPEED_PATH__", LIST_SPEED_PATH)
    )
