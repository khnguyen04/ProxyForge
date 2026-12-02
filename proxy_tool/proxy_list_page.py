"""
File: proxy_tool/proxy_list_page.py
Ngày cập nhật: 2026-12-02
Chức năng: Giao diện trang /danh-sach: nhập mật khẩu -> 2 tab:
  - "Danh sách proxy": danh sách + tình trạng sử dụng + cột Fallback IPv4; copy tất cả / copy dòng đã chọn;
    bật / tắt fallback IPv4 cho các dòng đã chọn.
  - "Blacklist fallback IPv4": bảng tên miền thêm dòng được; gõ abc.com thì cột bên cạnh tự hiện *.abc.com.
  Lưu (fallback hoặc blacklist) -> POST /danh-sach/cap-nhat -> máy chủ lưu vào state rồi chạy lại 3proxy (giữ IPv6).
  Trang không chứa dữ liệu hay mật khẩu; dữ liệu chỉ được tải (POST) sau khi máy chủ kiểm tra đúng mật khẩu.
  Mật khẩu giữ trong bộ nhớ trang để gửi kèm khi lưu; rời trang -> xóa danh sách + mật khẩu, mở lại phải nhập lại.
  Trang KHÔNG tự làm mới (giữ các dòng đang chọn).
Các hàm / hằng chính:
  - LIST_PATH, LIST_DATA_PATH, LIST_UPDATE_PATH: đường dẫn trang, lấy dữ liệu, cập nhật fallback / blacklist
  - render_list_html(page_style): dựng trang
  - JavaScript: showLogin, applyData, renderList, updateSelection, copyLines, sendUpdate, setFallback,
    cleanInput / isValidDomain (giống normalize_domain phía Python), addRow, refreshBlacklist, loadBlacklist
"""
from __future__ import annotations

LIST_PATH = "/danh-sach"
LIST_DATA_PATH = "/danh-sach/du-lieu"
LIST_UPDATE_PATH = "/danh-sach/cap-nhat"

# Chuỗi thô (r"") để giữ nguyên dấu \ trong JavaScript
_PAGE = r"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Danh sách proxy</title>
<style>
__PAGE_STYLE__
  [hidden] { display: none !important; }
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
</style>
</head>
<body>
<p><a href="/">&larr; Về trang trạng thái</a></p>
<h1>Danh sách proxy (SOCKS5)</h1>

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
  <p class="muted editOnly">Mỗi lần áp dụng, 3proxy chạy lại: <b>mọi proxy ngắt khoảng 2–3 giây</b>, IPv6 và danh sách proxy giữ nguyên.</p>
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
function showTab(name) {
  const isList = name === "list";
  byId("tabList").setAttribute("aria-selected", String(isList));
  byId("tabBlack").setAttribute("aria-selected", String(!isList));
  byId("paneList").hidden = !isList;
  byId("paneBlack").hidden = isList;
}
byId("tabList").addEventListener("click", () => showTab("list"));
byId("tabBlack").addEventListener("click", () => showTab("black"));

// ---------- đăng nhập / dữ liệu ----------
function showLogin() {
  password = "";
  items = [];
  saved = [];
  listBody.replaceChildren();
  blBody.replaceChildren();
  byId("manualText").value = "";
  byId("manualCopy").hidden = true;
  byId("password").value = "";
  byId("loginError").textContent = "";
  byId("viewMain").hidden = true;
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
    )
