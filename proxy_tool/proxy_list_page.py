"""
File: proxy_tool/proxy_list_page.py
Ngày cập nhật: 2026-12-01
Chức năng: Giao diện trang /danh-sach: nhập mật khẩu -> danh sách proxy + tình trạng sử dụng, copy tất cả / copy dòng đã chọn.
  Trang không chứa dữ liệu hay mật khẩu; dữ liệu chỉ được tải (POST) sau khi máy chủ kiểm tra đúng mật khẩu.
  Trang KHÔNG tự làm mới (giữ các dòng đang chọn). Rời trang -> xóa danh sách, mở lại phải nhập lại mật khẩu.
Các hàm / hằng chính:
  - LIST_PATH, LIST_DATA_PATH: đường dẫn trang và đường dẫn lấy dữ liệu
  - render_list_html(page_style): dựng trang
  - JavaScript: usageCell, showLogin, renderList, updateSelection, copyLines
"""
from __future__ import annotations

LIST_PATH = "/danh-sach"
LIST_DATA_PATH = "/danh-sach/du-lieu"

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
  .mono { font-family: Consolas, monospace; }
  .muted { color: #6b7280; }
  .bad { color: #b91c1c; font-weight: 600; }
  .using { color: #15803d; font-weight: 600; }
  .idle { color: #b45309; }
  button { font: inherit; font-size: 15px; padding: 8px 14px; border: 1px solid #1d4ed8; border-radius: 6px; background: #1d4ed8; color: #fff; cursor: pointer; }
  button.secondary { background: #fff; color: #1d4ed8; }
  button:disabled { border-color: #d1d5db; background: #f3f4f6; color: #6b7280; cursor: default; }
  button:focus-visible, input:focus-visible, a:focus-visible { outline: 3px solid #93c5fd; outline-offset: 1px; }
  input[type=password] { font: inherit; padding: 8px 10px; border: 1px solid #9ca3af; border-radius: 6px; width: 240px; max-width: 100%; box-sizing: border-box; }
  .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .toolbar { position: sticky; top: 0; padding: 10px 0; background: #f9fafb; }
  #listTable tbody tr { cursor: pointer; user-select: none; }
  #listTable tbody tr.selected { background: #dbeafe; }
  #manualText { width: 100%; max-width: 640px; height: 160px; box-sizing: border-box; }
</style>
</head>
<body>
<p><a href="/">&larr; Về trang trạng thái</a></p>
<h1>Danh sách proxy</h1>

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

<section id="viewList" hidden>
  <div class="toolbar">
    <div class="row">
      <button id="copyAll" type="button">Copy tất cả</button>
      <button id="copySelected" type="button" class="secondary" disabled>Copy đã chọn (0)</button>
      <span id="copyMessage" role="status"></span>
    </div>
  </div>
  <div id="manualCopy" hidden>
    <p class="bad">Trình duyệt không cho copy tự động. Bấm vào ô dưới rồi nhấn Ctrl+C:</p>
    <textarea id="manualText" class="mono" readonly></textarea>
  </div>
  <p id="emptyMessage" hidden>Chưa có proxy nào (proxy đang tắt hoặc đang được tạo lại).</p>
  <p id="selectHint" class="muted">Bấm vào dòng để chọn. Giữ Shift rồi bấm dòng khác để chọn cả đoạn.</p>
  <table id="listTable">
    <thead><tr><th><input id="checkAll" type="checkbox" aria-label="Chọn tất cả"></th><th>STT</th><th id="kindHead" hidden>Loại</th><th>Proxy</th><th>Tình trạng</th></tr></thead>
    <tbody></tbody>
  </table>
</section>

<script>
"use strict";
const byId = (id) => document.getElementById(id);
const tbody = byId("listTable").querySelector("tbody");
const KIND_LABELS = { http: "HTTP", socks5: "SOCKS5" };
let proxyLines = [];
let lastIndex = null;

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

function showLogin() {
  proxyLines = [];
  tbody.replaceChildren();
  byId("manualText").value = "";
  byId("manualCopy").hidden = true;
  byId("password").value = "";
  byId("loginError").textContent = "";
  byId("viewList").hidden = true;
  byId("viewLogin").hidden = false;
}

function rowBoxes() { return [...tbody.querySelectorAll("input")]; }

function renderList(items) {
  const showKind = new Set(items.map((item) => item.kind)).size > 1;
  proxyLines = items.map((item) => item.line);
  lastIndex = null;
  tbody.replaceChildren(...items.map((item, index) => {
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
    row.append(...cells, usageCell(item));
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
  byId("kindHead").hidden = !showKind;
  byId("emptyMessage").hidden = items.length > 0;
  byId("selectHint").hidden = byId("listTable").hidden = items.length === 0;
  byId("copyAll").textContent = `Copy tất cả (${items.length})`;
  byId("copyAll").disabled = items.length === 0;
  byId("copyMessage").textContent = "";
  updateSelection();
  byId("viewLogin").hidden = true;
  byId("viewList").hidden = false;
}

function updateSelection() {
  const boxes = rowBoxes();
  const count = boxes.filter((box) => box.checked).length;
  boxes.forEach((box) => box.closest("tr").classList.toggle("selected", box.checked));
  byId("copySelected").textContent = `Copy đã chọn (${count})`;
  byId("copySelected").disabled = count === 0;
  byId("checkAll").checked = boxes.length > 0 && count === boxes.length;
  byId("checkAll").indeterminate = count > 0 && count < boxes.length;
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
  byId("copyMessage").textContent = copied ? `✅ Đã copy ${lines.length} proxy` : "";
  if (!copied) byId("manualText").select();
}

byId("loginForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = byId("loginButton");
  const password = byId("password").value;
  byId("password").value = "";
  byId("loginError").textContent = "";
  button.disabled = true;
  button.textContent = "Đang tải...";
  try {
    const response = await fetch("__DATA_PATH__", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password }),
    });
    const data = await response.json();
    if (response.ok) renderList(data.items);
    else byId("loginError").textContent = data.error;
  } catch (error) {
    byId("loginError").textContent = "Không tải được danh sách. Kiểm tra kết nối tới laptop phát proxy rồi thử lại.";
  } finally {
    button.disabled = false;
    button.textContent = "Xem";
    if (!byId("viewLogin").hidden) byId("password").focus();
  }
});
byId("checkAll").addEventListener("change", () => {
  rowBoxes().forEach((box) => { box.checked = byId("checkAll").checked; });
  updateSelection();
});
byId("copyAll").addEventListener("click", () => copyLines(proxyLines));
byId("copySelected").addEventListener("click", () => {
  const boxes = rowBoxes();
  copyLines(proxyLines.filter((_, index) => boxes[index].checked));
});
// Bấm Back của trình duyệt có thể khôi phục trang cũ từ bộ nhớ -> xóa danh sách khi rời trang
window.addEventListener("pagehide", showLogin);
</script>
</body>
</html>
"""


def render_list_html(page_style: str) -> str:
    return _PAGE.replace("__PAGE_STYLE__", page_style).replace("__DATA_PATH__", LIST_DATA_PATH)
