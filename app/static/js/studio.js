/* Database Studio: SQL Editor (syntax highlighting + autocomplete + timing + history toggle),
 * Schema browser, Table creator/alter, Data grid (search, sort, pagination, CRUD), Import/Export, Backups.
 */
document.addEventListener("DOMContentLoaded", () => {
  const { apiFetch, escapeHtml, formatVnTime, toast } = window.DatarinAPI;
  const root = document.getElementById("studio-root");
  const dbId = root.getAttribute("data-db-id");

  let dbMeta = null;
  let knownTables = [];
  let activeTable = null;
  let activeCols = [];
  let currentPage = 1;

  // Wire Export links
  document.getElementById("exp-sqlite").href = `/api/v1/databases/${encodeURIComponent(dbId)}/export?fmt=sqlite`;
  document.getElementById("exp-sql").href = `/api/v1/databases/${encodeURIComponent(dbId)}/export?fmt=sql`;
  document.getElementById("exp-json").href = `/api/v1/databases/${encodeURIComponent(dbId)}/export?fmt=json`;
  document.getElementById("exp-csv-btn").addEventListener("click", () => {
    const t = document.getElementById("exp-csv-table").value.trim();
    if (!t) return toast("Nhập tên bảng để xuất CSV.", true);
    window.location.href = `/api/v1/databases/${encodeURIComponent(dbId)}/export?fmt=csv&table_name=${encodeURIComponent(t)}`;
  });

  // Tabs (streamlined 3-tab Studio in fixed bottom dock)
  const tabs = document.querySelectorAll("#drn-bottom-dock [data-stab]");
  function setTab(name) {
    tabs.forEach((b) => b.classList.toggle("active", b.getAttribute("data-stab") === name));
    document.querySelectorAll('[id^="stab-"]').forEach((p) => p.classList.remove("active"));
    const target = document.getElementById("stab-" + name);
    if (target) target.classList.add("active");
    window.scrollTo({ top: 0, behavior: "smooth" });
    if (name === "sql") loadHistory();
    if (name === "tables") loadTables();
    if (name === "files") loadBackups();
  }
  tabs.forEach((b) => b.addEventListener("click", () => setTab(b.getAttribute("data-stab"))));

  // SQL Syntax Highlighting & Autocomplete
  const sqlInput = document.getElementById("sql-input");
  const sqlHighlight = document.getElementById("sql-highlight");
  const acBox = document.getElementById("sql-autocomplete");
  const SQL_KEYWORDS = [
    "SELECT", "FROM", "WHERE", "INSERT", "INTO", "VALUES", "UPDATE", "SET", "DELETE",
    "CREATE", "TABLE", "INDEX", "ALTER", "DROP", "JOIN", "LEFT", "INNER", "ON",
    "GROUP BY", "ORDER BY", "LIMIT", "OFFSET", "COUNT(*)", "PRIMARY KEY", "NOT NULL", "VACUUM",
  ];

  function highlightSql(raw) {
    let safe = escapeHtml(raw);
    safe = safe.replace(/(--[^\n]*)/g, '<span class="sql-cmt">$1</span>');
    safe = safe.replace(/(&#39;(?:[^&#]|&(?!#39;))*&#39;)/g, '<span class="sql-str">$1</span>');
    safe = safe.replace(/\b(\d+(?:\.\d+)?)\b/g, '<span class="sql-num">$1</span>');
    safe = safe.replace(
      /\b(SELECT|FROM|WHERE|INSERT|INTO|VALUES|UPDATE|SET|DELETE|CREATE|TABLE|INDEX|ALTER|DROP|JOIN|LEFT|RIGHT|INNER|ON|AS|AND|OR|NOT|NULL|IN|LIKE|ORDER|GROUP|BY|LIMIT|OFFSET|PRIMARY|KEY|INTEGER|TEXT|REAL|BLOB|VACUUM|PRAGMA|EXPLAIN|WITH|RECURSIVE|DESC|ASC)\b/gi,
      '<span class="sql-kw">$1</span>'
    );
    return safe + "\n";
  }

  function renderAutocomplete() {
    const val = sqlInput.value;
    const lastWord = (val.slice(0, sqlInput.selectionStart).match(/[A-Za-z_]*$/) || [""])[0].toUpperCase();
    const pool = [...knownTables.map((t) => t.name), ...SQL_KEYWORDS];
    const matches = pool.filter((k) => !lastWord || k.toUpperCase().startsWith(lastWord)).slice(0, 12);
    acBox.innerHTML = matches
      .map((m) => `<button type="button" class="ac-chip" data-ac="${escapeHtml(m)}">${escapeHtml(m)}</button>`)
      .join("");
    acBox.querySelectorAll("[data-ac]").forEach((chip) => {
      chip.addEventListener("click", () => {
        const word = chip.getAttribute("data-ac");
        const pos = sqlInput.selectionStart;
        const before = sqlInput.value.slice(0, pos).replace(/[A-Za-z_]*$/, "");
        const after = sqlInput.value.slice(pos);
        sqlInput.value = before + word + " " + after;
        sqlInput.focus();
        syncHighlight();
      });
    });
  }

  function syncHighlight() {
    sqlHighlight.innerHTML = highlightSql(sqlInput.value);
    renderAutocomplete();
  }
  sqlInput.addEventListener("input", syncHighlight);
  sqlInput.addEventListener("keyup", renderAutocomplete);
  sqlInput.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      runSql();
    }
  });

  async function runSql() {
    const errBox = document.getElementById("sql-error-box");
    errBox.classList.add("hidden");
    try {
      const res = await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/sql`, {
        method: "POST",
        body: JSON.stringify({ sql: sqlInput.value }),
      });
      const r0 = res.results[0];
      const m = res.metrics;
      document.getElementById("sql-timing-badge").textContent = `${m.duration_ms} ms`;
      document.getElementById("sql-metrics-bar").textContent =
        `Rows Read: ${m.rows_read} | Rows Written: ${m.rows_written} | Rows Returned: ${m.rows_returned} | Affected: ${r0.affected_row_count} | Source: ${m.metrics_source}`;

      const wrap = document.getElementById("sql-result-wrap");
      if (r0.columns && r0.columns.length) {
        const head = r0.columns.map((c) => `<th>${escapeHtml(c)}</th>`).join("");
        const body = r0.rows.length
          ? r0.rows.map((row) => `<tr>${row.map((cell) => `<td>${cell === null ? '<span class="subtle">NULL</span>' : escapeHtml(cell)}</td>`).join("")}</tr>`).join("")
          : `<tr><td colspan="${r0.columns.length}" class="subtle">0 bản ghi trả về.</td></tr>`;
        wrap.innerHTML = `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
      } else {
        wrap.innerHTML = `<div class="alert alert-info" style="margin:12px;">Thực thi thành công (${r0.statement_kind}). Số dòng bị ảnh hưởng: ${r0.affected_row_count}.</div>`;
      }
      await loadDbMeta();
      await loadHistory();
    } catch (err) {
      errBox.textContent = `${err.code || "SQL_ERROR"}: ${err.message}`;
      errBox.classList.remove("hidden");
    }
  }
  document.getElementById("run-sql-btn").addEventListener("click", runSql);

  async function loadDbMeta() {
    try {
      const res = await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}`);
      dbMeta = res.database;
      document.getElementById("studio-db-title").textContent = `${dbMeta.name} (${dbMeta.storage_mb_used} MB)`;
      document.getElementById("studio-db-url").textContent = dbMeta.database_url;
      const st = document.getElementById("studio-db-status");
      st.textContent = dbMeta.status;
      st.className = "badge badge-" + dbMeta.status;
      document.getElementById("toggle-history-chk").checked = !!dbMeta.query_history_enabled;
    } catch (err) {
      toast(err.message, true);
    }
  }

  // Rename, Clone, Delete, Backup
  document.getElementById("studio-rename-btn").addEventListener("click", async () => {
    const nn = prompt("Nhập tên mới cho database:", dbMeta ? dbMeta.name : "");
    if (!nn) return;
    try {
      await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/rename`, {
        method: "PATCH",
        body: JSON.stringify({ name: nn.trim() }),
      });
      toast("Đã đổi tên database.");
      await loadDbMeta();
      await loadHistory();
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById("studio-clone-btn").addEventListener("click", async () => {
    const nn = prompt("Tên database nhân bản mới:", (dbMeta ? dbMeta.name : "db") + "_clone");
    if (!nn) return;
    try {
      const res = await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/clone`, {
        method: "POST",
        body: JSON.stringify({ new_name: nn.trim() }),
      });
      toast(`Đã nhân bản sang ${res.database.name}!`);
      window.location.href = `/studio/${encodeURIComponent(res.database.id)}`;
    } catch (err) { toast(err.message, true); }
  });

  async function doBackup() {
    try {
      const res = await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/backups`, { method: "POST" });
      toast(`Backup thành công (${res.backup_id}) · SHA-256 verified!`);
      await loadBackups();
    } catch (err) { toast(err.message, true); }
  }
  const topBkpBtn = document.getElementById("studio-backup-btn");
  if (topBkpBtn) topBkpBtn.addEventListener("click", doBackup);
  const tabBkpBtn = document.getElementById("stab-create-backup-btn");
  if (tabBkpBtn) tabBkpBtn.addEventListener("click", doBackup);

  document.getElementById("studio-delete-btn").addEventListener("click", async () => {
    if (!dbMeta) return;
    const confirmName = prompt(`XÁC NHẬN XÓA VĨNH VIỄN! Nhập chính xác tên database "${dbMeta.name}" để xóa:`);
    if (confirmName !== dbMeta.name) return toast("Tên xác nhận không khớp. Đã hủy.", true);
    try {
      await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/delete`, {
        method: "POST",
        body: JSON.stringify({ confirm_name: confirmName }),
      });
      toast("Đã xóa database.");
      window.location.href = "/dashboard";
    } catch (err) { toast(err.message, true); }
  });

  // Tables & Schema & Data Grid
  async function loadTables() {
    try {
      const res = await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/tables`);
      knownTables = res.tables || [];
      renderAutocomplete();
      const box = document.getElementById("tables-list");
      box.innerHTML = knownTables.length
        ? knownTables
            .map(
              (t) => `
          <div class="flex-between" style="padding:8px 0;border-bottom:1px solid var(--border);">
            <div>
              <strong>${escapeHtml(t.name)}</strong> <span class="subtle">(${t.row_count} dòng)</span>
              <div class="subtle mono" style="font-size:0.76rem;">${t.columns.map((c) => `${escapeHtml(c.name)}:${escapeHtml(c.type)}`).join(", ")}</div>
            </div>
            <button type="button" class="btn btn-sm btn-primary" data-open-tbl="${escapeHtml(t.name)}">Xem</button>
          </div>`
            )
            .join("")
        : `<div class="subtle">Chưa có bảng nào. Hãy tạo bảng bên cạnh hoặc bằng SQL Editor!</div>`;
      box.querySelectorAll("[data-open-tbl]").forEach((btn) => {
        btn.addEventListener("click", () => {
          activeTable = btn.getAttribute("data-open-tbl");
          currentPage = 1;
          loadRows();
        });
      });
    } catch (err) { toast(err.message, true); }
  }
  document.getElementById("refresh-tables-btn").addEventListener("click", loadTables);

  document.getElementById("create-table-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const tname = document.getElementById("ct-name").value.trim();
    const lines = document.getElementById("ct-cols").value.split("\n").map((l) => l.trim()).filter(Boolean);
    const cols = lines.map((line) => {
      const parts = line.split(":").map((s) => s.trim());
      return {
        name: parts[0],
        type: (parts[1] || "TEXT").toUpperCase(),
        primary_key: parts.includes("pk"),
        not_null: parts.includes("nn"),
      };
    });
    try {
      await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/tables`, {
        method: "POST",
        body: JSON.stringify({ table_name: tname, columns: cols }),
      });
      toast(`Đã tạo bảng ${tname}!`);
      await loadTables();
    } catch (err) { toast(err.message, true); }
  });

  async function loadRows() {
    if (!activeTable) return;
    const search = document.getElementById("row-search-input").value.trim();
    const sortBy = document.getElementById("row-sort-col").value;
    const sortDir = document.getElementById("row-sort-dir").value;
    const qs = new URLSearchParams({
      search,
      sort_dir: sortDir,
      page: String(currentPage),
      page_size: "25",
    });
    if (sortBy) qs.set("sort_by", sortBy);
    try {
      const res = await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/tables/${encodeURIComponent(activeTable)}/rows?${qs}`);
      activeCols = res.columns;
      document.getElementById("active-table-title").textContent = `Bảng: ${activeTable} (${res.total} bản ghi)`;
      const sortSel = document.getElementById("row-sort-col");
      const prevSort = sortSel.value;
      sortSel.innerHTML = `<option value="">Sắp xếp mặc định</option>` + activeCols.map((c) => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`).join("");
      if (activeCols.includes(prevSort)) sortSel.value = prevSort;

      const wrap = document.getElementById("rows-grid-wrap");
      const head = activeCols.map((c) => `<th>${escapeHtml(c)}</th>`).join("") + `<th>Thao tác</th>`;
      const body = res.rows.length
        ? res.rows
            .map(
              (r) => `
          <tr>
            ${activeCols.map((c) => `<td>${r[c] === null ? '<span class="subtle">NULL</span>' : escapeHtml(r[c])}</td>`).join("")}
            <td>
              <button type="button" class="btn btn-sm" data-edit-row="${r.__rowid__}">Sửa</button>
              <button type="button" class="btn btn-sm btn-danger" data-del-row="${r.__rowid__}">Xóa</button>
            </td>
          </tr>`
            )
            .join("")
        : `<tr><td colspan="${activeCols.length + 1}" class="subtle">Không có bản ghi phù hợp.</td></tr>`;
      wrap.innerHTML = `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
      document.getElementById("rows-page-info").textContent = `Trang ${res.page} / ${res.total_pages} (Tổng ${res.total})`;

      wrap.querySelectorAll("[data-edit-row]").forEach((b) => {
        b.addEventListener("click", async () => {
          const rid = b.getAttribute("data-edit-row");
          const rowObj = res.rows.find((x) => String(x.__rowid__) === String(rid));
          const clean = {};
          activeCols.forEach((c) => { clean[c] = rowObj[c]; });
          const raw = prompt("Chỉnh sửa JSON bản ghi:", JSON.stringify(clean));
          if (!raw) return;
          try {
            await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/tables/${encodeURIComponent(activeTable)}/rows/${rid}`, {
              method: "PATCH",
              body: JSON.stringify({ values: JSON.parse(raw) }),
            });
            toast("Đã cập nhật bản ghi.");
            await loadRows();
          } catch (err) { toast(err.message, true); }
        });
      });
      wrap.querySelectorAll("[data-del-row]").forEach((b) => {
        b.addEventListener("click", async () => {
          if (!confirm("Xóa bản ghi này?")) return;
          try {
            await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/tables/${encodeURIComponent(activeTable)}/rows/${b.getAttribute("data-del-row")}`, { method: "DELETE" });
            toast("Đã xóa bản ghi.");
            await loadRows();
          } catch (err) { toast(err.message, true); }
        });
      });
    } catch (err) { toast(err.message, true); }
  }

  document.getElementById("row-filter-btn").addEventListener("click", () => { currentPage = 1; loadRows(); });
  document.getElementById("rows-prev-btn").addEventListener("click", () => { if (currentPage > 1) { currentPage--; loadRows(); } });
  document.getElementById("rows-next-btn").addEventListener("click", () => { currentPage++; loadRows(); });

  document.getElementById("add-row-btn").addEventListener("click", async () => {
    if (!activeTable) return toast("Chọn bảng trước.", true);
    const tpl = {};
    activeCols.forEach((c) => { tpl[c] = ""; });
    const raw = prompt(`Nhập JSON bản ghi mới cho bảng ${activeTable}:`, JSON.stringify(tpl));
    if (!raw) return;
    try {
      await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/tables/${encodeURIComponent(activeTable)}/rows`, {
        method: "POST",
        body: JSON.stringify({ values: JSON.parse(raw) }),
      });
      toast("Đã thêm bản ghi mới.");
      await loadRows();
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById("alter-table-addcol-btn").addEventListener("click", async () => {
    if (!activeTable) return toast("Chọn bảng trước.", true);
    const colName = prompt("Tên cột mới:");
    if (!colName) return;
    const colType = prompt("Kiểu dữ liệu (TEXT, INTEGER, REAL, NUMERIC, BLOB):", "TEXT") || "TEXT";
    try {
      await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/tables/${encodeURIComponent(activeTable)}/alter`, {
        method: "POST",
        body: JSON.stringify({ action: "ADD_COLUMN", column_name: colName.trim(), column_type: colType.trim().toUpperCase() }),
      });
      toast(`Đã thêm cột ${colName}!`);
      await loadTables();
      await loadRows();
    } catch (err) { toast(err.message, true); }
  });

  // Import
  document.getElementById("import-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = document.getElementById("imp-file").files[0];
    if (!f) return;
    const fd = new FormData();
    fd.append("fmt", document.getElementById("imp-fmt").value);
    const t = document.getElementById("imp-table").value.trim();
    if (t) fd.append("table_name", t);
    fd.append("file", f);
    try {
      const res = await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/import`, { method: "POST", body: fd });
      toast(`Import thành công! ${res.imported_rows} dòng, ${res.executed_statements} câu lệnh.`);
      await loadDbMeta();
      await loadHistory();
      await loadTables();
    } catch (err) { toast(err.message, true); }
  });

  // Query History & Toggle
  async function loadHistory() {
    try {
      const res = await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/query-history`);
      document.getElementById("history-tbody").innerHTML = res.history.length
        ? res.history
            .map(
              (h) => `
          <tr>
            <td>${escapeHtml(formatVnTime(h.created_at))}</td>
            <td><span class="badge">${escapeHtml(h.statement_kind)}</span></td>
            <td class="mono" style="font-size:0.8rem;">${escapeHtml(h.sql_preview)}</td>
            <td>${h.duration_ms}</td>
            <td>${h.rows_read} / ${h.rows_written} / ${h.rows_returned}</td>
          </tr>`
            )
            .join("")
        : `<tr><td colspan="5" class="subtle">Chưa có lịch sử truy vấn.</td></tr>`;
    } catch (err) { toast(err.message, true); }
  }

  document.getElementById("toggle-history-chk").addEventListener("change", async (e) => {
    try {
      await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/query-history`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: e.target.checked }),
      });
      toast(e.target.checked ? "Đã bật lưu lịch sử truy vấn." : "Đã tắt lưu lịch sử truy vấn.");
    } catch (err) { toast(err.message, true); }
  });

  async function loadBackups() {
    try {
      const res = await apiFetch(`/api/v1/databases/${encodeURIComponent(dbId)}/backups`);
      document.getElementById("studio-backups-tbody").innerHTML = res.backups.length
        ? res.backups
            .map(
              (b) => `
          <tr>
            <td class="mono">${escapeHtml(b.id)}</td>
            <td>${escapeHtml(b.trigger_type)}</td>
            <td><span class="badge badge-${escapeHtml(b.status)}">${escapeHtml(b.status)}</span></td>
            <td>${b.total_parts || 1} phần (${Math.round((b.plain_size_bytes || 0) / 1024)} KB)</td>
            <td class="mono" style="font-size:0.76rem;">${escapeHtml((b.sha256_checksum || "").slice(0, 16))}…</td>
            <td class="flex-row">
              <a class="btn btn-sm" href="/api/v1/databases/${encodeURIComponent(dbId)}/backups/${encodeURIComponent(b.id)}/download">Tải .drnbk</a>
              <a class="btn btn-sm" href="/api/v1/databases/${encodeURIComponent(dbId)}/backups/${encodeURIComponent(b.id)}/manifest">Manifest</a>
            </td>
          </tr>`
            )
            .join("")
        : `<tr><td colspan="6" class="subtle">Chưa có bản backup nào.</td></tr>`;
    } catch (err) { toast(err.message, true); }
  }

  syncHighlight();
  loadDbMeta();
  loadTables();
  loadHistory();
});
