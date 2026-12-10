/* Admin Panel Controller: KPIs, Encrypted Turso Source Management, Users/RBAC,
 * Plans/Coupons/Orders/Transactions, Queue/Backups/Maintenance, IP/Sessions/Tokens/Logs.
 */
document.addEventListener("DOMContentLoaded", () => {
  const { apiFetch, escapeHtml, formatVnd, formatNum, formatVnTime, toast } = window.DatarinAPI;

  let currentOpsState = { free_plan_enabled: true, maintenance_mode: false };

  const tabs = document.querySelectorAll("#drn-bottom-dock [data-atab]");
  tabs.forEach((b) => {
    b.addEventListener("click", () => {
      tabs.forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      document.querySelectorAll('[id^="atab-"]').forEach((p) => p.classList.remove("active"));
      document.getElementById("atab-" + b.getAttribute("data-atab")).classList.add("active");
      window.scrollTo({ top: 0, behavior: "smooth" });
    });
  });

  document.getElementById("admin-reauth-btn").addEventListener("click", async () => {
    const pw = prompt("Nhập lại mật khẩu Admin (hoặc để trống nếu dùng 2FA):");
    const totp = pw ? null : prompt("Nhập mã 2FA 6 số:");
    if (!pw && !totp) return;
    try {
      await apiFetch("/api/v1/auth/reauth", {
        method: "POST",
        body: JSON.stringify({ password: pw || null, totp_code: totp || null }),
      });
      toast("Xác thực lại Admin thành công (hiệu lực 15 phút).");
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById("admin-tick-btn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/v1/admin/scheduler/run?health_checks=true", { method: "POST" });
      toast(`Scheduler Tick OK: ${res.task_queue.completed} task xong, ${res.retention_reclaim.reclaimed} DB thu hồi.`);
      await loadAll();
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById("admin-refresh-btn").addEventListener("click", () => loadAll());

  async function loadAll() {
    try {
      const [ov, col, ures] = await Promise.all([
        apiFetch("/api/v1/admin/overview"),
        apiFetch("/api/v1/admin/collections"),
        apiFetch("/api/v1/admin/users?search=" + encodeURIComponent(document.getElementById("admin-user-search").value.trim())),
      ]);

      const k = ov.kpis;
      currentOpsState = k.operations;
      document.getElementById("ak-users").textContent = `${k.users.total} / ${k.users.active} / ${k.users.free_active}F / ${k.users.paid_active}P`;
      document.getElementById("ak-dbs").textContent = `${k.databases.total} DB (${k.databases.total_storage_mb} MB)`;
      document.getElementById("ak-rw").textContent = `${formatNum(k.databases.total_rows_read)} / ${formatNum(k.databases.total_rows_written)}`;
      document.getElementById("ak-rev").textContent = `${formatVnd(k.revenue_vnd.today)} | ${formatVnd(k.revenue_vnd.month)} | ${formatVnd(k.revenue_vnd.year)}`;

      // Health box
      const h = ov.health;
      document.getElementById("admin-health-box").innerHTML = `
        <div><strong>Tổng thể:</strong> <span class="badge badge-${h.status === 'HEALTHY' ? 'ACTIVE' : 'red'}">${escapeHtml(h.status)}</span>
        · RAM Process: ${h.process_rss_mb ?? "N/A"} MB</div>
        <div class="mt-1">Turso 01 Auth: ${h.management_databases.turso_01_auth.ok ? "OK" : "ERR"} (${h.management_databases.turso_01_auth.latency_ms}ms)
        · Turso 02 Billing: ${h.management_databases.turso_02_billing.ok ? "OK" : "ERR"} (${h.management_databases.turso_02_billing.latency_ms}ms)
        · Turso 03 System: ${h.management_databases.turso_03_system.ok ? "OK" : "ERR"} (${h.management_databases.turso_03_system.latency_ms}ms)</div>
        <div class="mt-1">Gói Free: <strong>${k.operations.free_plan_enabled ? "BẬT" : "TẮT"}</strong> · Bảo trì: <strong>${k.operations.maintenance_mode ? "ĐANG BẬT" : "TẮT"}</strong></div>`;

      // Sources table
      document.getElementById("admin-sources-tbody").innerHTML = (col.turso_sources || [])
        .map(
          (s) => `
        <tr>
          <td><strong>${escapeHtml(s.code)}</strong><div class="subtle">${escapeHtml(s.name || "")}</div></td>
          <td class="mono">${escapeHtml(s.org_slug || "-")}/${escapeHtml(s.group_name || "-")}</td>
          <td><span class="badge badge-${escapeHtml(s.status)}">${escapeHtml(s.status)}</span></td>
          <td><span class="badge badge-${escapeHtml(s.connection_status)}">${escapeHtml(s.connection_status)}</span></td>
          <td>${s.database_count ?? "-"} / ${s.max_databases ?? "-"}</td>
          <td>${s.committed_storage_mb ?? "-"} / ${s.total_storage_mb ?? "-"} MB</td>
          <td>${s.has_platform_token ? window.DatarinIcons.icon("lock") + " Đã mã hóa" : "Chưa đặt"}</td>
          <td class="flex-row">
            <button type="button" class="btn btn-sm" data-src-health="${escapeHtml(s.id)}">Test</button>
            <select class="btn btn-sm" data-src-status="${escapeHtml(s.id)}" style="width:auto;padding:4px 8px;">
              ${["ACTIVE", "FULL", "MAINTENANCE", "OFFLINE", "DRAINING"].map((st) => `<option value="${st}" ${s.status === st ? "selected" : ""}>${st}</option>`).join("")}
            </select>
          </td>
        </tr>`
        )
        .join("");

      document.querySelectorAll("[data-src-health]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            const r = await apiFetch(`/api/v1/admin/turso-sources/${encodeURIComponent(btn.getAttribute("data-src-health"))}/health-check`, { method: "POST" });
            toast(`Health ${r.source.code}: ${r.source.connection_status}`);
            await loadAll();
          } catch (err) { toast(err.message, true); }
        });
      });

      document.querySelectorAll("[data-src-status]").forEach((sel) => {
        sel.addEventListener("change", async () => {
          try {
            await apiFetch(`/api/v1/admin/turso-sources/${encodeURIComponent(sel.getAttribute("data-src-status"))}`, {
              method: "PATCH",
              body: JSON.stringify({ status: sel.value }),
            });
            toast("Đã cập nhật trạng thái nguồn.");
            await loadAll();
          } catch (err) { toast(err.message, true); }
        });
      });

      // Users table
      document.getElementById("admin-users-tbody").innerHTML = (ures.users || [])
        .map(
          (u) => `
        <tr>
          <td><strong>${escapeHtml(u.username)}</strong><div class="subtle">${escapeHtml(u.email)}</div></td>
          <td><span class="badge">${escapeHtml(u.role)}</span></td>
          <td><span class="badge badge-${escapeHtml(u.status)}">${escapeHtml(u.status)}</span></td>
          <td>${u.telegram_id ? "@" + escapeHtml(u.telegram_username || u.telegram_id) : "—"}</td>
          <td>${formatVnd(u.balance_vnd)}</td>
          <td>${u.free_plan_claimed ? "Đã nhận" : (u.free_override_approved_by ? "Đã duyệt tay" : "Chưa")}</td>
          <td class="flex-row">
            <button type="button" class="btn btn-sm" data-adj-bal="${escapeHtml(u.id)}">± Số dư</button>
            <button type="button" class="btn btn-sm" data-free-ov="${escapeHtml(u.id)}">Duyệt Free</button>
            <button type="button" class="btn btn-sm btn-danger" data-toggle-susp="${escapeHtml(u.id)}" data-cur-st="${escapeHtml(u.status)}">${u.status === "ACTIVE" ? "Khóa" : "Mở"}</button>
          </td>
        </tr>`
        )
        .join("");

      document.querySelectorAll("[data-adj-bal]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const delta = prompt("Nhập số tiền VNĐ cần cộng/trừ (vd: 50000 hoặc -10000):");
          if (!delta) return;
          const reason = prompt("BẮT BUỘC nhập lý do điều chỉnh số dư (ghi Audit Log):");
          if (!reason) return;
          try {
            await apiFetch(`/api/v1/admin/users/${encodeURIComponent(btn.getAttribute("data-adj-bal"))}/adjust-balance`, {
              method: "POST",
              body: JSON.stringify({ delta_vnd: Number(delta), reason }),
            });
            toast("Điều chỉnh số dư & ghi Audit Log thành công.");
            await loadAll();
          } catch (err) { toast(err.message, true); }
        });
      });

      document.querySelectorAll("[data-free-ov]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            await apiFetch(`/api/v1/admin/users/${encodeURIComponent(btn.getAttribute("data-free-ov"))}`, {
              method: "PATCH",
              body: JSON.stringify({ approve_free_override: true }),
            });
            toast("Đã phê duyệt đặc cách nhận gói Free cho người dùng.");
            await loadAll();
          } catch (err) { toast(err.message, true); }
        });
      });

      document.querySelectorAll("[data-toggle-susp]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const next = btn.getAttribute("data-cur-st") === "ACTIVE" ? "SUSPENDED" : "ACTIVE";
          try {
            await apiFetch(`/api/v1/admin/users/${encodeURIComponent(btn.getAttribute("data-toggle-susp"))}`, {
              method: "PATCH",
              body: JSON.stringify({ status: next }),
            });
            toast("Đã cập nhật trạng thái tài khoản.");
            await loadAll();
          } catch (err) { toast(err.message, true); }
        });
      });

      // Free claim review history
      document.getElementById("admin-free-hist-tbody").innerHTML = (col.free_claim_history || [])
        .map((f) => `<tr><td>${escapeHtml(formatVnTime(f.created_at))}</td><td class="mono">${escapeHtml(f.user_id)}</td><td>${escapeHtml(f.telegram_id || "-")}</td><td class="mono">${escapeHtml(f.ip_address)}</td><td><span class="badge">${escapeHtml(f.status)}</span></td><td>${escapeHtml(f.reason || "")}</td></tr>`)
        .join("");

      // Plans editable
      document.getElementById("admin-plans-tbody").innerHTML = (col.plans || [])
        .map(
          (p) => `
        <tr>
          <td><strong>${escapeHtml(p.code)}</strong></td>
          <td>${formatVnd(p.price_vnd)}</td>
          <td>${p.storage_mb}</td>
          <td>${formatNum(p.rows_read_limit)} / ${formatNum(p.rows_written_limit)}</td>
          <td>${p.max_databases}</td>
          <td>${p.duration_days}</td>
          <td><button type="button" class="btn btn-sm" data-edit-plan="${escapeHtml(p.code)}" data-price="${p.price_vnd}">Sửa giá</button></td>
        </tr>`
        )
        .join("");
      document.querySelectorAll("[data-edit-plan]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const code = btn.getAttribute("data-edit-plan");
          const np = prompt(`Nhập giá VNĐ mới cho gói ${code} (gói đã thanh toán cũ giữ nguyên quyền lợi):`, btn.getAttribute("data-price"));
          if (np === null) return;
          try {
            await apiFetch(`/api/v1/admin/plans/${encodeURIComponent(code)}`, {
              method: "PATCH",
              body: JSON.stringify({ price_vnd: Number(np) }),
            });
            toast(`Đã cập nhật giá gói ${code}.`);
            await loadAll();
          } catch (err) { toast(err.message, true); }
        });
      });

      document.getElementById("admin-coupons-list").innerHTML = (col.coupons || [])
        .map((c) => `<span class="badge" style="margin:2px;">${escapeHtml(c.code)} (${c.discount_value}${c.discount_type === "PERCENT" ? "%" : "đ"} · ${c.used_count}/${c.max_uses})</span>`)
        .join(" ");

      document.getElementById("admin-orders-tbody").innerHTML = (col.orders || [])
        .map((o) => `<tr><td>${escapeHtml(formatVnTime(o.created_at))}</td><td class="mono">${escapeHtml(o.reference_code)}</td><td class="mono">${escapeHtml(o.user_id)}</td><td>${escapeHtml(o.order_type)}</td><td>${formatVnd(o.amount_vnd)}</td><td><span class="badge badge-${escapeHtml(o.status)}">${escapeHtml(o.status)}</span></td></tr>`)
        .join("");

      document.getElementById("admin-tx-tbody").innerHTML = (col.transactions || [])
        .map((t) => `<tr><td>${escapeHtml(formatVnTime(t.created_at))}</td><td class="mono">${escapeHtml(t.user_id)}</td><td>${escapeHtml(t.tx_type)}</td><td>${formatVnd(t.amount_vnd)}</td><td>${formatVnd(t.balance_after_vnd)}</td><td>${escapeHtml(t.description)} ${t.admin_reason ? `(${escapeHtml(t.admin_reason)})` : ""}</td></tr>`)
        .join("");

      document.getElementById("admin-tasks-tbody").innerHTML = (col.task_queue || [])
        .map((t) => `<tr><td class="mono">${escapeHtml(t.id)}</td><td>${escapeHtml(t.task_type)}</td><td><span class="badge badge-${escapeHtml(t.status)}">${escapeHtml(t.status)}</span></td><td>${t.attempts}/${t.max_attempts}</td><td>${escapeHtml(formatVnTime(t.run_after))}</td><td class="subtle">${escapeHtml(t.last_error || "-")}</td></tr>`)
        .join("");

      document.getElementById("admin-backups-tbody").innerHTML = (col.backups || [])
        .map((b) => `<tr><td class="mono">${escapeHtml(b.id)}</td><td class="mono">${escapeHtml(b.user_id)}</td><td>${escapeHtml(b.db_name)}</td><td>${escapeHtml(b.trigger_type)}</td><td><span class="badge badge-${escapeHtml(b.status)}">${escapeHtml(b.status)}</span></td><td>${escapeHtml(b.storage_backend)}</td><td>${b.restore_verified ? window.DatarinIcons.icon("check") : "—"}</td><td>${escapeHtml(formatVnTime(b.retention_until))}</td></tr>`)
        .join("");

      document.getElementById("admin-ips-tbody").innerHTML = (col.ip_registry || [])
        .map((i) => `<tr><td class="mono">${escapeHtml(i.ip_address)}</td><td><span class="badge badge-${escapeHtml(i.status)}">${escapeHtml(i.status)}</span></td><td>${i.accounts_count}</td><td>${i.free_claims_count}</td><td>${escapeHtml(i.note || "")}</td></tr>`)
        .join("");

      document.getElementById("admin-sessions-tbody").innerHTML = (col.sessions || [])
        .map((s) => `<tr><td class="mono">${escapeHtml(s.user_id)}</td><td>${escapeHtml(s.device_label)} (${escapeHtml(s.ip_address)})</td><td>${escapeHtml(formatVnTime(s.expires_at))}</td><td>${!s.is_revoked ? `<button type="button" class="btn btn-sm btn-danger" data-adm-rev-ses="${escapeHtml(s.id)}">Thu hồi</button>` : "Revoked"}</td></tr>`)
        .join("");
      document.querySelectorAll("[data-adm-rev-ses]").forEach((b) => b.addEventListener("click", async () => {
        await apiFetch(`/api/v1/admin/sessions/${encodeURIComponent(b.getAttribute("data-adm-rev-ses"))}`, { method: "DELETE" });
        toast("Đã thu hồi phiên.");
        await loadAll();
      }));

      document.getElementById("admin-tokens-tbody").innerHTML = (col.api_tokens || [])
        .map((t) => `<tr><td class="mono">${escapeHtml(t.user_id)}</td><td class="mono">${escapeHtml(t.prefix)}••••</td><td>${escapeHtml(t.permission)}</td><td>${!t.revoked_at ? `<button type="button" class="btn btn-sm btn-danger" data-adm-rev-tok="${escapeHtml(t.id)}">Thu hồi</button>` : "Revoked"}</td></tr>`)
        .join("");
      document.querySelectorAll("[data-adm-rev-tok]").forEach((b) => b.addEventListener("click", async () => {
        await apiFetch(`/api/v1/admin/tokens/${encodeURIComponent(b.getAttribute("data-adm-rev-tok"))}`, { method: "DELETE" });
        toast("Đã thu hồi token.");
        await loadAll();
      }));

      document.getElementById("admin-seclogs-tbody").innerHTML = (col.security_logs || [])
        .map((l) => `<tr><td>${escapeHtml(formatVnTime(l.created_at))}</td><td><span class="badge">${escapeHtml(l.severity)}</span></td><td>${escapeHtml(l.event_type)}</td><td class="mono">${escapeHtml(l.ip_address || "-")}</td><td class="subtle">${escapeHtml((l.details_json || "").slice(0, 90))}</td></tr>`)
        .join("");

      document.getElementById("admin-audlogs-tbody").innerHTML = (col.audit_logs || [])
        .map((l) => `<tr><td>${escapeHtml(formatVnTime(l.created_at))}</td><td>${escapeHtml(l.actor_role)} (${escapeHtml(l.actor_id)})</td><td>${escapeHtml(l.action)}</td><td>${escapeHtml(l.target_type)}:${escapeHtml(l.target_id || "")}</td><td>${escapeHtml(l.reason || "-")}</td></tr>`)
        .join("");
    } catch (err) {
      toast(err.message, true);
    }
  }

  // Add Turso Source form (token encrypted & never redisplayed)
  document.getElementById("add-source-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/admin/turso-sources", {
        method: "POST",
        body: JSON.stringify({
          code: document.getElementById("src-code").value.trim(),
          name: document.getElementById("src-name").value.trim(),
          org_slug: document.getElementById("src-org").value.trim(),
          group_name: document.getElementById("src-group").value.trim() || "default",
          platform_token: document.getElementById("src-ptok").value.trim() || null,
          group_token: document.getElementById("src-gtok").value.trim() || null,
          total_storage_mb: Number(document.getElementById("src-mb").value),
          max_databases: Number(document.getElementById("src-maxdb").value),
          provider_mode: document.getElementById("src-mode").value,
          commercial_verified: document.getElementById("src-commercial").checked,
          can_create_databases: true,
        }),
      });
      document.getElementById("src-ptok").value = "";
      document.getElementById("src-gtok").value = "";
      toast("Đã kiểm tra kết nối & lưu nguồn Turso mã hóa AES-256-GCM!");
      await loadAll();
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById("admin-user-search-btn").addEventListener("click", () => loadAll());

  document.getElementById("create-coupon-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/admin/coupons", {
        method: "POST",
        body: JSON.stringify({
          code: document.getElementById("cp-code").value.trim(),
          discount_type: document.getElementById("cp-type").value,
          discount_value: Number(document.getElementById("cp-val").value),
          min_order_vnd: Number(document.getElementById("cp-min").value),
          max_uses: Number(document.getElementById("cp-max").value),
          valid_days: Number(document.getElementById("cp-days").value),
        }),
      });
      toast("Đã tạo mã giảm giá!");
      await loadAll();
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById("toggle-free-btn").addEventListener("click", async () => {
    const next = currentOpsState.free_plan_enabled ? "false" : "true";
    try {
      await apiFetch("/api/v1/admin/config", { method: "POST", body: JSON.stringify({ key: "free_plan_enabled", value: next }) });
      toast(`Chương trình gói Free đã chuyển sang: ${next}`);
      await loadAll();
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById("toggle-maint-btn").addEventListener("click", async () => {
    const next = currentOpsState.maintenance_mode ? "false" : "true";
    try {
      await apiFetch("/api/v1/admin/config", { method: "POST", body: JSON.stringify({ key: "maintenance_mode", value: next }) });
      toast(`Chế độ bảo trì đã chuyển sang: ${next}`);
      await loadAll();
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById("create-ann-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/admin/announcements", {
        method: "POST",
        body: JSON.stringify({
          title: document.getElementById("ann-title").value.trim(),
          body: document.getElementById("ann-body").value.trim(),
          level: document.getElementById("ann-lvl").value,
        }),
      });
      document.getElementById("ann-title").value = "";
      document.getElementById("ann-body").value = "";
      toast("Đã đăng thông báo hệ thống!");
      await loadAll();
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById("ip-rule-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/admin/ip-rules", {
        method: "POST",
        body: JSON.stringify({
          ip_address: document.getElementById("ip-addr").value.trim(),
          status: document.getElementById("ip-status").value,
          note: document.getElementById("ip-note").value.trim(),
        }),
      });
      toast("Đã cập nhật quy tắc IP.");
      await loadAll();
    } catch (err) { toast(err.message, true); }
  });

  loadAll();
});
