/* Customer Dashboard (Streamlined 4-Tab Architecture):
 * 1. Overview (KPIs, Quota Progress Bars, 24h Activity Chart)
 * 2. Data (Databases + API Tokens + Encrypted Telegram <=15MB Backups & /up Restore)
 * 3. Billing & Wallet (VietQR, Free Plan, Plans, Add-ons, History)
 * 4. Account (Telegram Start Link + /link user code, 2FA Setup/Disable, Password, Sessions)
 */
let freeTurnstileToken = "dev-turnstile-token";
window.onFreeTurnstile = function (tok) { freeTurnstileToken = tok; };

document.addEventListener("DOMContentLoaded", () => {
  const { apiFetch, escapeHtml, formatVnd, formatNum, formatVnTime, toast } = window.DatarinAPI;

  let currentUserData = null;

  const tabs = document.querySelectorAll("#drn-bottom-dock [data-tab]");
  function activateTab(tabName) {
    const mapped = tabName === "tokens" || tabName === "backups" ? "databases" : tabName;
    tabs.forEach((b) => b.classList.toggle("active", b.getAttribute("data-tab") === mapped));
    document.querySelectorAll('[id^="tab-"]').forEach((p) => p.classList.remove("active"));
    const el = document.getElementById("tab-" + mapped);
    if (el) el.classList.add("active");
    window.scrollTo({ top: 0, behavior: "smooth" });
    if (mapped === "databases") {
      loadTokens();
      loadBackups();
    }
    if (mapped === "billing") loadBillingCatalog();
    if (mapped === "security") loadSessions();
  }

  tabs.forEach((b) => b.addEventListener("click", () => activateTab(b.getAttribute("data-tab"))));
  document.querySelectorAll("[data-jump-tab]").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      activateTab(a.getAttribute("data-jump-tab"));
    });
  });
  document.getElementById("refresh-dashboard-btn").addEventListener("click", () => loadOverview());

  if (window.location.hash === "#billing") activateTab("billing");
  else if (window.location.hash === "#databases" || window.location.hash === "#backups" || window.location.hash === "#tokens") activateTab("databases");
  else if (window.location.hash === "#security") activateTab("security");

  function renderProgressBar(label, usedText, pct, level) {
    const clamped = Math.min(100, Math.max(0, Number(pct || 0)));
    return `
      <div class="progress-wrap">
        <div class="progress-meta">
          <span><strong>${escapeHtml(label)}</strong> · ${escapeHtml(usedText)}</span>
          <span class="badge badge-${escapeHtml(level)}">${clamped}% (${escapeHtml(level.toUpperCase())})</span>
        </div>
        <div class="progress-track">
          <div class="progress-fill level-${escapeHtml(level)}" style="width:${clamped}%"></div>
        </div>
      </div>`;
  }

  function renderActivityChart(events) {
    const box = document.getElementById("activity-chart");
    if (!events || !events.length) {
      box.innerHTML = `<div class="subtle" style="padding:24px 0;">Chưa có hoạt động truy vấn trong 24 giờ qua. Hãy vào tab <strong>Dữ liệu</strong> để tạo database đầu tiên.</div>`;
      return;
    }
    const maxVal = Math.max(1, ...events.map((e) => Number(e.rows_read || 0) + Number(e.rows_written || 0) + Number(e.api_requests || 0)));
    const w = 520, h = 170, pad = 24;
    const barW = Math.max(10, Math.floor((w - pad * 2) / Math.max(1, events.length)) - 6);
    const bars = events
      .map((e, i) => {
        const val = Number(e.rows_read || 0) + Number(e.rows_written || 0);
        const bh = Math.max(4, Math.round((val / maxVal) * (h - 46)));
        const x = pad + i * (barW + 6);
        const y = h - 24 - bh;
        const lbl = (e.bucket_hour || "").slice(11, 16);
        return `
          <rect x="${x}" y="${y}" width="${barW}" height="${bh}" rx="4" fill="#b0845a" opacity="0.92">
            <title>${escapeHtml(e.bucket_hour)}: ${formatNum(e.rows_read)} đọc, ${formatNum(e.rows_written)} ghi, ${formatNum(e.api_requests)} req</title>
          </rect>
          <text x="${x + barW / 2}" y="${h - 8}" text-anchor="middle" fill="#a69f98" font-size="9">${escapeHtml(lbl)}</text>`;
      })
      .join("");
    box.innerHTML = `<svg viewBox="0 0 ${w} ${h}" style="width:100%;height:auto;">${bars}</svg>`;
  }

  async function loadOverview() {
    try {
      const data = await apiFetch("/api/v1/dashboard/overview");
      currentUserData = data.user;
      const u = data.usage;
      document.getElementById("kpi-balance").textContent = formatVnd(data.wallet.balance_vnd);
      document.getElementById("kpi-plan").textContent = u.has_plan ? `${u.plan_code} (${u.status})` : "Chưa có gói";
      document.getElementById("kpi-expiry").textContent = u.has_plan ? `Hết hạn: ${u.expires_at_vn}` : "Liên kết Telegram & chọn gói";
      document.getElementById("kpi-dbs").textContent = `${data.databases.length} / ${u.has_plan ? u.max_databases : 0}`;
      document.getElementById("kpi-tokens").textContent = `${data.tokens_count} / ${u.has_plan ? u.max_tokens : 0} API Token`;

      // Sync compact top Console header pills
      const hp = document.getElementById("header-plan-pill");
      const hb = document.getElementById("header-bal-pill");
      const ht = document.getElementById("header-tg-pill");
      if (hp) {
        hp.textContent = u.has_plan ? `Gói: ${u.plan_code}` : "Chưa có gói";
        hp.className = u.has_plan ? "badge badge-ACTIVE" : "badge";
      }
      if (hb) hb.textContent = `Ví: ${formatVnd(data.wallet.balance_vnd)}`;
      if (ht) {
        ht.textContent = data.user.telegram_linked
          ? `@${data.user.telegram_username || "Telegram"}`
          : "Chưa liên kết TG";
        ht.className = data.user.telegram_linked ? "badge badge-ACTIVE" : "badge badge-yellow";
      }

      if (u.has_plan && u.metrics) {
        const m = u.metrics;
        document.getElementById("kpi-reqs").textContent = formatNum(m.api_requests);
        document.getElementById("kpi-returned").textContent = `${formatNum(m.rows_returned)} dòng trả về`;
        document.getElementById("quota-synced").textContent = "Đồng bộ: " + formatVnTime(u.last_synced_at);
        document.getElementById("quota-bars").innerHTML =
          renderProgressBar("Dung lượng", `${m.storage.used_mb} / ${m.storage.limit_mb} MB`, m.storage.percent, m.storage.level) +
          renderProgressBar("Dòng đọc (Rows Read)", `${formatNum(m.rows_read.used)} / ${formatNum(m.rows_read.limit)}`, m.rows_read.percent, m.rows_read.level) +
          renderProgressBar("Dòng ghi (Rows Written)", `${formatNum(m.rows_written.used)} / ${formatNum(m.rows_written.limit)}`, m.rows_written.percent, m.rows_written.level);
      } else {
        document.getElementById("quota-bars").innerHTML = `<div class="alert alert-info">Chưa kích hoạt gói dịch vụ. Vào tab <strong>Gói &amp; Ví</strong> để nhận gói Free hoặc mua gói.</div>`;
      }

      renderActivityChart(data.activity_24h);

      document.getElementById("dash-alerts").innerHTML = (data.alerts || [])
        .map((a) => `<div class="alert alert-${escapeHtml(a.level)}">${escapeHtml(a.message)}</div>`)
        .join("");
      document.getElementById("dash-announcements").innerHTML = (data.announcements || [])
        .map((a) => `<div class="alert alert-info"><strong>${escapeHtml(a.title)}:</strong> ${escapeHtml(a.body)}</div>`)
        .join("");

      const dbTbody = document.getElementById("db-list-tbody");
      dbTbody.innerHTML = data.databases.length
        ? data.databases
            .map(
              (d) => `
          <tr>
            <td><strong>${escapeHtml(d.name)}</strong><div class="subtle mono">${escapeHtml(d.id)}</div></td>
            <td><span class="badge badge-${escapeHtml(d.status)}">${escapeHtml(d.status)}</span></td>
            <td><code style="font-size:0.78rem;">${escapeHtml(d.database_url)}</code></td>
            <td>${d.storage_mb_used} MB</td>
            <td>${formatNum(d.rows_read_total)} / ${formatNum(d.rows_written_total)}</td>
            <td>
              <a class="btn btn-sm btn-primary" href="/studio/${encodeURIComponent(d.id)}">Mở Studio</a>
            </td>
          </tr>`
            )
            .join("")
        : `<tr><td colspan="6" class="subtle">Chưa có database nào. Tạo database đầu tiên phía trên.</td></tr>`;

      const txTbody = document.getElementById("tx-history-tbody");
      txTbody.innerHTML = (data.recent_transactions || []).length
        ? data.recent_transactions
            .map(
              (t) => `
          <tr>
            <td>${escapeHtml(formatVnTime(t.created_at))}</td>
            <td><span class="badge">${escapeHtml(t.tx_type)}</span></td>
            <td style="font-weight:700;color:${t.amount_vnd >= 0 ? '#d4cfc9' : '#f89393'}">${t.amount_vnd >= 0 ? '+' : ''}${formatVnd(t.amount_vnd)}</td>
            <td>${formatVnd(t.balance_after_vnd)}</td>
            <td>${escapeHtml(t.description)}</td>
          </tr>`
            )
            .join("")
        : `<tr><td colspan="5" class="subtle">Chưa có giao dịch nào.</td></tr>`;

      document.getElementById("tg-status-text").innerHTML = data.user.telegram_linked
        ? `<span class="badge badge-ACTIVE">Đã liên kết Telegram (@${escapeHtml(data.user.telegram_username || "linked")})</span>`
        : `<span class="badge badge-orange">Chưa liên kết Telegram (cần thiết để kích hoạt gói &amp; backup)</span>`;

      const totpOn = Boolean(data.user.totp_enabled);
      document.getElementById("totp-status-text").innerHTML = totpOn
        ? `<span class="badge badge-ACTIVE">2FA đang bật</span>`
        : `<span class="badge badge-yellow">2FA đang tắt — khuyến nghị bật</span>`;
      document.getElementById("totp-enable-area").classList.toggle("hidden", totpOn);
      document.getElementById("disable-2fa-form").classList.toggle("hidden", !totpOn);
    } catch (err) {
      toast(err.message, true);
    }
  }

  // Create Database
  document.getElementById("create-db-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = document.getElementById("new-db-name");
    try {
      await apiFetch("/api/v1/databases", {
        method: "POST",
        body: JSON.stringify({ name: input.value.trim() }),
      });
      input.value = "";
      toast("Đã cấp phát database cách ly mới thành công!");
      await loadOverview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Tokens
  async function loadTokens() {
    try {
      const res = await apiFetch("/api/v1/tokens");
      const tbody = document.getElementById("token-list-tbody");
      tbody.innerHTML = res.tokens.length
        ? res.tokens
            .map(
              (t) => `
          <tr>
            <td><strong>${escapeHtml(t.name)}</strong></td>
            <td class="mono">${escapeHtml(t.prefix)}</td>
            <td><span class="badge">${escapeHtml(t.permission)}</span></td>
            <td class="subtle">${t.allowed_db_ids ? escapeHtml(t.allowed_db_ids.join(",")) : "Tất cả DB"} | ${t.allowed_ips ? escapeHtml(t.allowed_ips.join(",")) : "Mọi IP"}</td>
            <td>${t.expires_at ? escapeHtml(formatVnTime(t.expires_at)) : "Không giới hạn"}</td>
            <td><span class="badge ${t.is_active ? 'badge-ACTIVE' : 'badge-red'}">${t.is_active ? 'ACTIVE' : 'REVOKED/EXP'}</span></td>
            <td>${t.is_active ? `<button type="button" class="btn btn-sm btn-danger" data-revoke-tok="${escapeHtml(t.id)}">Thu hồi</button>` : ""}</td>
          </tr>`
            )
            .join("")
        : `<tr><td colspan="7" class="subtle">Chưa có API Token nào.</td></tr>`;

      tbody.querySelectorAll("[data-revoke-tok]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (!confirm("Thu hồi API Token này ngay lập tức?")) return;
          try {
            await apiFetch(`/api/v1/tokens/${encodeURIComponent(btn.getAttribute("data-revoke-tok"))}`, { method: "DELETE" });
            toast("Đã thu hồi API Token tức thời.");
            await loadTokens();
          } catch (err) {
            toast(err.message, true);
          }
        });
      });
    } catch (err) {
      toast(err.message, true);
    }
  }

  document.getElementById("create-token-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const dbsRaw = document.getElementById("tok-dbs").value.trim();
    const ipsRaw = document.getElementById("tok-ips").value.trim();
    const daysRaw = document.getElementById("tok-days").value.trim();
    try {
      const res = await apiFetch("/api/v1/tokens", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("tok-name").value.trim(),
          permission: document.getElementById("tok-perm").value,
          allowed_db_ids: dbsRaw ? dbsRaw.split(",").map((s) => s.trim()).filter(Boolean) : null,
          allowed_ips: ipsRaw ? ipsRaw.split(",").map((s) => s.trim()).filter(Boolean) : null,
          expires_in_days: daysRaw ? Number(daysRaw) : null,
        }),
      });
      document.getElementById("new-token-value").textContent = res.token.token;
      document.getElementById("new-token-reveal").classList.remove("hidden");
      toast("Tạo API Token thành công! Hãy sao chép ngay.");
      await loadTokens();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById("copy-new-token-btn").addEventListener("click", async () => {
    const val = document.getElementById("new-token-value").textContent;
    if (val && navigator.clipboard) {
      await navigator.clipboard.writeText(val);
      toast("Đã sao chép API Token vào clipboard.");
    }
  });

  function showVietQrBox(o) {
    const box = document.getElementById("vietqr-box");
    box.classList.remove("hidden");
    const memo = o.transfer_content || o.reference_code;
    box.innerHTML = `
      <div class="alert alert-info">
        <div class="flex-between mb-1">
          <span><strong>Ngân hàng ${escapeHtml(o.bank_id)}</strong> · STK: <code class="mono">${escapeHtml(o.account_number)}</code> (${escapeHtml(o.account_name)})</span>
          <span class="badge badge-ACTIVE">${formatVnd(o.amount_vnd)}</span>
        </div>
        <div class="mb-1"><strong>Nội dung chuyển khoản (từ Ví điện tử / Ngân hàng):</strong></div>
        <div class="flex-row mb-2">
          <code class="mono" style="padding:6px 10px;border-radius:7px;background:var(--bg);border:1px solid var(--border-strong);">${escapeHtml(memo)}</code>
          <button type="button" class="btn btn-sm" id="copy-vietqr-memo-btn">Copy nội dung</button>
        </div>
        <div class="subtle mb-1">Hết hạn đơn: ${escapeHtml(o.expires_at_vn)} · Nhấn "Kiểm tra giao dịch" sau khi chuyển khoản xong.</div>
        <div class="mt-1"><img src="${escapeHtml(o.vietqr_url)}" alt="VietQR" style="max-width:190px;border-radius:10px;background:#fff;padding:6px;" /></div>
      </div>`;
    const copyMemoBtn = document.getElementById("copy-vietqr-memo-btn");
    if (copyMemoBtn) {
      copyMemoBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(memo);
          toast(`Đã sao chép nội dung CK: ${memo}`);
        } catch {
          toast("Sao chép: " + memo);
        }
      });
    }
  }

  // Billing Catalog & VietQR
  async function loadBillingCatalog() {
    try {
      const cat = await apiFetch("/api/v1/billing/catalog");
      const plansGrid = document.getElementById("billing-plans-grid");
      plansGrid.innerHTML = cat.plans
        .filter((p) => p.code !== "FREE")
        .map(
          (p) => `
        <div class="card plan-card">
          <div>
            <div class="flex-between">
              <strong>${escapeHtml(p.name)}</strong>
              <span class="subtle">${p.duration_days} ngày</span>
            </div>
            <div class="kpi-val text-accent" style="margin:6px 0 10px;">${formatVnd(p.price_vnd)}</div>
            <ul class="plan-specs">
              <li><span>Dung lượng</span><strong>${p.storage_mb >= 1024 ? (p.storage_mb / 1024).toFixed(1) + " GB" : p.storage_mb + " MB"}</strong></li>
              <li><span>Dòng đọc</span><strong>${formatNum(p.rows_read_limit)}</strong></li>
              <li><span>Dòng ghi</span><strong>${formatNum(p.rows_written_limit)}</strong></li>
              <li><span>Database / Token</span><strong>${p.max_databases} / ${p.max_tokens}</strong></li>
            </ul>
          </div>
          <div style="display:grid;gap:6px;">
            <button type="button" class="btn btn-primary btn-sm" data-buy-plan="${escapeHtml(p.code)}" style="width:100%;">Mua bằng số dư</button>
            <button type="button" class="btn btn-sm" data-qr-plan="${escapeHtml(p.code)}" data-qr-price="${p.price_vnd}" style="width:100%;">Tạo QR mua gói</button>
          </div>
        </div>`
        )
        .join("");

      plansGrid.querySelectorAll("[data-buy-plan]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const code = btn.getAttribute("data-buy-plan");
          const action = document.getElementById("plan-action-select").value;
          const coupon = document.getElementById("coupon-input").value.trim() || null;
          try {
            const res = await apiFetch("/api/v1/billing/plans/purchase", {
              method: "POST",
              body: JSON.stringify({ plan_code: code, action, coupon_code: coupon }),
            });
            toast(`Kích hoạt gói ${code} thành công! Mã /up: ${res.restore_code.code}`);
            await loadOverview();
          } catch (err) {
            toast(err.message, true);
          }
        });
      });

      plansGrid.querySelectorAll("[data-qr-plan]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const code = btn.getAttribute("data-qr-plan");
          const price = Number(btn.getAttribute("data-qr-price") || 0);
          try {
            const res = await apiFetch("/api/v1/billing/topup", {
              method: "POST",
              body: JSON.stringify({ amount_vnd: price, plan_code: code }),
            });
            showVietQrBox(res.order);
            window.scrollTo({ top: 0, behavior: "smooth" });
            toast(`Đã tạo mã QR mua gói ${code} (${res.order.transfer_content}).`);
          } catch (err) {
            toast(err.message, true);
          }
        });
      });

      const addonsGrid = document.getElementById("billing-addons-grid");
      addonsGrid.innerHTML = cat.addons
        .map(
          (a) => `
        <div class="card">
          <strong>${escapeHtml(a.name_vi)}</strong>
          <div class="text-accent" style="font-weight:800;">${formatVnd(a.price_vnd)}</div>
          <div class="subtle">Hiệu lực ${a.duration_days} ngày</div>
          <button type="button" class="btn btn-sm mt-1" data-buy-addon="${escapeHtml(a.code)}" style="width:100%;">Mua thêm</button>
        </div>`
        )
        .join("");

      addonsGrid.querySelectorAll("[data-buy-addon]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            const res = await apiFetch("/api/v1/billing/addons/purchase", {
              method: "POST",
              body: JSON.stringify({ addon_code: btn.getAttribute("data-buy-addon"), quantity_multiplier: 1 }),
            });
            toast(`Đã cộng thêm tài nguyên! Hết hạn: ${res.expires_at_vn}`);
            await loadOverview();
          } catch (err) {
            toast(err.message, true);
          }
        });
      });
    } catch (err) {
      toast(err.message, true);
    }
  }

  document.getElementById("topup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch("/api/v1/billing/topup", {
        method: "POST",
        body: JSON.stringify({ amount_vnd: Number(document.getElementById("topup-amount").value) }),
      });
      showVietQrBox(res.order);
      toast("Đã tạo đơn nạp VietQR.");
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById("check-bank-btn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/v1/billing/topup/check", { method: "POST" });
      toast(`Đã đối soát ngân hàng. Số dư: ${formatVnd(res.balance_vnd)}`);
      await loadOverview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById("claim-free-btn").addEventListener("click", async () => {
    try {
      await apiFetch("/api/v1/billing/claim-free", {
        method: "POST",
        body: JSON.stringify({ turnstile_token: freeTurnstileToken }),
      });
      toast("Đã kích hoạt gói Free 36 MB / 7 ngày thành công!");
      await loadOverview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Backups & Restore codes
  async function loadBackups() {
    try {
      const dbs = (await apiFetch("/api/v1/databases")).databases || [];
      const rows = [];
      for (const d of dbs) {
        const br = await apiFetch(`/api/v1/databases/${encodeURIComponent(d.id)}/backups`);
        rows.push(...(br.backups || []));
      }
      const tbody = document.getElementById("backup-list-tbody");
      tbody.innerHTML = rows.length
        ? rows
            .map(
              (b) => `
          <tr>
            <td class="mono">${escapeHtml(b.id)}</td>
            <td>${escapeHtml(b.db_name)}</td>
            <td>${escapeHtml(b.trigger_type)}</td>
            <td><span class="badge badge-${escapeHtml(b.status)}">${escapeHtml(b.status)}</span></td>
            <td>${b.total_parts || 1} phần · ${Math.round((b.plain_size_bytes || 0) / 1024)} KB</td>
            <td class="mono" style="font-size:0.75rem;">${escapeHtml((b.sha256_checksum || "").slice(0, 14))}…</td>
            <td>${escapeHtml(formatVnTime(b.retention_until))}</td>
            <td class="flex-row">
              <a class="btn btn-sm" href="/api/v1/databases/${encodeURIComponent(b.db_id)}/backups/${encodeURIComponent(b.id)}/download">Tải .drnbk</a>
              <a class="btn btn-sm" href="/api/v1/databases/${encodeURIComponent(b.db_id)}/backups/${encodeURIComponent(b.id)}/manifest">Manifest</a>
              <button type="button" class="btn btn-sm btn-primary" data-restore-bkp="${escapeHtml(b.id)}">Khôi phục</button>
            </td>
          </tr>`
            )
            .join("")
        : `<tr><td colspan="8" class="subtle">Chưa có bản backup nào.</td></tr>`;

      tbody.querySelectorAll("[data-restore-bkp]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            const res = await apiFetch("/api/v1/databases/restore", {
              method: "POST",
              body: JSON.stringify({ backup_id: btn.getAttribute("data-restore-bkp") }),
            });
            toast(`Khôi phục thành công database mới: ${res.database.name}`);
            await loadOverview();
          } catch (err) {
            toast(err.message, true);
          }
        });
      });
    } catch (err) {
      toast(err.message, true);
    }
  }

  document.getElementById("gen-restore-code-btn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/v1/dashboard/restore-code", { method: "POST" });
      const box = document.getElementById("restore-code-box");
      box.classList.remove("hidden");
      box.innerHTML = `<strong>Reply tệp Manifest trên Telegram với lệnh (1 lần, hết hạn ${escapeHtml(res.restore_code.expires_at_vn)}):</strong> <code class="mono">${escapeHtml(res.restore_code.command)}</code>`;
      toast("Đã tạo mã khôi phục /up mới!");
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Telegram Start Link + Copy `/link <user> <CODE>` + Dev Simulate
  document.getElementById("gen-tg-link-btn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/v1/telegram/link-code", { method: "POST" });
      const botSpan = document.getElementById("dash-tg-bot-name");
      if (botSpan && res.bot_username) botSpan.textContent = res.bot_username;
      const box = document.getElementById("tg-link-box");
      box.classList.remove("hidden");
      const cmdUser = res.command_with_user || res.command;
      const devBtnHtml = res.dev_mock_mode
        ? `<button type="button" class="btn btn-sm" id="dash-tg-dev-sim">Liên kết thử (Local Dev)</button>`
        : "";
      box.innerHTML = `
        <div class="subtle mb-1" style="font-size:0.82rem;">Nhấn <strong>Mở Telegram</strong> để bấm Start, hoặc copy lệnh dưới gửi tới <strong>@${escapeHtml(res.bot_username)}</strong> (hiệu lực 15 phút):</div>
        <div class="mono mb-2" style="padding:8px 10px;border-radius:8px;background:var(--bg);border:1px solid var(--border);font-size:0.82rem;word-break:break-all;">${escapeHtml(cmdUser)}</div>
        <div class="flex-row" style="flex-wrap:wrap;gap:8px;">
          <a href="${escapeHtml(res.start_link_url)}" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-sm">Mở Telegram (Start Link)</a>
          <button type="button" class="btn btn-sm" id="copy-tg-cmd-btn">Copy /link</button>
          ${devBtnHtml}
        </div>`;

      document.getElementById("copy-tg-cmd-btn").addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(cmdUser);
          toast(`Đã sao chép: ${cmdUser}`);
        } catch {
          toast("Sao chép thủ công: " + cmdUser);
        }
      });

      const simBtn = document.getElementById("dash-tg-dev-sim");
      if (simBtn) {
        simBtn.addEventListener("click", async () => {
          try {
            await apiFetch("/api/v1/telegram/dev-simulate-link", {
              method: "POST",
              body: JSON.stringify({ code: res.code, username: (currentUserData && currentUserData.username) || "dev" }),
            });
            toast("Đã liên kết Telegram thử (Local Dev) thành công!");
            box.classList.add("hidden");
            await loadOverview();
          } catch (err) {
            toast(err.message, true);
          }
        });
      }
    } catch (err) {
      toast(err.message, true);
    }
  });

  // 2FA Setup, Copy Secret, Enable & Disable
  document.getElementById("setup-2fa-btn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/v1/auth/2fa/setup", { method: "POST" });
      document.getElementById("totp-secret-val").textContent = res.secret;
      document.getElementById("totp-setup-box").classList.remove("hidden");
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById("copy-totp-secret-btn").addEventListener("click", async () => {
    const val = document.getElementById("totp-secret-val").textContent.trim();
    if (val && navigator.clipboard) {
      await navigator.clipboard.writeText(val);
      toast("Đã sao chép khóa bí mật 2FA.");
    }
  });

  document.getElementById("confirm-2fa-btn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/v1/auth/2fa/enable", {
        method: "POST",
        body: JSON.stringify({ totp_code: document.getElementById("totp-confirm-code").value.trim() }),
      });
      const rbox = document.getElementById("totp-recovery-box");
      rbox.classList.remove("hidden");
      rbox.innerHTML = `<strong>Lưu bộ mã khôi phục 2FA (chỉ hiện 1 lần):</strong><br><code class="mono">${escapeHtml(res.recovery_codes.join("  "))}</code>`;
      document.getElementById("totp-setup-box").classList.add("hidden");
      document.getElementById("totp-confirm-code").value = "";
      toast("Đã bật xác thực 2FA thành công!");
      await loadOverview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById("disable-2fa-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/auth/2fa/disable", {
        method: "POST",
        body: JSON.stringify({
          password: document.getElementById("dis2fa-pw").value,
          totp_code: document.getElementById("dis2fa-code").value.trim(),
        }),
      });
      document.getElementById("dis2fa-pw").value = "";
      document.getElementById("dis2fa-code").value = "";
      toast("Đã tắt xác thực hai lớp (2FA).");
      await loadOverview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById("change-pw-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/auth/change-password", {
        method: "POST",
        body: JSON.stringify({
          current_password: document.getElementById("cur-pw").value,
          new_password: document.getElementById("new-pw").value,
        }),
      });
      document.getElementById("cur-pw").value = "";
      document.getElementById("new-pw").value = "";
      toast("Đổi mật khẩu & thu hồi các phiên thiết bị khác thành công!");
    } catch (err) {
      toast(err.message, true);
    }
  });

  async function loadSessions() {
    try {
      const res = await apiFetch("/api/v1/auth/sessions");
      const tbody = document.getElementById("sessions-tbody");
      tbody.innerHTML = res.sessions
        .map(
          (s) => `
        <tr>
          <td>${escapeHtml(s.device_label)} ${s.is_current ? '<span class="badge badge-ACTIVE">Hiện tại</span>' : ''}</td>
          <td class="mono">${escapeHtml(s.ip_address)}</td>
          <td>${escapeHtml(formatVnTime(s.last_seen_at))}</td>
          <td>${!s.is_current ? `<button type="button" class="btn btn-sm btn-danger" data-rev-ses="${escapeHtml(s.id)}">Thu hồi</button>` : ""}</td>
        </tr>`
        )
        .join("");
      tbody.querySelectorAll("[data-rev-ses]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await apiFetch(`/api/v1/auth/sessions/${encodeURIComponent(btn.getAttribute("data-rev-ses"))}`, { method: "DELETE" });
          toast("Đã thu hồi phiên.");
          await loadSessions();
        });
      });
    } catch (err) {
      toast(err.message, true);
    }
  }

  document.getElementById("revoke-other-sessions-btn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/v1/auth/sessions/revoke-others", { method: "POST" });
      toast(`Đã đăng xuất ${res.revoked_count} thiết bị khác.`);
      await loadSessions();
    } catch (err) {
      toast(err.message, true);
    }
  });

  loadOverview();
});
