/* Status page loader (high-level customer service states only) */
document.addEventListener("DOMContentLoaded", async () => {
  const { apiFetch, escapeHtml } = window.DatarinAPI;
  try {
    const data = await apiFetch("/api/v1/status");
    document.getElementById("status-checked-at").textContent = "Cập nhật: " + data.checked_at_vn;
    const badge = document.getElementById("status-overall-badge");
    badge.textContent = data.overall === "operational" ? "HOẠT ĐỘNG TỐT" : data.overall.toUpperCase();
    badge.className = "badge " + (data.overall === "operational" ? "badge-ACTIVE" : "badge-orange");

    const compWrap = document.getElementById("status-components");
    compWrap.innerHTML = data.components
      .map(
        (c) => `
      <div class="card flex-between">
        <strong>${escapeHtml(c.name)}</strong>
        <span class="badge ${c.status === "operational" ? "badge-ACTIVE" : "badge-red"}">${c.status === "operational" ? "OPERATIONAL" : "DEGRADED"}</span>
      </div>`
      )
      .join("");

    if (data.announcements && data.announcements.length) {
      document.getElementById("status-announcements").innerHTML = data.announcements
        .map(
          (a) =>
            `<div class="alert alert-info"><strong>${escapeHtml(a.title)}</strong><div>${escapeHtml(a.body)}</div></div>`
        )
        .join("");
    }
  } catch (e) {
    document.getElementById("status-checked-at").textContent = "Không thể tải trạng thái: " + e.message;
  }
});
