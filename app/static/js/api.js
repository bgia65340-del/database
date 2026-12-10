/* Shared frontend utilities: CSRF-aware fetch, XSS-safe escaping, Vietnam UTC+7 formatting,
 * VND currency formatting, theme (dark/light) & language (vi/en) toggles, and toast UI.
 */
(function () {
  function getMeta(name) {
    const el = document.querySelector(`meta[name="${name}"]`);
    return el ? el.getAttribute("content") || "" : "";
  }

  let csrfToken = getMeta("csrf-token");

  function setCsrfToken(tok) {
    if (tok) {
      csrfToken = tok;
      const el = document.querySelector('meta[name="csrf-token"]');
      if (el) el.setAttribute("content", tok);
    }
  }

  function escapeHtml(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatVnd(amount) {
    const n = Number(amount || 0);
    return n.toLocaleString("vi-VN") + "đ";
  }

  function formatNum(n) {
    return Number(n || 0).toLocaleString("vi-VN");
  }

  function formatVnTime(isoUtc) {
    if (!isoUtc) return "—";
    try {
      const d = new Date(isoUtc);
      if (isNaN(d.getTime())) return String(isoUtc);
      return new Intl.DateTimeFormat("vi-VN", {
        timeZone: "Asia/Ho_Chi_Minh",
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      }).format(d);
    } catch {
      return String(isoUtc);
    }
  }

  function toast(message, isError = false) {
    let stack = document.getElementById("toast-stack");
    if (!stack) {
      stack = document.createElement("div");
      stack.id = "toast-stack";
      stack.className = "toast-stack";
      document.body.appendChild(stack);
    }
    const item = document.createElement("div");
    item.className = "toast" + (isError ? " error" : "");
    item.textContent = message;
    stack.appendChild(item);
    setTimeout(() => item.remove(), 4800);
  }

  let pendingRequests = 0;
  let actionTimer = null;

  function showActionLoader(label = "Đang xử lý...") {
    const bar = document.getElementById("drn-top-bar");
    const pill = document.getElementById("drn-action-loader");
    const txt = document.getElementById("drn-action-loader-text");
    if (txt && label) txt.textContent = label;
    if (bar) bar.classList.add("active");
    if (pill) {
      pill.classList.add("active");
      pill.setAttribute("aria-hidden", "false");
    }
  }

  function hideActionLoader() {
    if (actionTimer) {
      clearTimeout(actionTimer);
      actionTimer = null;
    }
    const bar = document.getElementById("drn-top-bar");
    const pill = document.getElementById("drn-action-loader");
    if (bar) bar.classList.remove("active");
    if (pill) {
      pill.classList.remove("active");
      pill.setAttribute("aria-hidden", "true");
    }
  }

  function showPageLoader() {
    const el = document.getElementById("drn-page-loader");
    if (el) el.classList.remove("is-hidden");
  }

  function hidePageLoader() {
    const el = document.getElementById("drn-page-loader");
    if (el) el.classList.add("is-hidden");
  }

  async function apiFetch(url, options = {}) {
    const opts = Object.assign({ credentials: "same-origin", headers: {} }, options);
    const method = (opts.method || "GET").toUpperCase();
    const isMutation = ["POST", "PUT", "PATCH", "DELETE"].includes(method);
    if (isMutation) {
      if (csrfToken) opts.headers["X-CSRF-Token"] = csrfToken;
      if (opts.body && !(opts.body instanceof FormData) && !opts.headers["Content-Type"]) {
        opts.headers["Content-Type"] = "application/json";
      }
    }

    pendingRequests += 1;
    if (isMutation) {
      showActionLoader(opts.loaderText || "Đang xử lý...");
    } else if (pendingRequests === 1) {
      actionTimer = setTimeout(() => {
        if (pendingRequests > 0) showActionLoader(opts.loaderText || "Đang tải dữ liệu...");
      }, 110);
    }

    try {
      const resp = await fetch(url, opts);
      let data = null;
      const ct = resp.headers.get("content-type") || "";
      if (ct.includes("application/json")) {
        data = await resp.json();
      } else {
        data = await resp.text();
      }
      if (!resp.ok) {
        const msg = (data && data.error && data.error.message) || `HTTP ${resp.status}`;
        const err = new Error(msg);
        err.code = data && data.error && data.error.code;
        err.details = data && data.error && data.error.details;
        err.status = resp.status;
        throw err;
      }
      if (data && data.csrf_token) setCsrfToken(data.csrf_token);
      return data;
    } finally {
      pendingRequests = Math.max(0, pendingRequests - 1);
      if (pendingRequests === 0) hideActionLoader();
    }
  }

  function applyTheme(theme) {
    const t = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    localStorage.setItem("datarin_theme", t);
    const btn = document.getElementById("theme-toggle-btn");
    if (btn) {
      const iconFn = window.DatarinIcons && window.DatarinIcons.icon;
      const ic = iconFn ? iconFn(t === "dark" ? "sun" : "moon", "drn-ic drn-ic-silver") : "";
      btn.innerHTML = `${ic}<span>${t === "dark" ? "Light" : "Dark"}</span>`;
    }
  }

  function applyLang(lang) {
    const l = lang === "en" ? "en" : "vi";
    localStorage.setItem("datarin_lang", l);
    const dict = (window.DATARIN_I18N && window.DATARIN_I18N[l]) || {};
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (dict[key]) el.textContent = dict[key];
    });
    const btn = document.getElementById("lang-toggle-btn");
    if (btn) btn.textContent = l === "vi" ? "EN" : "VI";
  }

  document.addEventListener("DOMContentLoaded", () => {
    applyTheme(localStorage.getItem("datarin_theme") || "dark");
    applyLang(localStorage.getItem("datarin_lang") || "vi");

    // Smoothly dismiss page-open logo splash once initial DOM is ready
    requestAnimationFrame(() => {
      setTimeout(hidePageLoader, 160);
    });

    // Show branded logo transition when navigating between internal pages
    document.addEventListener("click", (e) => {
      const link = e.target.closest("a[href]");
      if (!link) return;
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
      if (link.hasAttribute("download") || link.getAttribute("target") === "_blank") return;
      const href = link.getAttribute("href") || "";
      if (!href || href.startsWith("#") || href.startsWith("mailto:") || href.startsWith("javascript:")) return;
      try {
        const dest = new URL(href, window.location.origin);
        if (dest.origin !== window.location.origin) return;
        // Same-page hash switch does not trigger full page load
        if (dest.pathname === window.location.pathname && dest.search === window.location.search) return;
        showPageLoader();
      } catch {}
    });

    const menuBtn = document.getElementById("mobile-menu-btn");
    const navCollapse = document.getElementById("nav-collapse");
    if (menuBtn && navCollapse) {
      menuBtn.addEventListener("click", () => {
        const isOpen = navCollapse.classList.toggle("open");
        menuBtn.setAttribute("aria-expanded", String(isOpen));
      });
    }

    const themeBtn = document.getElementById("theme-toggle-btn");
    if (themeBtn) {
      themeBtn.addEventListener("click", () => {
        const cur = document.documentElement.getAttribute("data-theme") || "dark";
        applyTheme(cur === "dark" ? "light" : "dark");
      });
    }
    const langBtn = document.getElementById("lang-toggle-btn");
    if (langBtn) {
      langBtn.addEventListener("click", () => {
        const cur = localStorage.getItem("datarin_lang") || "vi";
        applyLang(cur === "vi" ? "en" : "vi");
      });
    }
    const logoutBtn = document.getElementById("logout-btn");
    if (logoutBtn) {
      logoutBtn.addEventListener("click", async () => {
        try {
          await apiFetch("/api/v1/auth/logout", { method: "POST" });
          window.location.href = "/";
        } catch (e) {
          toast(e.message, true);
        }
      });
    }
  });

  // Ensure Safari/browser bfcache back-navigation never stays covered by page loader
  window.addEventListener("pageshow", () => hidePageLoader());

  window.DatarinAPI = {
    apiFetch,
    escapeHtml,
    formatVnd,
    formatNum,
    formatVnTime,
    toast,
    setCsrfToken,
    getCsrfToken: () => csrfToken,
    showActionLoader,
    hideActionLoader,
    showPageLoader,
    hidePageLoader,
  };
})();
