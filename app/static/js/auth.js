/* Auth page: No-Turnstile Login + seamless 2FA step-2, Register with inline Telegram Start Link & /link user code */
let regTurnstileToken = "dev-turnstile-token";
window.onRegTurnstile = function (tok) { regTurnstileToken = tok; };

document.addEventListener("DOMContentLoaded", () => {
  const { apiFetch, escapeHtml, toast } = window.DatarinAPI;
  const dockTabBtns = document.querySelectorAll("[data-auth-tab]");
  const switchLinks = document.querySelectorAll("[data-auth-switch]");
  const loginForm = document.getElementById("login-form");
  const regForm = document.getElementById("register-form");
  const loginIdInput = document.getElementById("login-id");
  const login2faWrap = document.getElementById("login-2fa-wrap");
  const loginTotpInput = document.getElementById("login-totp");
  const loginSubmitBtn = document.getElementById("login-submit-btn");

  const regUserInput = document.getElementById("reg-user");
  const tgBotSpan = document.getElementById("reg-tg-bot-name");
  const tgBadge = document.getElementById("reg-tg-badge");
  const tgPreview = document.getElementById("reg-tg-cmd-preview");
  const tgStartLink = document.getElementById("reg-tg-start-link");
  const tgCopyBtn = document.getElementById("reg-tg-copy-btn");
  const tgCheckBtn = document.getElementById("reg-tg-check-btn");
  const tgRegenBtn = document.getElementById("reg-tg-regen-btn");
  const tgDevSimBtn = document.getElementById("reg-tg-dev-sim-btn");

  let prelinkCode = "";
  let prelinkBotUsername = tgBotSpan ? tgBotSpan.textContent.trim() : "DatarinCloudBot";
  let prelinkVerified = false;
  let pollTimer = null;

  function currentLinkCommand() {
    const u = (regUserInput.value || "").trim().replace(/[^a-zA-Z0-9_]/g, "");
    if (!prelinkCode) return "";
    return u ? `/link ${u} ${prelinkCode}` : `/link ${prelinkCode}`;
  }

  function updatePrelinkPreview() {
    if (!prelinkCode) return;
    const cmd = currentLinkCommand();
    tgPreview.textContent = cmd;
    tgStartLink.href = `https://t.me/${encodeURIComponent(prelinkBotUsername)}?start=link_${encodeURIComponent(prelinkCode)}`;
  }

  function setPrelinkVerified(isVerified, tgUsername = "") {
    prelinkVerified = isVerified;
    if (isVerified) {
      tgBadge.className = "badge badge-ACTIVE";
      tgBadge.textContent = tgUsername ? `Đã liên kết @${tgUsername}` : "Đã xác minh Telegram";
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
    } else {
      tgBadge.className = "badge badge-yellow";
      tgBadge.textContent = "Chưa xác minh";
    }
  }

  async function initPrelink(forceNew = false) {
    if (prelinkCode && !forceNew) return;
    try {
      setPrelinkVerified(false);
      tgPreview.textContent = "Đang tạo mã liên kết...";
      const res = await apiFetch("/api/v1/telegram/prelink-code", {
        method: "POST",
        body: JSON.stringify({ username: (regUserInput.value || "").trim() || null }),
      });
      prelinkCode = res.code;
      prelinkBotUsername = (res.bot_username || prelinkBotUsername || "DatarinCloudBot").replace(/^@/, "");
      if (tgBotSpan) tgBotSpan.textContent = prelinkBotUsername;
      updatePrelinkPreview();
      startPolling();
    } catch (err) {
      tgPreview.textContent = "Không tạo được mã — nhấn Đổi mã để thử lại.";
      toast(err.message, true);
    }
  }

  async function checkPrelinkStatus(showNotice = false) {
    if (!prelinkCode || prelinkVerified) return;
    try {
      const res = await apiFetch(`/api/v1/telegram/prelink-status?code=${encodeURIComponent(prelinkCode)}`, {
        loaderText: "",
      });
      if (res.verified) {
        setPrelinkVerified(true, res.telegram_username || "");
        toast("Đã liên kết Telegram thành công! Bạn có thể bấm Tạo tài khoản.");
      } else if (showNotice) {
        toast("Chưa nhận được xác nhận từ Telegram. Hãy bấm Start trong bot hoặc gửi lệnh /link rồi kiểm tra lại.");
      }
    } catch {
      // Ignore silent poll errors
    }
  }

  function startPolling() {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = setInterval(() => {
      if (regForm.classList.contains("active") && prelinkCode && !prelinkVerified) {
        checkPrelinkStatus(false);
      }
    }, 3500);
  }

  function switchTab(name) {
    const isReg = name === "register";
    dockTabBtns.forEach((b) => b.classList.toggle("active", b.getAttribute("data-auth-tab") === name));
    loginForm.classList.toggle("active", !isReg);
    regForm.classList.toggle("active", isReg);
    window.scrollTo({ top: 0, behavior: "smooth" });
    if (isReg) initPrelink(false);
  }

  dockTabBtns.forEach((b) => b.addEventListener("click", () => switchTab(b.getAttribute("data-auth-tab"))));
  switchLinks.forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      switchTab(a.getAttribute("data-auth-switch"));
    });
  });

  if (window.location.hash === "#register") switchTab("register");

  // Reset 2FA prompt when switching account identifier
  loginIdInput.addEventListener("input", () => {
    if (!login2faWrap.classList.contains("hidden")) {
      login2faWrap.classList.add("hidden");
      loginTotpInput.value = "";
      loginSubmitBtn.textContent = "Đăng nhập";
    }
  });

  // Update `/link <username> <CODE>` live as user types username
  regUserInput.addEventListener("input", updatePrelinkPreview);

  tgCopyBtn.addEventListener("click", async () => {
    const cmd = currentLinkCommand();
    if (!cmd) return;
    try {
      await navigator.clipboard.writeText(cmd);
      toast(`Đã sao chép: ${cmd}`);
    } catch {
      toast("Sao chép thủ công: " + cmd);
    }
  });

  tgCheckBtn.addEventListener("click", () => checkPrelinkStatus(true));
  tgRegenBtn.addEventListener("click", () => initPrelink(true));

  if (tgDevSimBtn) {
    tgDevSimBtn.addEventListener("click", async () => {
      if (!prelinkCode) await initPrelink(true);
      try {
        const res = await apiFetch("/api/v1/telegram/dev-simulate-link", {
          method: "POST",
          body: JSON.stringify({
            code: prelinkCode,
            username: (regUserInput.value || "").trim() || "local_user",
          }),
        });
        setPrelinkVerified(true, res.telegram_username || "local_dev_tg");
        toast("Đã xác minh Telegram thử (Local Dev) thành công!");
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  // Login submit — NO Turnstile required, smooth 2FA step-2
  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const totpVal = (loginTotpInput.value || "").trim();
    try {
      await apiFetch("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({
          identifier: loginIdInput.value.trim(),
          password: document.getElementById("login-pw").value,
          totp_code: totpVal || null,
        }),
      });
      toast("Đăng nhập thành công!");
      const next = loginForm.getAttribute("data-next") || "/dashboard";
      window.location.href = next.startsWith("/") && !next.startsWith("//") ? next : "/dashboard";
    } catch (err) {
      if (err.code === "TWO_FACTOR_REQUIRED") {
        login2faWrap.classList.remove("hidden");
        loginTotpInput.value = "";
        loginSubmitBtn.textContent = "Xác nhận mã 2FA & Đăng nhập";
        loginTotpInput.focus();
        toast("Tài khoản bật 2FA — vui lòng nhập mã 6 số hoặc Recovery Code.");
        return;
      }
      toast(err.message, true);
    }
  });

  // Register submit — attaches verified Telegram prelink automatically!
  regForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch("/api/v1/auth/register", {
        method: "POST",
        body: JSON.stringify({
          email: document.getElementById("reg-email").value.trim(),
          username: regUserInput.value.trim(),
          password: document.getElementById("reg-pw").value,
          turnstile_token: regTurnstileToken,
          telegram_prelink_code: prelinkCode || null,
        }),
      });
      const linkedNote = res.user && res.user.telegram_linked ? " (đã liên kết Telegram)" : "";
      toast(`Tạo tài khoản thành công${linkedNote}! Đang chuyển tới Dashboard...`);
      window.location.href = "/dashboard";
    } catch (err) {
      toast(err.message, true);
    }
  });
});
