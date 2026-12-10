/* Auth page: Login, Register, 2FA prompt, Turnstile integration */
let loginTurnstileToken = "dev-turnstile-token";
let regTurnstileToken = "dev-turnstile-token";

window.onLoginTurnstile = function (tok) { loginTurnstileToken = tok; };
window.onRegTurnstile = function (tok) { regTurnstileToken = tok; };

document.addEventListener("DOMContentLoaded", () => {
  const { apiFetch, toast } = window.DatarinAPI;
  const tabBtns = document.querySelectorAll("[data-auth-tab]");
  const loginForm = document.getElementById("login-form");
  const regForm = document.getElementById("register-form");

  function switchTab(name) {
    tabBtns.forEach((b) => b.classList.toggle("active", b.getAttribute("data-auth-tab") === name));
    loginForm.classList.toggle("active", name === "login");
    regForm.classList.toggle("active", name === "register");
  }

  tabBtns.forEach((b) => b.addEventListener("click", () => switchTab(b.getAttribute("data-auth-tab"))));
  if (window.location.hash === "#register") switchTab("register");

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({
          identifier: document.getElementById("login-id").value,
          password: document.getElementById("login-pw").value,
          totp_code: document.getElementById("login-totp").value || null,
          turnstile_token: loginTurnstileToken,
        }),
      });
      toast("Đăng nhập thành công!");
      const next = loginForm.getAttribute("data-next") || "/dashboard";
      window.location.href = next.startsWith("/") && !next.startsWith("//") ? next : "/dashboard";
    } catch (err) {
      if (err.code === "TWO_FACTOR_REQUIRED") {
        document.getElementById("login-2fa-wrap").classList.remove("hidden");
        document.getElementById("login-totp").focus();
      }
      toast(err.message, true);
    }
  });

  regForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/auth/register", {
        method: "POST",
        body: JSON.stringify({
          email: document.getElementById("reg-email").value,
          username: document.getElementById("reg-user").value,
          password: document.getElementById("reg-pw").value,
          turnstile_token: regTurnstileToken,
        }),
      });
      toast("Tạo tài khoản thành công! Đang chuyển tới Dashboard...");
      window.location.href = "/dashboard";
    } catch (err) {
      toast(err.message, true);
    }
  });
});
