/* Legal page tab switcher (#terms / #privacy) */
document.addEventListener("DOMContentLoaded", () => {
  const btns = document.querySelectorAll("#legal-tabs [data-ltab]");
  function activate(name) {
    btns.forEach((b) => b.classList.toggle("active", b.getAttribute("data-ltab") === name));
    document.querySelectorAll('[id^="ltab-"]').forEach((p) => {
      p.classList.toggle("active", p.id === "ltab-" + name);
    });
  }
  btns.forEach((b) => b.addEventListener("click", () => activate(b.getAttribute("data-ltab"))));
  if (window.location.hash === "#privacy") activate("privacy");
});
