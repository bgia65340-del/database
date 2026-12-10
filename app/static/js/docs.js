/* Docs main section tabs + SDK language sub-tabs */
document.addEventListener("DOMContentLoaded", () => {
  const mainTabs = document.querySelectorAll("#docs-main-tabs [data-doc-tab]");
  mainTabs.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-doc-tab");
      mainTabs.forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll('[id^="doctab-"]').forEach((p) => {
        p.classList.toggle("active", p.id === "doctab-" + target);
      });
    });
  });

  const langTabs = document.querySelectorAll("#docs-lang-tabs [data-dtab]");
  langTabs.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-dtab");
      langTabs.forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll('[id^="dtab-"]').forEach((p) => {
        p.classList.toggle("active", p.id === "dtab-" + target);
      });
    });
  });
});
