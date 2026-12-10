/* Landing smooth scroll for bottom dock Pricing tab */
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-dock-pricing]").forEach((el) => {
    el.addEventListener("click", (e) => {
      const target = document.getElementById("pricing");
      if (!target) return;
      e.preventDefault();
      target.scrollIntoView({ behavior: "smooth", block: "start" });
      document.querySelectorAll("#drn-bottom-dock .dock-btn").forEach((b) => b.classList.remove("active"));
      el.classList.add("active");
    });
  });
});
