/* Bespoke DATARIN Custom Vector Icon & Brand Emoji Helper (Zero Unicode Emoji) */
(function () {
  function iconSvg(name, cls = "drn-ic") {
    const safe = String(name || "spark").replace(/[^a-z0-9\-]/gi, "");
    return `<svg class="${cls}" aria-hidden="true" focusable="false"><use href="/static/svg/icons.svg#drn-${safe}"></use></svg>`;
  }

  window.DatarinIcons = {
    icon: iconSvg,
  };
})();
