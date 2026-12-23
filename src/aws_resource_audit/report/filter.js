(() => {
  const text = document.getElementById("filter-text");
  const level = document.getElementById("filter-severity");
  const status = document.getElementById("filter-status");
  const entries = [...document.querySelectorAll("[data-severity]")];
  const sections = [...document.querySelectorAll("[data-section]")];

  function apply() {
    const words = text.value.toLowerCase().split(/\s+/).filter(Boolean);
    const least = Number(level.value);
    let shown = 0;
    for (const entry of entries) {
      const content = entry.textContent.toLowerCase();
      const match =
        Number(entry.dataset.severity) >= least && words.every((word) => content.includes(word));
      entry.hidden = !match;
      if (match) shown += 1;
    }
    for (const section of sections) {
      const own = [...section.querySelectorAll("[data-severity]")];
      section.querySelector(".no-match").hidden = own.length === 0 || own.some((e) => !e.hidden);
    }
    const filtered = words.length > 0 || least > 0;
    status.textContent = filtered ? `${shown} of ${entries.length} shown` : "";
  }

  text.addEventListener("input", apply);
  level.addEventListener("change", apply);
  document.getElementById("filters").hidden = entries.length === 0;
  // Browsers restore form values on reload without firing an event.
  apply();
})();
