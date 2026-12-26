// Used by extension documents only. The host page keeps its own color scheme.
(() => {
  if (location.protocol !== "chrome-extension:") return;
  const select = document.getElementById("theme");
  let revision = 0;
  function apply(value) {
    revision++;
    const theme = ["dark", "light"].includes(value) ? value : "system";
    document.documentElement.dataset.theme = theme;
    if (select) select.value = theme;
  }
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.theme) apply(changes.theme.newValue);
  });
  chrome.storage.local.get("theme").then(({theme}) => {
    if (revision === 0) apply(theme);
  });
  select?.addEventListener("change", () => {
    apply(select.value);
    chrome.storage.local.set({theme:select.value});
  });
})();
