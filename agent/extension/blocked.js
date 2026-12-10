document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const dom = (params.get("domain") || "").trim();
  const el = document.getElementById("restricted-domain");
  if (el) {
    el.textContent = dom ? `Restricted domain: ${dom}` : "Restricted domain: policy rule";
  }
});
