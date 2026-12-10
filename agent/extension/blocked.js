document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const dom = (params.get("domain") || "").trim();
  const notice = (params.get("notice") || "").trim();
  const el = document.getElementById("restricted-domain");
  if (el) {
    if (notice === "closed") {
      el.textContent = dom
        ? `Tab closed by college lab policy (${dom}).`
        : "Tab closed by college lab policy.";
    } else {
      el.textContent = dom ? `Restricted domain: ${dom}` : "Restricted domain: policy rule";
    }
  }
});
