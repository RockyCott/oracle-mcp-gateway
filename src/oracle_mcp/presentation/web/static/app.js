"use strict";
document.documentElement.classList.add("js");

const menu = document.querySelector(".menu-toggle");
const navigation = document.querySelector("#portal-navigation");
const compact = window.matchMedia("(max-width: 52rem)");
function setMenu(open) {
  if (!menu || !navigation) return;
  navigation.hidden = !open;
  menu.setAttribute("aria-expanded", String(open));
}
function resetMenu() { setMenu(!compact.matches); }
if (menu && navigation) {
  resetMenu();
  menu.addEventListener("click", () => setMenu(navigation.hidden));
  compact.addEventListener("change", resetMenu);
  navigation.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && compact.matches) {
      setMenu(false);
      menu.focus();
    }
  });
}

document.addEventListener("submit", (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || form.method.toLowerCase() !== "post") return;
  if (form.getAttribute("aria-busy") === "true") {
    event.preventDefault();
    return;
  }
  if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
    event.preventDefault();
    return;
  }
  form.setAttribute("aria-busy", "true");
  // Keep named submitters enabled: their value is part of approval decisions.
  if (event.submitter && !event.submitter.name) {
    event.submitter.disabled = true;
    event.submitter.dataset.submitting = "true";
  }
});
window.addEventListener("pageshow", () => {
  document.querySelectorAll('form[aria-busy="true"]').forEach((form) => form.removeAttribute("aria-busy"));
  document.querySelectorAll('[data-submitting="true"]').forEach((button) => {
    button.disabled = false;
    delete button.dataset.submitting;
  });
});
