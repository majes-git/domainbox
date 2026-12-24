// Ask before irreversible actions: <form data-confirm="..." data-confirm-label="...">
(() => {
  const dialog = document.getElementById("confirm");
  let pending = null;
  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!form.dataset.confirm || form === pending) return;
    event.preventDefault();
    pending = form;
    document.getElementById("confirm-text").textContent = form.dataset.confirm;
    document.getElementById("confirm-ok").textContent = form.dataset.confirmLabel;
    bootstrap.Modal.getOrCreateInstance(dialog).show();
  });
  document.getElementById("confirm-ok").addEventListener("click", () => pending && pending.requestSubmit());
  dialog.addEventListener("hidden.bs.modal", () => { pending = null; });
})();
