// Detalles de interfaz que no cambian el comportamiento del servidor.
document.addEventListener("DOMContentLoaded", function () {
  // Código TOTP: solo dígitos, máximo seis.
  document.querySelectorAll("[data-otp]").forEach(function (input) {
    input.addEventListener("input", function () {
      var clean = input.value.replace(/\D/g, "").slice(0, 6);
      if (clean !== input.value) input.value = clean;
    });
  });

  // Zona de subida: muestra el nombre del archivo elegido.
  document.querySelectorAll(".dropzone-input").forEach(function (input) {
    var zone = input.closest(".dropzone");
    var label = zone && zone.querySelector("[data-file-label]");
    input.addEventListener("change", function () {
      if (!label) return;
      var file = input.files && input.files[0];
      label.textContent = file ? file.name : "Elige un archivo";
      zone.classList.toggle("has-file", Boolean(file));
    });
  });

  // Confirmación antes de acciones destructivas.
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.getAttribute("data-confirm"))) event.preventDefault();
    });
  });
});
