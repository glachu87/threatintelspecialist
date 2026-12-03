// Live SHA-256 demo for the cryptography guide. Runs entirely in the browser.
(function () {
  "use strict";
  var input = document.getElementById("hash-input");
  var output = document.getElementById("hash-output");
  var swap = document.getElementById("hash-swap");
  if (!input || !output) return;
  var serial = 0;

  function update() {
    var n = ++serial;
    if (!window.crypto || !window.crypto.subtle) {
      output.textContent = "This browser cannot run the live hash. Compare the two worked examples above.";
      return;
    }
    window.crypto.subtle.digest("SHA-256", new TextEncoder().encode(input.value)).then(function (bytes) {
      if (n !== serial) return;  // a newer keystroke has already started
      output.textContent = Array.from(new Uint8Array(bytes), function (b) { return b.toString(16).padStart(2, "0"); }).join("");
    }).catch(function () {
      output.textContent = "This browser cannot run the live hash. Compare the two worked examples above.";
    });
  }

  input.addEventListener("input", update);
  if (swap) swap.addEventListener("click", function () {
    input.value = input.value === "Pay Sam £50" ? "Pay Sam £51" : "Pay Sam £50";
    update();
  });
  update();
})();
