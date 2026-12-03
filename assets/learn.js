(function () {
  "use strict";
  var box = document.getElementById("term"), terms = Array.prototype.slice.call(document.querySelectorAll(".glossary > div")), none = document.getElementById("no-term");
  box.addEventListener("input", function () {
    var q = box.value.trim().toLowerCase(), shown = 0;
    terms.forEach(function (t) { var hit = !q || t.textContent.toLowerCase().indexOf(q) !== -1; t.hidden = !hit; if (hit) shown++; });
    none.hidden = shown > 0;
  });
})();

// Keep the in-depth guides list in step with data/posts.json, so new guides appear without editing this page.
(function () {
  "use strict";
  var T = window.TIS, list = document.getElementById("guides");
  if (!T || !list) return;
  T.data("posts").then(function (d) {
    var guides = (d.posts || []).filter(function (p) { return p.section === "learn"; });
    if (!guides.length) return;
    list.replaceChildren.apply(list, guides.map(function (p) {
      return T.h("li", null, T.h("a", { href: T.local(p.url) },
        T.h("strong", { text: p.title }), T.h("span", { text: p.summary }), T.h("small", { text: p.minutes + "-minute read" })));
    }));
  }).catch(function () { /* the static list stays */ });
})();
