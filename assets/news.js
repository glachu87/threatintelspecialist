(function () {
  "use strict";
  var T = window.TIS, h = T.h;
  var $ = function (id) { return document.getElementById(id); };
  var q = $("q"), topic = $("topic"), source = $("source"), kind = $("kind"), list = $("list"), more = $("more"), count = $("count");
  var KINDS = { news: "Press", research: "Research", official: "Official" };
  var items = [];

  function row(n) {
    const ids=[...new Set(((n.title+" "+n.summary).match(/CVE-\d{4}-\d{4,}/gi)||[]).map(id=>id.toUpperCase()))];
    return h("li", null,
      ids.length?h("div",{class:"jump-links"},ids.slice(0,4).map(id=>h("a",{href:"/search/?q="+id,text:"Check "+id}))):null,
      h("p", { class: "row-title" }, T.ext(n.link, n.title)),
      n.summary ? h("p", { class: "excerpt", text: n.summary }) : null,
      h("p", { class: "meta" },
        h("span", { text: n.source }),
        h("span", { text: T.ago(n.published) }),
        (n.topics || []).map(function (t) { return h("span", { text: t }); })));
  }

  function render() {
    var out = items.filter(function (n) {
      if (topic.value && (n.topics || []).indexOf(topic.value) === -1) return false;
      if (source.value && n.source !== source.value) return false;
      if (kind.value && n.kind !== kind.value) return false;
      return !q.value || T.matches(n.title + " " + n.summary + " " + n.source, q.value);
    });
    count.textContent = T.plural(out.length, "headline") + (out.length === items.length ? "" : " of " + items.length);
    T.setParams({ q: q.value, topic: topic.value, source: source.value, kind: kind.value });
    var lastDay = "";
    T.paged(list, more, out, function (n) {
      var day = n.published.slice(0, 10), node = row(n);
      if (day === lastDay) return node;
      lastDay = day;
      var frag = document.createDocumentFragment();
      frag.append(h("li", { class: "day-row" }, h("h2", { class: "day", text: T.date(n.published) })), node);
      return frag;
    }, 60, "No headlines match. Clear a filter or try a different word.");
  }

  T.data("news").then(function (d) {
    items = d.items;
    const node=$("topics-now"),end=Date.parse(d.updated);
    const totals=new Map();
    const current=items.filter(n=>end-Date.parse(n.published)>=0 && end-Date.parse(n.published)<86400000);
    for(const n of current)for(const t of n.topics||[])totals.set(t,1+(totals.get(t)||0));
    const top=[...totals].sort((a,b)=>b[1]-a[1]).slice(0,6);
    if(top.length){
      node.hidden=false;
      node.append(h("h2",{text:"Coverage in the last 24 hours"}),
        h("p",{text:current.length+" headlines from "+new Set(current.map(n=>n.source)).size+" sources. A headline may cover several topics. Select a topic to view its recent coverage."}),
        h("div",{class:"news-topics"},top.map(([name,n])=>h("a",{text:name+" · "+n,href:"/news/?topic="+encodeURIComponent(name)}))));
    }
    T.fill(topic, T.unique([].concat.apply([], items.map(function (n) { return n.topics || []; }))), "All topics");
    T.fill(source, T.unique(items.map(function (n) { return n.source; })), "All sources");
    kind.replaceChildren(h("option", { value: "", text: "All types" }));
    Object.keys(KINDS).forEach(function (k) { kind.append(h("option", { value: k, text: KINDS[k] })); });
    q.value = T.param("q"); topic.value = T.param("topic"); source.value = T.param("source"); kind.value = T.param("kind");
    $("updated").textContent = "Refreshed " + T.ago(d.updated) + ".";
    [topic, source, kind].forEach(function (el) { el.addEventListener("change", render); });
    q.addEventListener("input", T.debounce(render));
    render();
  }).catch(function () { T.failed(list, "headlines"); more.hidden = true; });
})();
