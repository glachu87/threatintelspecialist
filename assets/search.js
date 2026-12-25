(function () {
  "use strict";
  var T = window.TIS, h = T.h;
  var out = document.getElementById("results"), q = T.param("q").trim();
  var box = document.getElementById("q");
  box.value = q;
  if (!q) { out.replaceChildren(h("p", { class: "empty", text: "Type a company, product, CVE number or topic above." })); return; }
  document.title = "“" + q + "” — search — Threat Intel Specialist";

  function get(name) { return T.data(name).catch(function () { return null; }); }
  function section(title, href, items, render) {
    if (!items.length) return null;
    return h("section", { class: "lane" },
      h("div", { class: "lane-head" }, h("h2", { text: title + " (" + items.length + ")" }), h("a", { href: href, text: "Open in " + title })),
      h("ul", { class: "rows" }, items.slice(0, 8).map(render)));
  }

  Promise.all([get("incidents"), get("vulnerabilities"), get("news"), get("posts"), get("cve-history/index"),/^CVE-\d{4}-\d{4,}$/i.test(q)?get("cve-history/lookup"):{}]).then(function (r) {
    function vulnerability(v){
        return h("li", null,
          h("p", { class: "row-title" }, h("a", { href: "/vulnerabilities/?q=" + encodeURIComponent(v.cve), text: v.name || v.description.slice(0, 110) })),
          h("p", { class: "meta" }, h("span", { class: "cve", text: v.cve }), v.added ? h("span", { class: "flag danger", text: "Known exploitation" }) : h("span", { text: v.severity + " " + v.score })));
    }
    var e = encodeURIComponent(q);
    var inc = (r[0] ? r[0].incidents : []).filter(function (i) { return T.matches([i.id, ...(i.duplicate_ids||[]),i.title, i.organisation, i.summary, i.type, i.threat_actor,i.sector,i.country,i.why_it_matters].join(" "), q); });
    var kev = (r[1] ? r[1].kev.items : []).filter(function (v) { return T.matches([v.cve, v.name, v.vendor, v.product, v.description].join(" "), q); });
    var recent = (r[1] ? r[1].recent.items : []).filter(function (v) { return T.matches(v.cve + " " + v.description, q); });
    var news = (r[2] ? r[2].items : []).filter(function (n) { return T.matches(n.title + " " + n.summary, q); });
    var posts = (r[3] ? r[3].posts : []).filter(function (p) { return T.matches(p.title + " " + p.summary + " " + (p.tags || []).join(" "), q); });
    const matches=new Set(kev.map(v=>v.cve));
    recent=recent.filter(v=>!matches.has(v.cve));
    const months=Object.keys(r[4]?.months||{}).sort().reverse();
    const exact=r[5]?.[q.toUpperCase()];
    var general = [
      {title: "The Pendulum Wave", href: "/general/pendulum-wave/", tags: "General physics science interactive animation waves pendulums motion time gravity swing strings experiments kids"},
      {title: "What if Earth changed?", href: "/general/lightpath/what-if/", tags: "General Lightpath What if simulator experiments spin orbit astronomy science tides Moon sunlight days Earth planets kids"},
      {title: "Lightpath — A Journey Through Space", href: "/general/lightpath/", tags: "General astronomy science stars planets sun moon earth solar system galaxies galaxy universe milky way space interactive atlas kids"}
    ].filter(function (item) { return T.matches(item.title + " " + item.tags, q); });
    var total = general.length + inc.length + kev.length + recent.length + news.length + posts.length + (exact&&!kev.length&&!recent.length?1:0);
    out.replaceChildren(
      h("p", { class: "count", text: total ? T.plural(total, "result") + " for “" + q + "”" : "" }),
      r.some(i=>!i)?h("p",{class:"note",text:"Some sources could not be loaded. Results may be incomplete."}):null,
      exact?h("p",{class:"jump-links"},h("a",{href:"/vulnerabilities/history/?month="+exact+"&q="+e,text:"Archived record · "+q.toUpperCase()+" · "+exact})):null,
      !exact&&months.length?h("details",{class:"topic-box",open:!total||/^CVE-/i.test(q)},
        h("summary",{text:"Also search the high and critical CVE archive by publication month"}),
        h("div",{class:"jump-links"},months.map(m=>h("a",{text:m,href:"/vulnerabilities/history/?month="+m+"&q="+e})))):null,
      section("General", "/general/", general, function (item) {
        return h("li", null, h("p", { class: "row-title" }, h("a", { href: item.href, text: item.title })));
      }),
      section("Incidents", "/incidents/?q=" + e, inc, function (i) {
        return h("li", { class: "incident" }, T.status(i.status), h("div", null,
          h("p", { class: "row-title" }, h("a", { href: "/incidents/?q=" + encodeURIComponent(i.id), text: i.title })),
          h("p", { class: "meta" }, h("span", { text: i.type }), h("span", { text: T.date(i.first_reported, true) }))));
      }),
      section("Known exploited", "/vulnerabilities/?tab=kev&q=" + e, kev, vulnerability),
      section("Recent CVEs", "/vulnerabilities/?tab=new&q=" + e, recent, vulnerability),
      section("News", "/news/?q=" + e, news, function (n) {
        return h("li", null, h("p", { class: "row-title" }, T.ext(n.link, n.title)),
          h("p", { class: "meta" }, h("span", { text: n.source }), h("span", { text: T.ago(n.published) })));
      }),
      section("Blog", "/blog/", posts, function (p) {
        return h("li", null, h("p", { class: "row-title" }, h("a", { href: T.local(p.url), text: p.title })), h("p", { class: "meta" }, h("span", { text: T.date(p.date, true) })));
      }),
      total ? null : h("p", { class: "empty" }, "Nothing found for “" + q + "”. Check the spelling, or try a shorter term such as a company or product name. Coverage varies. News spans up to 45 days. Try the CVE archive for older records."));
  });
})();
