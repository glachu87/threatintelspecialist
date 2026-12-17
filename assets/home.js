(() => {
  'use strict';
  const T=window.TIS,h=T.h,$=id=>document.getElementById(id);
  const txt=(tag,text,cls)=>h(tag,{text,class:cls});
  const link=(href,text)=>h('a',{href,text});

  const number=n=>n.toLocaleString('en-GB');
  T.data('today').then(d=>{
    const a=d.current,b=d.previous,states=['confirmed','corroborated','reported','claimed','disputed'];
    const latest=d.start+' to '+d.updated.slice(0,10);
    $('today-date').textContent='Weekly briefing  /  '+latest;
    $('fresh').textContent=(d.source_count-d.failed.length)+'/'+d.source_count+' sources responding · '+T.ago(d.updated);
    $('fresh').title=d.failed.join(', ')||'All monitored sources responded';
    $('asof').textContent='Seven UTC dates including today, compared with the previous seven. Today is partial. '+(T.daysSince(d.updated)>0.25?'Refresh delayed. Check source status. ':'')+(d.failed.length?'Unavailable at last check: '+d.failed.join(', ')+'.':'');
    const change=a.incidents-b.incidents;
    const strong=o=>(o.states.confirmed||0)+(o.states.corroborated||0);
    const size=strong(a),lead=Object.entries(a.sectors)[0];
    $('brief').textContent='Incident reports '+(change===0?'held steady at '+a.incidents:(change>0?'rose':'fell')+' from '+b.incidents+' to '+a.incidents)+'. '+(a.states.claimed||0)+' are unverified claims. '+size+' have official acknowledgement or independent corroboration, compared with '+strong(b)+' previously.';
    const tile=(title,v,previous,href)=>h('a',{href},txt('span',title),txt('b',number(v)),txt('small',number(previous)+' previously →'));
    const sectors=lead?lead[0]+' accounts for '+lead[1]+' of '+a.sector_known+' confirmed or corroborated reports with a known sector. '+(size-a.sector_known)+' lack a sector.':'Sector coverage is insufficient for comparison.';
    const strip=h('div',{class:'evidence-strip','aria-hidden':'true'});
    const labels=h('div',{class:'evidence-labels'});
    for(const key of states){
      const n=a.states[key]||0;
      if(n){const band=h('i');band.style.flex=String(n);band.style.backgroundColor='var(--'+key+')';strip.append(band);}
      const tag=link('/incidents/?period=7d&status='+key,key+' '+n);
      tag.style.borderColor='var(--'+key+')';labels.append(tag);
    }
    $('pulse').replaceChildren(h('div',{class:'pulse-row'},
      tile('Incident reports',a.incidents,b.incidents,'/incidents/?period=7d'),
      tile('Confirmed',a.states.confirmed||0,b.states.confirmed||0,'/incidents/?period=7d&status=confirmed'),
      tile('Exploited CVEs listed',a.exploited,b.exploited,'/vulnerabilities/?tab=kev&focus=week')),
      strip,labels,h('div',{class:'priorities'},
        h('div',null,txt('b','Risk owners'),txt('p',sectors+' Check supplier dependencies before drawing conclusions about your own exposure.')),
        h('div',null,txt('b','Security teams'),txt('p',d.known+' recent high or critical CVEs also appear in exploited catalogues. Check those first. '+d.critical+' critical CVEs have a network vector. These groups can overlap.'))));
    function reports(strongOnly){
      const rows=strongOnly?d.verified:d.incidents;
      $('home-incidents').replaceChildren(...rows.map(i=>h('li',{class:'incident'},T.status(i.status),h('div',null,
        h('p',{class:'row-title'},link('/incidents/?q='+encodeURIComponent(i.id),i.title)),txt('p',i.type+' · '+T.date(i.first_reported,true),'meta')))));
      if(!rows.length)$('home-incidents').append(txt('li','No records in this view.'));
      document.querySelectorAll('#home-switch button').forEach((btn,j)=>{btn.setAttribute('aria-pressed',String(strongOnly===(j===0)));btn.onclick=()=>reports(j===0);});
    }
    reports(true);
    $('home-news').replaceChildren(...d.news.map(n=>h('li',null,h('p',{class:'row-title'},T.ext(n.link,n.title)),txt('p',n.source+' · '+T.ago(n.published),'meta'))));
    $('home-kev').replaceChildren(...d.exploited.map(v=>h('li',null,h('p',{class:'row-title'},link('/vulnerabilities/?q='+encodeURIComponent(v.cve),v.name||v.vendor+' '+v.product)),txt('p',v.cve+' · '+T.date(v.added,true)+(v.ransomware?' · Ransomware link':''),'meta'))));
  }).catch(()=>{T.failed($('brief'),'briefing');for(const id of ['home-kev','home-news','home-incidents'])$(id).replaceChildren(txt('li','Open the full section for details.'));});
  T.data('posts').then(d=>$('home-posts').replaceChildren(...d.posts.slice(0,4).map(v=>h('li',null,link(T.local(v.url),v.title),txt('p',v.minutes+' min read','meta'))))).catch(()=>T.failed($('home-posts'),'guides'));
})();
