(() => {
  'use strict';
  const T=window.TIS, h=T.h, $=id=>document.getElementById(id);
  const states=['confirmed','corroborated','reported','claimed','disputed'];
  const colours=['#12ae89','#3287c9','#8d98b3','#eda442','#e16c76'];
  const months='Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');
  const fields=['q','period','country','sector','type'];
  const regions=new Intl.DisplayNames(['en'],{type:'region'});
  const country=k=>/^[A-Z]{2}$/.test(k)?(regions.of(k)||k):k||'Location unknown';
  const n=v=>v.toLocaleString('en-GB');
  const label=s=>s[0].toUpperCase()+s.slice(1);
  const button=(text,onclick,props={})=>h('button',{text,onclick,...props});
  const pressed=(id,on)=>$(id).setAttribute('aria-pressed',String(!!on));
  const svg=(tag,props)=>{
    const el=document.createElementNS('http://www.w3.org/2000/svg',tag);
    Object.entries(props).forEach(([k,v])=>el.setAttribute(k,v));return el;
  };
  let rows,filtered,year,anchor,watch=new Set(),available=true;
  let mode=T.param('mode'),state=T.param('status'),ot=T.param('ot'),saved=T.param('saved'),org=T.param('org');
  if(!['strong','early'].includes(mode)) mode='';
  if(!states.includes(state)) state='';
  if(state) mode='';
  try {watch=new Set(JSON.parse(localStorage.getItem('tis-orgs')||'[]'));} catch {available=false;}
  function reset(){
    for(const key of fields) $(key).value='';
    mode=state=ot=saved=org='';
    year=anchor.slice(0,4);
  }
  function showOrg(name){reset();org=name;render();$('main').scrollIntoView();}
  function follow(name){
    watch.has(name)?watch.delete(name):watch.add(name);
    try {localStorage.setItem('tis-orgs',JSON.stringify([...watch]));}catch{available=false;}
    render();
  }
  const critical=new Set(['Energy & Utilities','Healthcare','Telecoms','Transportation','Manufacturing','Agriculture and Food Production','Water','Water & wastewater','Nuclear']);
  function relevant(i){
    return critical.has(i.sector)||/\b(substations?|electricity|power grid|water utilities|water treatment|wastewater|nuclear plant|oil and gas|industrial control systems|SCADA)\b/i.test([i.organisation,i.title,i.summary].join(' '));
  }
  function report(i){
    const name=i.organisation, sources=i.sources||[];
    const details=h('details',null,h('summary',{text:'Evidence and lessons · '+T.plural(sources.length,'source')}),
      h('p',{text:i.basis}),
      i.why_it_matters&&h('p',null,h('strong',{text:'Why it matters. '}),i.why_it_matters),
      i.threat_actor&&h('p',{text:'Claimed by or attributed to '+i.threat_actor}),
      (i.lessons||[]).length?h('ul',null,i.lessons.map(text=>h('li',{text}))):null,
      ot?h('p',{text:'Environment · '+(i.environment||'Unknown')+' / Operational impact · '+(i.operational_impact||'Unknown')+' / Recovery · '+(i.recovery_duration||'Unknown')}):null,
      ot?h('dl',null,...Object.entries({'Initial access':i.initial_access,'Physical consequences':i.physical_consequences,'MITRE ATT&CK':i.mitre_attack,'IEC 62443':i.iec62443,'NCSC CAF':i.ncsc_caf}).flatMap(([key,val])=>[h('dt',{text:key}),h('dd',{text:val||'Not assessed'})])):null,
      h('ol',null,sources.map(s=>h('li',null,T.ext(s.link,s.title||s.name), ' · '+s.name+' '+T.date(s.published,true)))),
      (i.history||[]).map(v=>h('p',{text:[T.date(v.date,true),v.status,v.note].filter(Boolean).join(' · ')})),
      h('small',{text:[i.id,...(i.duplicate_ids||[])].join(' · ')+(i.ai?' · AI-assisted summary':'')}));
    return h('li',{id:i.id},h('div',{class:'record sub'},T.status(i.status),i.type,i.sector,country(i.country),
      h('time',{text:T.date(i.first_reported,true)})),h('h3',{text:i.title}),h('p',{text:i.summary}),
      name?h('div',{class:'actions'},button(name+' · history',()=>showOrg(name),{class:'plain'}),
      button(watch.has(name)?'★ Unwatch':'☆ Watch',()=>follow(name),{class:'plain'})):null,details);
  }
  function drawMap(){
    const counts=new Map(),mapped=new Set(),dots=[];
    filtered.forEach(i=>counts.set(i.country,1+(counts.get(i.country)||0)));
    const max=Math.max(1,...T.earth.map(([k])=>counts.get(k)||0));
    const prompt=$('country').value?country($('country').value)+' · Select again to clear':'Select a country to filter';
    $('hint').textContent=prompt;
    const land=T.earth.map(([code,name,d,x,y])=>{
      const count=counts.get(code)||0;
      const weight=Math.log1p(count)/Math.log1p(max);
      const path=svg('path',{d,fill:count?'hsl('+(190-weight*30)+' 58% '+(29+weight*47)+'%)':'#28475c'});
      if(count){
        mapped.add(code);
        const dot=svg('circle',{cx:x,cy:y,r:2+weight*5,fill:'#fff2bc',stroke:'#132f3f','stroke-width':1.5});
        dots.push(dot);
        [dot,path].forEach(el=>{
          el.classList.add('active');
          const title=svg('title',{});title.textContent=name+' · '+n(count);el.append(title);
          el.onmouseenter=()=>$('hint').textContent=title.textContent;
          el.onmouseleave=()=>$('hint').textContent=prompt;
          el.onclick=()=>{$('country').value=$('country').value===code?'':code;render();};
        });
      }
      return path;
    });
    $('map').replaceChildren(...land,...dots);
    const placed=filtered.filter(i=>mapped.has(i.country)).length;
    $('coverage').textContent=n(placed)+' mapped · '+n(filtered.length-placed)+' unmapped';
  }
  function calendar(base){
    $('year').value=year;
    const bins=months.map(()=>0);
    base.forEach(i=>{if(i.first_reported.startsWith(year))bins[Number(i.first_reported.slice(5,7))-1]++;});
    const max=Math.max(1,...bins);
    $('months').replaceChildren(...bins.map((v,j)=>{
      const key=year+'-'+String(j+1).padStart(2,'0');
      const b=button('',()=>{$('period').value=key;render();},{class:'month',disabled:!v,'aria-pressed':String($('period').value===key)});
      const bar=svg('svg',{viewBox:'0 0 50 60',preserveAspectRatio:'none','aria-hidden':'true'});
      const height=v?Math.max(2,58*v/max):0;
      bar.append(svg('rect',{x:4,y:60-height,width:42,height,rx:4}));
      b.append(h('b',{text:n(v)}),bar,months[j]);return b;
    }));
  }
  function render(){
    const params=Object.fromEntries(fields.map(k=>[k,$(k).value]));
    const {period,sector,type,q}=params;
    $('refine').textContent='Filters · '+[$('period').selectedOptions[0]?.text,params.country,sector,type,q].filter(Boolean).join(' · ');
    if(location.protocol!=='file:')T.setParams({...params,period:period||'all',org,ot,saved,mode,status:state});
    pressed('ot',ot);pressed('saved',saved);
    $('saved').textContent='★ Watchlist ('+watch.size+')';
    $('modes').replaceChildren(...[['','All reports'],['strong','Confirmed + corroborated'],['early','Early warnings']].map(([k,title])=>
      button(title,()=>{mode=k;state='';render();},{'aria-pressed':String(!state&&mode===k)})));
    const context=$('context');context.replaceChildren();
    if(ot)context.append(h('p',{text:'Critical infrastructure candidates include sector and keyword matches. An incident affecting a supplier or operator does not establish OT disruption.'}));
    if(saved||!available)context.append(h('p',{text:available?'Watch organisations from a report. Your list stays in this browser.':'Storage unavailable. Watchlist changes last only for this session.'}));
    if(org)context.append(button(org+' ×',()=>{org='';render();}));
    if(state)context.append(button(label(state)+' ×',()=>{state='';render();}));
    const base=rows.filter(i=>
      (!org||org===i.organisation)&&(!saved||watch.has(i.organisation))&&(!ot||relevant(i))&&
      (!state||i.status===state)&&(!mode||(mode==='strong')===states.slice(0,2).includes(i.status))&&
      (!sector||sector===i.sector)&&(!type||type===i.type)&&(!params.country||params.country===i.country)&&
      (!q||T.matches([i.id,...(i.duplicate_ids||[]),i.organisation,i.title,i.summary,i.threat_actor,i.sector,i.type,i.why_it_matters].join(' '),q)));
    const cutoff=/^\d+d$/.test(period)?new Date(Date.parse(anchor)-(parseInt(period)-1)*86400000).toISOString().slice(0,10):null;
    filtered=base.filter(i=>cutoff?i.first_reported.slice(0,10)>=cutoff&&i.first_reported.slice(0,10)<=anchor:i.first_reported.startsWith(period));
    $('total').textContent=n(filtered.length);
    $('states').replaceChildren();$('stack').replaceChildren();
    states.forEach((s,j)=>{
      const v=filtered.filter(i=>i.status===s).length;
      const dot=h('i');dot.style.backgroundColor=colours[j];
      if(v){const segment=h('div');segment.style.flex=String(v);segment.style.backgroundColor=colours[j];$('stack').append(segment);}
      const b=button('',()=>{state=state===s?'':s;mode='';render();},{class:'state','aria-pressed':String(state===s)});
      b.append(dot,label(s),h('b',{text:n(v)}));$('states').append(b);
    });
    $('scope').textContent='Only confirmed reports have official acknowledgement. Claims may be disputed.';
    drawMap();calendar(base);
    $('notes').textContent=n(filtered.length)+' reports · Newest first · Dates use first public reporting (UTC)';
    T.paged($('reports'),$('next'),filtered,report,20,saved&&!watch.size?'Your watchlist is empty. Switch off Watchlist and select Watch under an organisation.':'No matching reports. Reset filters to see all records.');
    $('csv').disabled=$('json').disabled=!filtered.length;
  }
  function download(format){
    const keys=['id','organisation','first_reported','status','country','sector','type','title','summary','threat_actor','sources','duplicate_ids'];
    const cell=v=>'"'+String(v??'').replace(/^[\s]*[=+@-]/,"'$&").replace(/"/g,'""')+'"';
    const body=format==='json'?JSON.stringify(filtered):'\uFEFF'+[keys.join(','),...filtered.map(i=>keys.map(k=>cell(k==='sources'?(i.sources||[]).map(s=>s.link).join(' | '):i[k])).join(','))].join('\r\n');
    const url=URL.createObjectURL(new Blob([body],{type:format==='json'?'application/json':'text/csv;charset=utf-8'}));
    h('a',{href:url,download:'incident-reports.'+format}).click();setTimeout(()=>URL.revokeObjectURL(url),2000);
  }
  T.data('incidents').then(data=>{
    rows=data.incidents.sort((a,b)=>b.first_reported.localeCompare(a.first_reported));
    anchor=data.updated.slice(0,10);
    $('scan').textContent=(location.protocol==='file:'?'Offline snapshot':'Last scan')+' · '+T.date(data.updated,true)+' · '+data.updated.slice(11,16)+' UTC';
    const years=T.unique(rows.map(i=>i.first_reported.slice(0,4)).concat(anchor.slice(0,4))).reverse();
    years.forEach(y=>$('year').add(new Option(y,y)));
    T.fill($('period'),[],'All time');
    for(const v of [7,30,90,365])$('period').add(new Option('Last '+v+' days',v+'d'));
    for(const y of years){
      $('period').add(new Option(y,y));
      months.forEach((m,j)=>$('period').add(new Option(m+' '+y,y+'-'+String(j+1).padStart(2,'0'))));
    }
    for(const key of ['sector','type','country']){
      const vals=T.unique(rows.map(i=>i[key]));
      if(key==='country')vals.sort((a,b)=>country(a).localeCompare(country(b)));
      T.fill($(key),[],'All '+({country:'countries',type:'types',sector:'sectors'})[key]);
      vals.forEach(v=>$(key).add(new Option(key==='country'?country(v):v,v)));
    }
    fields.forEach(k=>{
      const el=$(k),v=T.param(k);
      el.value=k==='sector'&&v?T.sector(v):v;
      if(k==='period'&&!location.search)el.value='30d';
      if(el.selectedIndex===-1)el.selectedIndex=0;
      if(k==='q')el.oninput=T.debounce(render);
      else el.onchange=()=>{if(k==='period'&&/^\d{4}/.test(el.value))year=el.value.slice(0,4);render();};
    });
    year=/^\d{4}/.test($('period').value)?$('period').value.slice(0,4):anchor.slice(0,4);
    $('year').onchange=$('annual').onclick=()=>{year=$('year').value;$('period').value=year;render();};
    $('refine').onclick=()=> $('refine').setAttribute('aria-expanded',String($('refine').getAttribute('aria-expanded')!=='true'));
    $('ot').onclick=()=>{ot=ot?'':'1';render();};
    $('saved').onclick=()=>{saved=saved?'':'1';render();};
    $('reset').onclick=()=>{reset();render();};
    ['csv','json'].forEach(k=>$(k).onclick=()=>download(k));
    render();$('desk').hidden=false;
  }).catch(err=>{console.error(err);T.failed($('scan'),'incident explorer');});
})();
