// Keep catalogue events separate from research observations about attacks.
(() => {
  'use strict';
  const T=window.TIS,h=T.h,$=id=>document.getElementById(id);
  const day=s=>Date.parse((s||'').slice(0,10)+'T00:00:00Z')/86400000;
  const iso=d=>new Date(d*86400000).toISOString().slice(0,10);
  const fmt=d=>T.date(iso(d),true), num=x=>x.toLocaleString('en-GB');
  const pct=(n,d)=>d?Math.round(100*n/d)+'%':'—';
  const text=(tag,value,cls)=>h(tag,{text:value,class:cls}), p=s=>text('p',s),small=s=>text('p',s,'vnote');
  const button=(name,onclick)=>h('button',{type:'button',text:name,onclick,class:'vbutton'});
  const tile=(label,figure,detail)=>h('div',null,text('span',label),text('strong',figure),text('small',detail));
  const card=(tag,title,...kids)=>h('section',{class:'vcard'},text('span',tag,'vtag'),text('h3',title),...kids);
  const google=(path,name)=>T.ext('https://cloud.google.com/blog/topics/threat-intelligence/'+path,name);
  const tte=()=>google('time-to-exploit-trends-2023','Mandiant analysis');
  const median=values=>{
    const a=values.slice().sort((x,y)=>x-y),i=Math.floor(a.length/2);
    return a.length?(a[i]+a[Math.floor((a.length-1)/2)])/2:null;
  };
  const cisa=v=>v.cisa_added||((v.catalogs||['CISA']).includes('CISA')?v.added:'');
  const lag=v=>day(cisa(v))-day(v.published);
  const pre=v=>day(v.eu_reported)<day(v.eu_patched);
  const countBy=(rows,key)=>{
    const counts=new Map();
    for(const row of rows){const k=key(row)||'Unknown';counts.set(k,(counts.get(k)||0)+1);}
    return [...counts].sort((a,b)=>b[1]-a[1]);
  };
  function bars(rows){
    const max=Math.max(1,...rows.map(r=>r[1]));
    return h('div',{class:'vbars'},rows.map(([label,value])=>h('div',null,
      text('span',label),h('progress',{max,value,'aria-label':label}),text('b',num(value)))));
  }
  function timing(rows){
    const values=rows.map(lag).filter(Number.isFinite);
    const bins=[0,0,0,0,0,0];
    values.forEach(x=>bins[x<0?0:x===0?1:x<=7?2:x<=30?3:x<=365?4:5]++);
    return {bins,total:values.length,median:median(values),fast:bins[0]+bins[1]+bins[2]};
  }
  const range=(v,end,days)=>day(cisa(v))<=end&&day(cisa(v))>end-days;
  function publications(recent){
    // Both dates at the ends of a rolling seven-day window can be partial.
    const end=day(recent.updated);
    const days=Array.from({length:6},(_,i)=>end-6+i);
    const batches=days.map(d=>recent.items.filter(v=>day(v.published)===d));
    const values=batches.map(b=>b.length);
    const peak=values.indexOf(Math.max(...values)),group=batches[peak];
    const enough=values.every(x=>x>0)&&group.some(v=>v.publisher);
    const chart=bars(days.map((d,j)=>[fmt(d),values[j]]));
    const typical=median(values);
    const [source,n]=countBy(group,v=>v.publisher)[0]||['Unknown',0];
    const other=batches.filter((_,i)=>i!==peak).map(g=>g.filter(v=>v.publisher===source).length);
    const label=source==='chrome-cve-admin@google.com'?'Google Chrome':source;
    const hourly=countBy(group.filter(v=>v.publisher===source),v=>v.published.slice(11,13));
    const batch=hourly.length&&hourly[0][1]>=10&&hourly[0][1]>=n/2?
        hourly[0][1]+' of those '+n+' share the '+hourly[0][0]+':00 UTC publication hour. That concentration is consistent with batch reporting.':'';
    return card('NVD  /  Last six full UTC dates','What drove the publication peak?',
      enough?chart:small('Waiting for all six dates and publisher metadata. The feed may be incomplete.'),
      enough?p(fmt(days[peak])+' had '+num(group.length)+' high or critical CVEs against a six-day median of '+num(typical)+'. '+label+' accounted for '+n+' ('+pct(n,group.length)+'), versus a median of '+median(other)+' on the other dates.'):null,
      enough&&batch?p(batch):null,
      small('Release cycles, scoring delays and backfills can change counts. This measures publication volume, not detections on your systems.'),
      enough?button('Inspect peak day →',()=>api.open('new','date-'+iso(days[peak]))):null);
  }
  function draw(data){
    const days=+$('span').value,end=day(data.kev.updated)-1,all=data.kev.items;
    const now=all.filter(v=>range(v,end,days)),prior=all.filter(v=>range(v,end-days,days));
    const a=timing(now),b=timing(prior),diff=now.length-prior.length;
    const vendors=countBy(now,v=>v.vendor),old=new Map(countBy(prior,v=>v.vendor));
    const changes=vendors.map(([k,v])=>[k,v-(old.get(k)||0)]).sort((x,y)=>y[1]-x[1]);
    const [lead,delta]=changes[0]||['',0];
    const legacy=a.bins[5],ransom=now.filter(v=>v.ransomware).length;
    const medianText=x=>x===null?'—':num(x)+' d';
    T.setParams({tab:'brief',days:String(days)});
    const change=diff===0?'unchanged':(diff>0?'up ':'down ')+Math.abs(diff);
    const headline='CISA added '+now.length+' CVEs, '+change+' from the previous '+days+' days.';
    const msg=delta>0?lead+' rose from '+(old.get(lead)||0)+' to '+((old.get(lead)||0)+delta)+' listings, a leading increase. ':'';
    $('summary-v').replaceChildren(h('section',{class:'vhero'},
      text('span',fmt(end-days+1)+' – '+fmt(end)+'  /  CISA KEV','vtag'),
      text('h3',headline),p(msg+'Check which listed products are in use, starting with internet-facing systems and services that cannot tolerate disruption.'),
      h('div',{class:'vkpis'},tile('New listings',num(now.length),num(prior.length)+' previously'),
        tile('Listed within 7 days',pct(a.fast,a.total),a.fast+' of '+a.total+' dated CVEs, including earlier listings'),
        tile('Ransomware links',num(ransom),'Known use among these listings'),
        tile('Over a year old',num(legacy),'At listing, by CVE publication date')),
      button('Review these '+days+' days →',()=>api.open('kev','cisa-'+days))));
    const eu=all.filter(v=>v.eu_reported&&v.eu_patched),before=eu.filter(pre);
    const newItems=data.recent.items;
    const urgent=newItems.filter(v=>v.kev).length;
    const critical=newItems.filter(v=>v.severity==='Critical'&&v.vector==='Network').length;
    const bandLabels=['Before publication','Same date','1–7 days','8–30 days','31–365 days','Over 365 days'];
    const dated=a.total&&b.total;
    const lagCard=card('CISA  /  '+days+' days','How soon did CISA list them?',
      h('div',{class:'vcompare'},tile('Median gap',medianText(a.median),'Current window'),tile('Previous',medianText(b.median),'Prior '+days+' days')),
      bars(bandLabels.map((k,i)=>[k,a.bins[i]])),
      p(dated?'The share listed by day seven moved from '+pct(b.fast,b.total)+' to '+pct(a.fast,a.total)+'.':'Too few dated records to compare.'),
      small('CVE publication to CISA entry, including negative gaps. Date coverage '+a.total+'/'+now.length+' now and '+b.total+'/'+prior.length+' previously. A shorter gap can reflect faster reporting or a different product mix. It does not date the first attack.'),
      button('Inspect day seven or earlier →',()=>api.open('kev','fast-'+days)));
    const top=card('CISA  /  '+days+' days','Where to check exposure first',
      bars(vendors.slice(0,5)),small('Counts are per vendor, without adjustment for installed base. A listing can concern an old vulnerability.'),
      p(legacy+' listings were for CVEs published over a year earlier. Reconcile old exceptions and unsupported products with service owners.'),
      button('Review older CVEs →',()=>api.open('kev','old-'+days)));
    const zero=card('Zero-days  /  Independent research','When exploitation precedes a fix',
      h('div',{class:'vcompare'},tile('2025 zero-days','90','Tracked by Google GTIG'),tile('Enterprise','43','Software and appliances')),
      bars([['Enterprise · 2024',36],['Enterprise · 2025',43]]),
      p('GTIG counts exploitation in the wild before a public patch. The enterprise increase makes appliance logging and tested mitigation plans especially valuable.'),
      google('2025-zero-day-review','GTIG annual review ↗'),
      text('h4','EU reports before patch availability'),
      small(data.kev.eu_updated?before.length+' of '+eu.length+' EU entries with both dates had an earlier report than patch date. These are candidates for validation. Time zones and revisions matter. EU feed checked '+T.date(data.kev.eu_updated,true)+'.':'EU dates unavailable. No zero-day count is inferred from CISA dates.'),
      before.length?button('Inspect date pairs →',()=>api.open('kev','prepatch')):null);
    const research=card('Observed attacks  /  Research benchmarks','Has time to exploitation fallen?',
      h('div',{class:'vtime'},[['2018–19',63],['2021–22',32],['2023',5],['2025',-7]].map(([k,v])=>{
        const line=h('span',{class:'vaxis'}),bar=h('i');
        bar.style.width=(Math.abs(v)/80*100)+'%';
        bar.style.left=((10+Math.min(0,v))/80*100)+'%';
        if(v<0)bar.className='vnegative';
        line.append(bar);
        return h('div',null,text('span',k),line,text('b',v+' d'));
      })),
      small('Mean days relative to public patch release. Negative means earlier.'),
      p('Mandiant’s estimated mean moved ahead of patch release in its 2025 research. A negative value means exploitation preceded the fix on average in that sample.'),
      small('Selected studies, separate samples. The 2023 mean excluded 15 outliers and would otherwise have been 47 days. More observed zero-days, better visibility and differences in how easily flaws can be exploited may affect the result. These averages cannot set a safe patch window.'),
      h('div',{class:'vlinks'},tte(),google('m-trends-2026','M-Trends 2026 ↗')),
      text('h4','Disclosure vs observed exploitation'),
      p('Ivanti · CVE-2025-0282'),small('Activity observed from mid-December 2024, before disclosure on 8 January 2025. Review earlier logs when applying a fix.'),
      google('ivanti-connect-secure-vpn-zero-day','Ivanti case study ↗'),
      p('WooCommerce · CVE-2023-28121'),small('Disclosed 23 March 2023. First known exploitation on 14 July, 113 days later. Keep older exposures in scope. See the Mandiant analysis above.'));
    const triage=card('Technical priorities  /  Rolling seven days','What needs investigation?',
      p(num(newItems.length)+' high or critical CVEs in the NVD feed. '+urgent+' also appear in a known exploited catalogue. '+critical+' have critical CVSS severity and a network attack vector. Groups may overlap.'),
      small('EPSS available for '+num(newItems.filter(v=>v.epss!=null).length)+' records. Missing scores do not indicate low risk. Network vector alone does not prove public exposure.'),
      h('div',{class:'vlinks'},button('Known exploited →',()=>api.open('new','known')),button('Critical network →',()=>api.open('new','network'))),
      text('h4','Decisions for service owners'),
      p('Confirm affected versions and reachability. For exposed matches, assign an owner, follow the vendor advisory and check for compromise. Verify the fix and record residual risk.'),
      small('For OT, agree on safe compensating controls with operations, validate changes in a representative environment and schedule the approved outage. Track unmitigated service exposure separately.'));
    $('vgrid').replaceChildren(publications(data.recent),lagCard,top,triage,research,zero);
    $('vgrid').append(h('details',{class:'vcard vfull'},h('summary',{text:'Sources, coverage and calculation rules'}),
      p('CISA comparisons use equal, consecutive windows ending the day before the last successful CISA refresh, in UTC. Each CVE counts once. Day seven includes listings before or on the CVE publication date. Ransomware flags can change retrospectively.'),
      p('NVD records use CVSS 4.0, then 3.1 or 3.0, with a score of 7 or higher. Some publications lack scores. The named source is a reporting identifier, not necessarily the product vendor. Tied peaks use the earliest date.'),
      p('Public reports do not measure your estate, remediation performance or scanning coverage. Compare internal spikes against unique assets scanned, credential success, new checks and reopened findings.'),
      h('div',{class:'vlinks'},T.ext('https://www.cisa.gov/known-exploited-vulnerabilities-catalog','CISA KEV'),T.ext('https://github.com/enisaeu/CNW/tree/main/eukev','EU KEV'),T.ext('https://nvd.nist.gov/vuln/data-feeds','NVD'),T.ext('https://www.cve.org/','CVE'),T.ext('https://www.first.org/epss/','FIRST EPSS'),h('a',{href:'/blog/how-to-read-a-vulnerability/',text:'Terminology'}))));
  }
  function queue(data,kev,render){
    const end=day(data.kev.updated)-1;
    const options=kev?[
      ['cisa-30','CISA · 30 days',v=>range(v,end,30)],
      ['prepatch','EU report before fix',pre],
      ['older','Over a year at listing',v=>lag(v)>365],
      ['due','CISA due in 14 days',v=>day(v.due)>=Math.floor(Date.now()/86400000)&&day(v.due)<=Math.floor(Date.now()/86400000)+14]
    ]:[
      ['known','Known exploited',v=>v.kev],
      ['network','Critical network',v=>v.severity==='Critical'&&v.vector==='Network'],
      ['epss','Top 5% EPSS',v=>v.epss_pct!=null&&v.epss_pct>=.95]
    ];
    const focus=api.focus;
    const match=/^(old|fast|cisa)-(30|90|365)$/.exec(focus);
    if(kev&&match&&focus!=='cisa-30')options.push([focus,(match[1]==='old'?'Older CVEs':match[1]==='fast'?'By day seven':'CISA')+' · '+match[2]+' days',v=>range(v,end,+match[2])&&(match[1]==='fast'?lag(v)<=7:match[1]!=='old'||lag(v)>365)]);
    if(!kev&&/^date-\d{4}-\d{2}-\d{2}$/.test(focus))options.push([focus,focus.slice(5),v=>v.published.startsWith(focus.slice(5))]);
    options.unshift(['','All',()=>true]);
    const selected=options.find(x=>x[0]===focus)||options[0];
    api.focus=selected[0];
    $('quick').replaceChildren(...options.map(([k,title])=>{
      const b=button(title,()=>{api.focus=k;render();});b.setAttribute('aria-pressed',String(k===api.focus));return b;
    }));
    $('guide').textContent=kev?'Check applicability and exposure first. Verify vendor mitigations and review logs for earlier compromise. Listing dates record agency action, not first attacks. Age filters use CISA dates.':'Sorted by known exploitation, then priority, EPSS and CVSS. Confirm the product version and local impact before assigning work.';
    return selected[2];
  }
  function csv(rows){
    const cols=['cve','vendor','product','publisher','name','description','severity','score','vector','published','added','cisa_added','eu_reported','eu_patched','catalogs','kev','ransomware','epss','epss_pct','due','action','record'];
    const cell=x=>'"'+String(x??'').replace(/^\s*[=+@-]/,"'$&").replace(/"/g,'""')+'"';
    const lines=rows.map(v=>cols.map(k=>cell(k==='record'?'https://www.cve.org/CVERecord?id='+v.cve:k==='cisa_added'?cisa(v):k==='kev'?v.kev??!!v.added:v[k])).join(','));
    const url=URL.createObjectURL(new Blob(['\uFEFF'+[cols.join(','),...lines].join('\r\n')],{type:'text/csv;charset=utf-8'}));
    h('a',{href:url,download:'vulnerability-review.csv'}).click();setTimeout(()=>URL.revokeObjectURL(url),2000);
  }
  const api=T.briefing={draw,queue,csv,focus:T.param('focus'),timing};
})();
