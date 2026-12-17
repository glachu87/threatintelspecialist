"""Keep observed NVD records by publication month, plus compact daily snapshots."""
from pathlib import Path
from collections import Counter
from datetime import date, timedelta
import json
import re


def read(file, initial):
    if not file.exists():
        return initial
    return json.loads(file.read_text(encoding='utf-8'))


def write(file, data):
    file.parent.mkdir(exist_ok=True,parents=True)
    temp=file.with_suffix('.tmp')
    temp.write_text(json.dumps(data,ensure_ascii=False,separators=(',',':'))+'\n',encoding='utf-8')
    temp.replace(file)


def retain(root, feed, recovered=False):
    folder=Path(root)/'cve-history'
    index=read(folder/'index.json',{'months':{},'recovered_scans':[]})
    recent=feed['recent']
    stamp=recent.get('updated')
    if not stamp:
        return
    seen=stamp[:10]
    if recovered and stamp not in index['recovered_scans']:
        index['recovered_scans'].append(stamp)
    lookup=read(folder/'lookup.json',{})
    groups={}
    for v in recent['items']:
        month=v.get('published','')[:7]
        if not re.fullmatch(r'\d{4}-(0[1-9]|1[0-2])',month):
            continue
        if not re.fullmatch(r'CVE-\d{4}-\d{4,}',v['cve']):
            continue
        groups.setdefault(month,[]).append(v)
        lookup[v['cve']]=month
    for month,items in groups.items():
        file=folder/(month+'.json')
        old={v['cve']:v for v in read(file,[])}
        for v in items:
            key=v['cve']
            prev=old.get(key,{})
            if prev.get('last_seen','')>seen:
                continue
            item={k:v[k] for k in ('cve','published','severity','score','vector','cvss_version','description','publisher') if k in v}
            item['first_seen']=prev.get('first_seen',seen)
            item['last_seen']=seen
            item['recovered']=prev.get('recovered',recovered)
            if v.get('epss') is not None:
                item.update(epss=v['epss'],epss_seen=seen)
            elif 'epss' in prev:
                item.update(epss=prev['epss'],epss_seen=prev['epss_seen'])
            old[key]=item
        rows=sorted(old.values(),key=lambda v:(v['published'],v['cve']),reverse=True)
        write(file,rows)
        index['months'][month]={'count':len(rows),'critical':sum(v['severity']=='Critical' for v in rows),
            'earliest':rows[-1]['published'][:10],'latest':rows[0]['published'][:10]}
    write(folder/'lookup.json',lookup)
    index['updated']=stamp
    write(folder/'index.json',index)


def overview(root,feed,incidents,news,status):
    stamp=status['updated']
    today=date.fromisoformat(stamp[:10])
    def window(rows,key,offset=0):
        start=(today-timedelta(days=6+offset)).isoformat()
        stop=(today-timedelta(days=offset)).isoformat()
        return [v for v in rows if start<=v.get(key,'')[:10]<=stop]
    kev=feed['kev']['items']
    recent=feed['recent']['items']
    def period(offset):
        inc=window(incidents,'first_reported',offset)
        strong=[i for i in inc if i['status'] in ('confirmed','corroborated')]
        k=window(kev,'added',offset)
        return dict(incidents=len(inc),states=dict(Counter(i['status'] for i in inc)),
                    sectors=dict(Counter(i['sector'] for i in strong if i['sector']!='Unknown').most_common(5)),
                    sector_known=sum(i['sector']!='Unknown' for i in strong),
                    exploited=len(k),vendors=dict(Counter(i['vendor'] for i in k if i['vendor']).most_common(4)))
    sources=status['apis']+status['feeds']
    failed=[i['name'] for i in sources if not i['ok']]
    counts=period(0)
    stats=read(Path(root)/'observations.json',{})
    stats[stamp[:10]]=dict(checked=stamp,incident_total=len(incidents),evidence=dict(Counter(i['status'] for i in incidents)),
        kev_total=len(kev),nvd_window=len(recent),news_window=len(news['items']),failed=failed,
        kev_updated=feed['kev'].get('updated'),nvd_updated=feed['recent'].get('updated'))
    write(Path(root)/'observations.json',stats)
    def take(rows,keys):
        return [{k:i.get(k) for k in keys.split()} for i in rows]
    # Keep the landing page independent of the full incident and vulnerability downloads.
    latest=sorted(incidents,key=lambda i:i['first_reported'],reverse=True)
    out=dict(updated=stamp,current=counts,previous=period(7),source_count=len(sources),failed=failed,
             start=(today-timedelta(days=6)).isoformat(),incident_total=len(incidents),
             kev_updated=feed['kev'].get('updated'),nvd_updated=feed['recent'].get('updated'),
             news=take(news['items'][:8],'title link source published'),
             exploited=take(kev[:6],'cve name vendor product added ransomware'),
             incidents=take(latest[:6],'id status title first_reported type'),
             verified=take([i for i in latest if i['status'] in ('confirmed','corroborated')][:6],'id status title first_reported type'),
             known=sum(bool(i['kev']) for i in recent),critical=sum(i['severity']=='Critical' and i['vector']=='Network' for i in recent))
    write(Path(root)/'today.json',out)
