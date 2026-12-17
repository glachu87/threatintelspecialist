"""Generate indexable, source-linked summaries. Run after build_posts and build_data."""
from pathlib import Path
from collections import defaultdict, Counter
from html import escape
from urllib.parse import urlencode
import calendar, json, re
from incident_views import public_rows

ROOT=Path(__file__).resolve().parents[1]
BASE='https://www.threatintelspecialist.com'
FOLDER=ROOT/'incidents/archive'
HEADER=(ROOT/'incidents/index.html').read_text(encoding='utf-8').split('<main')[0]

def page(path,title,body):
    dest=FOLDER/path
    dest.mkdir(parents=True,exist_ok=True)
    url=BASE+'/incidents/archive/'+(path+'/' if path else '')
    header=HEADER.replace(BASE+'/incidents/',url)
    header=re.sub(r'<title>.*?</title>', '<title>'+escape(title)+' | Threat Intel Specialist</title>',header)
    header=re.sub(r'property="og:title" content="[^"]*"', 'property="og:title" content="'+escape(title)+'"',header)
    html=header+'<main id="main" class="wrap"><a href="/incidents/">← Incident explorer</a> · <a href="/incidents/archive/">All archives</a><h1 class="archive-title">'+escape(title)+'</h1>'+body+'</main><footer id="site-footer"></footer><script src="/assets/site.js"></script></body></html>'
    (dest/'index.html').write_text(html,encoding='utf-8')
    return url

def build():
    groups=defaultdict(list)
    rows=public_rows(json.loads((ROOT/'data/incidents.json').read_text(encoding='utf-8'))['incidents'])
    for i in sorted(rows,key=lambda x:x['first_reported'],reverse=True):
        date=i['first_reported']
        for k,v in [('period',date[:4]),('period',date[:7]),('sector',i['sector']),('type',i['type']),('country',i.get('country'))]:
            if v and re.fullmatch(r'[A-Za-z0-9 &.-]+',v) and v!='Unknown':
                groups[k,v].append(i)
    links=defaultdict(list)
    urls=[]
    for (key,v),group in sorted(groups.items(),reverse=True):
        slug=re.sub('[^a-z0-9]+','-',v.lower()).strip('-')
        if not slug: continue
        name=v
        category={'country':'Countries by code','sector':'Sectors','period':'Years','type':'Incident types'}[key]
        path=key+'/'+slug
        if key=='period':
            path=v[:4]
            if len(v)==7:
                month=calendar.month_name[int(v[-2:])]
                path+='/'+month.lower()
                name=month+' '+v[:4]
                category='Months in '+v[:4]
        links[category].append(f'<a href="/incidents/archive/{path}/">{escape(name)} · {len(group):,}</a>')
        counts=Counter(i['status'] for i in group)
        body='<p class="archive-copy">'+f'{len(group):,} reports grouped by first report date. '+ ' · '.join(f'{c:,} {escape(k)}' for k,c in sorted(counts.items()))+'. Claims are unverified.</p>'
        body+='<a href="/incidents/?'+urlencode({key:v})+'">Explore all matching records →</a>'
        body+='<h2 class="archive-group">Latest reports</h2><ul id="reports">'
        for i in group[:12]:
            body+='<li>'+escape(i['first_reported'][:10]+' · '+i['status'].upper())+'<h3><a href="/incidents/?'+urlencode({'q':i['id']})+'">'+escape(i['title'])+'</a></h3></li>'
        urls.append(page(path,'Cyber incident reports · '+name,body+'</ul>'))
    body='<p>Browse public reporting by first report date, sector, type or location. A report may be an unverified claim.</p>'
    for title in sorted(links,key=lambda s:(0 if s=='Years' else 1 if s.startswith('Months') else 2,s)):
        items=links[title]
        if title!='Years' and not title.startswith('Months'):items.reverse()
        body+='<h2 class="archive-group">'+title+'</h2><div class="archive-links">'+''.join(items)+'</div>'
    urls.append(page('','Incident archive',body))
    sitemap=ROOT/'sitemap.xml'
    lines=[line for line in sitemap.read_text().splitlines() if '/incidents/archive/' not in line and '</urlset>' not in line]
    sitemap.write_text('\n'.join(lines+[f'  <url><loc>{url}</loc></url>' for url in sorted(urls)]+['</urlset>','']),encoding='utf-8')
    print(len(urls),'archive pages built')

if __name__=='__main__':
    build()
