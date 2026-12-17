from scripts.tracking import read, retain
from scripts import build_data
from pathlib import Path
import tempfile,unittest

class TrackingTests(unittest.TestCase):
    def test_old_records_survive_and_scores_keep_their_dates(self):
        with tempfile.TemporaryDirectory() as root:
            f=Path(root)/'cve-history'
            item=dict(cve='CVE-2026-1234',published='2026-11-30',epss=.04,severity='High')
            d={'recent':dict(items=[item],updated='2026-12-01')}
            retain(root,d,True)
            del item['epss']
            d['recent']['updated']='2026-12-02'
            retain(root,d)
            d['recent']=dict(items=[],updated='2026-12-11')
            retain(root,d)
            record,=read(f/'2026-11.json',[])
            self.assertEqual(record['epss_seen'],'2026-12-01')
            self.assertEqual(record['last_seen'],'2026-12-02')
            self.assertEqual(read(f/'lookup.json',{})[item['cve']],'2026-11')
            self.assertTrue(record['recovered'])

    def test_news_retention(self):
        now=build_data.iso(build_data.now_utc())
        data={'items':[dict(id=str(i),published=now) for i in range(725)]}
        self.assertEqual(len(build_data.collect_news([],data,{'feeds':[]})['items']),725)

    def test_export_protection(self):
        with tempfile.TemporaryDirectory() as root:
            path=str(Path(root)/'test.csv')
            build_data.save_incidents_csv(path,[dict(title=' =1+2')])
            self.assertIn("' =1+2",Path(path).read_text())

    def test_guid_as_permalink(self):
        raw=b"""<rss><channel>
          <item><title>Cyber news</title><guid>https://example.org/press</guid></item>
          <item><title>Ignored</title><guid isPermaLink="false">https://example.org/id</guid></item>
          <item><title>Ignored</title><guid>javascript:void(0)</guid></item>
          <item><title>Actual link</title><link>https://example.org/a</link><guid>https://example.org/b</guid></item>
        </channel></rss>"""
        self.assertEqual([i['link'] for i in build_data.parse_feed(raw)],['https://example.org/press','https://example.org/a'])
