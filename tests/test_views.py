import unittest
from scripts.incident_views import public_rows

class PublicViewTests(unittest.TestCase):
    def setUp(self):
        self.row = dict(id='a', title='Notice',first_reported='2026-11-01',
                        sector='Energy & utilities',status='reported',sources=[dict(link='https://example.org/1')])

    def test_exact_duplicate(self):
        rows=public_rows([self.row,dict(self.row,id='b')])
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['duplicate_ids'],['b'])
        self.assertEqual(rows[0]['sector'],'Energy & Utilities')
        self.assertNotIn('duplicate_ids',self.row)

    def test_different_evidence(self):
        self.assertEqual(len(public_rows([self.row,dict(self.row,id='b',status='confirmed')])),2)

    def test_no_sources(self):
        self.assertEqual(len(public_rows([dict(self.row,sources=[]),dict(self.row,id='b',sources=[])])),2)

    def test_unrelated_notices(self):
        from scripts.build_data import same_incident, now_utc
        a = 'Alpha Data Breach Notice to Consumers'
        b = 'Beta Data Breach Notice to Consumers'
        self.assertFalse(same_incident(dict(self.row,title=a),b,None,now_utc()))
        sources = [dict(title=t,link='https://ago.vermont.gov/document/'+t) for t in (a,b)]
        rows = public_rows([dict(self.row,title=a,sources=sources)])
        self.assertEqual(rows[0]['sources'],sources[:1])
