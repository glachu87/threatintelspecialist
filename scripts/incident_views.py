"""Shared public view. Preserve original data in the collector's JSON."""
COUNTRIES = set('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW'.split())
ALIASES = {'Energy & utilities':'Energy & Utilities','Finance':'Financial Services',
           'Transport':'Transportation','Not Found':'Unknown','Other':'Unknown',
           'Government & Defense':'Government & Defence'}

def public_rows(data):
    seen = {}
    rows = []
    for source in data:
        row = dict(source)
        if row.get('country') and row['country'] not in COUNTRIES:
            row['raw_country'], row['country'] = row['country'], ''
        row['sector'] = ALIASES.get(row.get('sector'), row.get('sector')) or 'Unknown'
        sources = row.get('sources', [])
        prefix = 'https://ago.vermont.gov/document/'
        if sources and (sources[0].get('link') or '').startswith(prefix) and sources[0].get('title') == row['title']:
            sources = [s for s in sources if not (s.get('link') or '').startswith(prefix) or s.get('title') == row['title']]
            row['sources'] = sources
        links = tuple(sorted(s['link'] for s in sources if s.get('link')))
        key = (row['title'].strip().lower(),row['first_reported'][:10],row['status'],links)
        if links and key in seen:
            seen[key].setdefault('duplicate_ids',[]).append(row['id'])
            continue
        seen[key] = row
        rows.append(row)
    return rows
