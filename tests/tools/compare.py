"""Vergelijkt de oorspronkelijke dataset (back-up) met de dataset na MSRC-bundeling. Argumenten: <orig data dir> <nieuwe data dir>"""
import sys,json,collections,pathlib
O,N=map(pathlib.Path,sys.argv[1:3]); sys.path.insert(0,str(pathlib.Path(sys.argv[3])/'pipeline')); import msrc
P=msrc.load_config()['urlPrefix']
def allarts(D):
    r=[]
    for f in [D/'index.json',*sorted(D.glob('archive-*.json'))]: r+=json.load(open(f))['articles']
    return r
full=lambda D,i: json.load(open(D/'articles'/f'{i}.json'))
orig=allarts(O); new=allarts(N)
origM=[full(O,a['id']) for a in orig if len(a['sources'])==1 and a['sources'][0]['url'].startswith(P)]
B=[a for a in new if a.get('kind')=='bundel']
items={}
for b in B:
    fb=full(N,b['id'])
    for i in fb['bundle']['items']: items[i['cve']]=i
newids={a['id'] for a in new}; cves=lambda a:msrc.cve_of(a['sources'][0]['url'])
print("A. oorspronkelijke MSRC-artikelen:",len(origM),"| unieke CVE's:",len({cves(a) for a in origM}),"| dubbele CVE's:",len(origM)-len({cves(a) for a in origM}))
print("B. nieuwe bundelartikelen:",len(B),[(b['bundle'] if 'bundle' in b else b['eventDate'],b['bundleCount']) for b in B])
sa=[a for a in origM if a['id'] in newids]; bu=[a for a in origM if a['id'] not in newids]
print("C. CVE's terug te vinden in bundelitems:",sum(cves(a) in items or a['id'] in newids for a in origM),"van",len(origM))
print("D. afzonderlijk zichtbaar gebleven:",len(sa),"| bestand byte-identiek:",sum((N/'articles'/f"{a['id']}.json").read_text()==(O/'articles'/f"{a['id']}.json").read_text() for a in sa))
print("E. uit de index verdwenen (nu regel in bundel):",len(bu),"| daarvan zonder los bericht:",sum(not items[cves(a)].get('articleId') for a in bu))
d=collections.Counter()
for a in bu:
    i=items[cves(a)]
    d['title']+=a['title']!=i['title']; d['summary']+=a['summary']!=i['summary']; d['published']+=a['published']!=i['published']
    d['url']+=a['sources'][0]['url']!=i['url']; d['epss']+=a['likelihood'].get('epss')!=i['epss']; d['cvss']+=a['severity'].get('cvss')!=i['cvss']
print("F. veldverschillen origineel vs bundelitem:",{k:v for k,v in d.items() if v} or "geen (title, summary, published, url, epss, cvss identiek)")
print("G. prioriteit gebundelde origineel:",dict(collections.Counter(a['priority'] for a in bu)),"| score:",dict(collections.Counter(a['relevance']['score'] for a in bu)))
oth=[a for a in orig if a['id'] not in {x['id'] for x in origM}]
print("H. niet-MSRC artikelen:",len(oth),"| byte-identiek:",sum((N/'articles'/f"{a['id']}.json").read_text()==(O/'articles'/f"{a['id']}.json").read_text() for a in oth))
hand=[a['id'] for a in orig if a['analysisType']=='handmatig']
print("I. handgeschreven:",len(hand),"| byte-identiek:",all((N/'articles'/f"{i}.json").read_text()==(O/'articles'/f"{i}.json").read_text() for i in hand),"| index-velden gelijk:",all(next(x for x in new if x['id']==i)==next(x for x in orig if x['id']==i) for i in hand))
print("J. index:",len(orig),"->",len(new),"| index.json bytes:",(O/'index.json').stat().st_size,"->",(N/'index.json').stat().st_size)
print("K. CVE's uit alle oorspronkelijke artikelen verloren:",len({c for a in orig for c in a['cves']}-({c for a in new for c in a['cves']}|set(items))))
print("L. bron-URL's verloren:",len({s['url'] for a in orig for s in a['sources']}-({s['url'] for a in new for s in a['sources']}|{i['url'] for i in items.values()})))
print("M. orphan artikelbestanden (bewaard):",len({p.stem for p in (N/'articles').glob('*.json')}-newids))
ov=[c for a in new if a.get('kind')!='bundel' and not a['sources'][0]['url'].startswith(P) for c in a['cves'] if c in items]
print("N. CVE-overlap MSRC met overige bronnen (ontdubbeling nodig):",len(ov))
