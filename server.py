"""Radar Ciber — ciberataques e falhas de internet no mundo — recolhe feeds públicos e envia-os em tempo real (SSE).
Sem dependências: python3 server.py  ->  http://localhost:8787
"""
import json, os, re, threading, time, queue, html
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

DIR = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get('PORT', 8787))
HOST = os.environ.get('HOST', '127.0.0.1')          # em produção: HOST=0.0.0.0
DATA = os.environ.get('DATA_DIR', os.path.join(DIR, 'data'))
STORE = os.path.join(DATA, 'eventos.json')
MAX_CLIENTS = 500
CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")

UA = 'Mozilla/5.0 (radar-ciber)'

# Países do mundo (código -> nome em inglês). Os nomes nas várias línguas são dados pelo browser (Intl).
WORLD = json.load(open(os.path.join(DIR, 'tools', 'paises.json'), encoding='utf-8'))['en']
# Nomes e adjetivos em inglês usados nas notícias -> código do país
NAMES = {n: c for c, n in WORLD.items() if len(n) > 3 and '&' not in n and ' - ' not in n and n not in ('Georgia', 'Jordan', 'Chad', 'Guinea', 'Niger')}
NAMES.update({'Austrian':'AT','Belgian':'BE','Bosnia':'BA','Czech':'CZ','Danish':'DK','Finnish':'FI','French':'FR','German':'DE','Greek':'GR',
              'Irish':'IE','Italian':'IT','Dutch':'NL','Norwegian':'NO','Polish':'PL','Portuguese':'PT','Spanish':'ES','Swedish':'SE','Swiss':'CH',
              'Ukrainian':'UA','Britain':'GB','British':'GB','UK':'GB','England':'GB','Scotland':'GB','Wales':'GB','Russian':'RU','Chinese':'CN',
              'Japanese':'JP','Korean':'KR','Indian':'IN','Australian':'AU','Canadian':'CA','Brazilian':'BR','Mexican':'MX','Israeli':'IL',
              'Iranian':'IR','Turkish':'TR','Taiwanese':'TW','US':'US','U.S.':'US','USA':'US','America':'US','American':'US','Emirati':'AE',
              'Saudi':'SA','Vietnamese':'VN','Indonesian':'ID','Pakistani':'PK','Nigerian':'NG','Argentine':'AR','Colombian':'CO','Chilean':'CL',
              'Bosnia and Herzegovina':'BA','Congo':'CD','Czech Republic':'CZ','Macedonia':'MK','Ivory Coast':'CI','Myanmar':'MM'})
NAME_RE = [(re.compile(r'(?<![\w.])%s(?![\w])' % re.escape(n)), c) for n, c in NAMES.items()]
EU_WIDE = re.compile(r'\b(Europe|European|EU|Europol|ENISA|NATO|NIS2)\b')
TYPES = [
    ('ia', re.compile(r'\b(AI|deepfakes?|LLMs?|chatbots?|prompt injection|generative|voice clon\w*|ChatGPT|Gemini|Claude|Copilot)\b', re.I)),
    ('ransomware', re.compile(r'ransomware|extortion', re.I)),
    ('fuga', re.compile(r'breach|leak|stolen data|data theft|exposed|exfiltrat', re.I)),
    ('ddos', re.compile(r'DDoS|denial[- ]of[- ]service', re.I)),
    ('falha', re.compile(r'\boutages?\b|blackout|internet (disruption|shutdown)|connectivity (loss|issues)|cable (cut|damage)|subsea cable', re.I)),
    ('phishing', re.compile(r'phishing|smishing|scam|fraud|impersonat', re.I)),
    ('espionagem', re.compile(r'espionage|\bAPT\d*\b|state[- ]sponsored|nation[- ]state|\bspy|Russian hackers|Chinese hackers', re.I)),
    ('vulnerabilidade', re.compile(r'vulnerab|zero[- ]day|CVE-|exploit|patch', re.I)),
]

lock = threading.Lock()
try:
    events = json.load(open(STORE, encoding='utf-8'))
except Exception:
    events = []


def migrate(e):
    """Casos guardados antes das versões em várias línguas: deduz os campos traduzíveis a partir do texto em português."""
    if e.get('geo'):
        # nome da cidade em inglês, procurado pelas coordenadas nas tabelas das regiões
        for tbl in (AWS_REG, GCP_REG, CF_POP):
            hit = next((g for g in tbl.values() if (g[0], g[1]) == tuple(e['geo'][:2])), None)
            if hit:
                e['geo'][2] = hit[2]
                if e.get('k') == 'cloud' and e['v'].get('city'):
                    e['v']['city'] = hit[2]
                break
    if e.get('k'):
        return
    t, s = e.get('title', ''), e.get('summary', '')
    m = re.match(r'(.*) reivindicada pelo grupo (.*)$', t)
    if m:
        e['k'], e['v'] = 'rw', {'victim': m.group(1), 'group': m.group(2)}
    elif t.startswith('Falha de internet detetada em') and e['id'].startswith('ioda:'):
        d = re.search(r'durante ([\d,]+) (min|h)', s)
        mins = 0 if not d else round(float(d.group(1).replace(',', '.')) * (60 if d.group(2) == 'h' else 1))
        e['k'], e['v'] = 'ioda', {'min': mins, 'method': e['id'].split(':')[-1]}
    elif e['id'].startswith('c2:'):
        m = re.search(r'botnet (.+?), alojado em (.+?)\. Bloqueie', s)
        if m:
            e['k'], e['v'] = 'c2', {'malware': m.group(1), 'as': m.group(2)}
    elif e['id'].split(':')[0] in ('gcp', 'aws', 'cf'):
        e['lang'] = 'en'
        if e.get('geo'):
            prov = {'gcp': 'Google Cloud', 'aws': 'AWS', 'cf': 'Cloudflare'}[e['id'].split(':')[0]]
            e['k'], e['v'] = 'cloud', {'prov': prov, 'city': e['geo'][2]}
    elif e['id'].startswith(('news:', 'certeu:')):
        e['lang'] = 'en'


seen = set()
clients = set()
status = {}


def broadcast(kind, data):
    msg = f'event: {kind}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n'.encode()
    for q in list(clients):
        q.put(msg)


def save():
    global events
    events.sort(key=lambda e: e['date'], reverse=True)
    events = events[:2000]
    os.makedirs(os.path.dirname(STORE), exist_ok=True)
    with open(STORE, 'w', encoding='utf-8') as f:
        json.dump(events, f, ensure_ascii=False)


def add(lst):
    with lock:
        fresh = []
        for e in lst:
            if e and e['id'] not in seen:
                seen.add(e['id']); fresh.append(e)
        if fresh:
            events.extend(fresh); save()
    if fresh:
        broadcast('novos', fresh)
    return len(fresh)


def txt(s):
    s = re.sub(r'<!\[CDATA\[|\]\]>', '', s or '')
    s = html.unescape(s)              # primeiro desfaz &lt;br&gt; ...
    s = re.sub(r'<[^>]+>', ' ', s)    # ... depois tira as etiquetas
    return re.sub(r'\s+', ' ', html.unescape(s)).strip()


def tag(x, t):
    m = re.search(r'<%s[^>]*>([\s\S]*?)</%s>' % (t, t), x)
    return m.group(1) if m else ''


def iso(d):
    try:
        if re.match(r'\d{4}-\d\d-\d\d', d):
            t = datetime.fromisoformat(d.replace('Z', '+00:00').replace(' ', 'T'))
        else:
            t = parsedate_to_datetime(d)
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return t.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    except Exception:
        return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def classify(s):
    return next((k for k, r in TYPES if r.search(s)), 'incidente')


def countries(s):
    return sorted({c for r, c in NAME_RE if r.search(s)})


def get(url, as_json=False):
    req = urllib.request.Request(url, headers={'User-Agent': UA})
    with urllib.request.urlopen(req, timeout=25) as r:
        body = r.read().decode('utf-8', 'replace')
    return json.loads(body) if as_json else body


# ---------- Fontes ----------
def src_ransomware():
    out = []
    for v in get('https://api.ransomware.live/v2/recentvictims', True):
        cc = (v.get('country') or '').upper()
        if cc not in WORLD:
            cc = 'WW'
        out.append({'id': 'rw:' + (v.get('url') or v['victim'] + v['group']),
                    'date': iso(v.get('discovered') or v.get('attackdate') or ''), 'type': 'ransomware',
                    'countries': [cc], 'title': f"{v['victim']} reivindicada pelo grupo {v['group']}",
                    'k': 'rw', 'v': {'victim': v['victim'], 'group': v['group']},
                    'summary': re.sub(r'\[.*?\]', '', txt(v.get('description')))[:400].strip(' |'),
                    'sector': v.get('activity') or '', 'actor': v['group'], 'link': v.get('url') or 'https://www.ransomware.live',
                    'source': 'ransomware.live', 'confirmed': False})
    return out


def src_news(name, url):
    def run():
        out = []
        for it in get(url).split('<item>')[1:]:
            title, summary = txt(tag(it, 'title')), txt(tag(it, 'description'))[:400]
            s = title + ' ' + summary
            cs = countries(s) or (['EU'] if EU_WIDE.search(s) else ['WW'])
            link = txt(tag(it, 'link'))
            out.append({'id': 'news:' + link, 'date': iso(txt(tag(it, 'pubDate'))), 'type': classify(s),
                        'countries': cs[:4], 'title': title, 'summary': summary, 'sector': '', 'actor': '',
                        'link': link, 'source': name, 'confirmed': True, 'lang': 'en'})
        return out
    return run


def src_certeu():
    out = []
    for it in get('https://cert.europa.eu/publications/security-advisories-rss').split('<item>')[1:]:
        title = txt(tag(it, 'title'))
        out.append({'id': 'certeu:' + title, 'date': iso(txt(tag(it, 'pubDate'))), 'type': 'alerta', 'countries': ['EU'],
                    'title': title, 'summary': txt(tag(it, 'description'))[:400], 'sector': '', 'actor': '',
                    'link': txt(tag(it, 'link')), 'source': 'CERT-EU', 'confirmed': True, 'lang': 'en'})
    return out


def src_feodo():
    out = []
    for x in get('https://feodotracker.abuse.ch/downloads/ipblocklist.json', True):
        if x.get('country') not in WORLD or x.get('status') != 'online':
            continue
        out.append({'id': f"c2:{x['ip_address']}:{x['port']}", 'date': iso(x['first_seen']), 'type': 'botnet',
                    'countries': [x['country']], 'title': f"Servidor de controlo {x['malware']} ativo em {WORLD[x['country']]}",
                    'k': 'c2', 'v': {'malware': x['malware'], 'as': x['as_name']},
                    'summary': f"Servidor de comando e controlo (C2) da botnet {x['malware']}, alojado em {x['as_name']}. Bloqueie este endereço na firewall.",
                    'sector': 'Alojamento', 'actor': x['malware'], 'link': 'https://feodotracker.abuse.ch/',
                    'source': 'Feodo Tracker (abuse.ch)', 'confirmed': True, 'ioc': f"{x['ip_address']}:{x['port']}"})
    return out


# ---------- Falhas de internet ----------
# Regiões das nuvens -> (lon, lat, cidade, país)
AWS_REG = {'eu-west-1': (-6.26, 53.35, 'Dublin', 'IE'), 'eu-west-2': (-0.13, 51.5, 'London', 'GB'), 'eu-west-3': (2.35, 48.86, 'Paris', 'FR'),
           'eu-central-1': (8.68, 50.11, 'Frankfurt', 'DE'), 'eu-central-2': (8.54, 47.38, 'Zurich', 'CH'), 'eu-north-1': (18.07, 59.33, 'Stockholm', 'SE'),
           'eu-south-1': (9.19, 45.46, 'Milan', 'IT'), 'eu-south-2': (-0.88, 41.65, 'Zaragoza', 'ES'),
           'us-east-1': (-77.49, 39.04, 'N. Virginia', 'US'), 'us-east-2': (-82.99, 39.96, 'Ohio', 'US'), 'us-west-1': (-122.42, 37.77, 'N. California', 'US'),
           'us-west-2': (-119.7, 45.84, 'Oregon', 'US'), 'ca-central-1': (-73.57, 45.5, 'Montreal', 'CA'), 'sa-east-1': (-46.63, -23.55, 'São Paulo', 'BR'),
           'ap-northeast-1': (139.69, 35.69, 'Tokyo', 'JP'), 'ap-northeast-2': (126.98, 37.57, 'Seoul', 'KR'), 'ap-northeast-3': (135.5, 34.69, 'Osaka', 'JP'),
           'ap-southeast-1': (103.82, 1.35, 'Singapore', 'SG'), 'ap-southeast-2': (151.21, -33.87, 'Sydney', 'AU'), 'ap-south-1': (72.88, 19.08, 'Mumbai', 'IN'),
           'ap-east-1': (114.17, 22.32, 'Hong Kong', 'HK'), 'me-south-1': (50.58, 26.07, 'Bahrain', 'BH'), 'me-central-1': (55.3, 25.27, 'UAE', 'AE'),
           'af-south-1': (18.42, -33.92, 'Cape Town', 'ZA'), 'il-central-1': (34.78, 32.08, 'Tel Aviv', 'IL')}
GCP_REG = {'europe-west1': (3.8, 50.47, 'Saint-Ghislain', 'BE'), 'europe-west2': (-0.13, 51.5, 'London', 'GB'), 'europe-west3': (8.68, 50.11, 'Frankfurt', 'DE'),
           'europe-west4': (6.83, 53.44, 'Eemshaven', 'NL'), 'europe-west6': (8.54, 47.38, 'Zurich', 'CH'), 'europe-west8': (9.19, 45.46, 'Milan', 'IT'),
           'europe-west9': (2.35, 48.86, 'Paris', 'FR'), 'europe-west10': (13.4, 52.52, 'Berlin', 'DE'), 'europe-west12': (7.69, 45.07, 'Turin', 'IT'),
           'europe-north1': (27.19, 60.57, 'Hamina', 'FI'), 'europe-central2': (21.0, 52.23, 'Warsaw', 'PL'), 'europe-southwest1': (-3.7, 40.42, 'Madrid', 'ES'),
           'us-central1': (-95.86, 41.26, 'Iowa', 'US'), 'us-east1': (-80.01, 33.2, 'South Carolina', 'US'), 'us-east4': (-77.49, 39.04, 'N. Virginia', 'US'),
           'us-east5': (-82.99, 39.96, 'Columbus', 'US'), 'us-west1': (-121.18, 45.6, 'Oregon', 'US'), 'us-west2': (-118.24, 34.05, 'Los Angeles', 'US'),
           'us-west3': (-111.89, 40.76, 'Salt Lake City', 'US'), 'us-west4': (-115.14, 36.17, 'Las Vegas', 'US'), 'us-south1': (-96.8, 32.78, 'Dallas', 'US'),
           'northamerica-northeast1': (-73.57, 45.5, 'Montreal', 'CA'), 'northamerica-northeast2': (-79.38, 43.65, 'Toronto', 'CA'),
           'southamerica-east1': (-46.63, -23.55, 'São Paulo', 'BR'), 'southamerica-west1': (-70.67, -33.45, 'Santiago', 'CL'),
           'asia-east1': (120.54, 24.08, 'Changhua', 'TW'), 'asia-east2': (114.17, 22.32, 'Hong Kong', 'HK'), 'asia-northeast1': (139.69, 35.69, 'Tokyo', 'JP'),
           'asia-northeast2': (135.5, 34.69, 'Osaka', 'JP'), 'asia-northeast3': (126.98, 37.57, 'Seoul', 'KR'), 'asia-south1': (72.88, 19.08, 'Mumbai', 'IN'),
           'asia-south2': (77.21, 28.61, 'Delhi', 'IN'), 'asia-southeast1': (103.82, 1.35, 'Singapore', 'SG'), 'asia-southeast2': (106.85, -6.21, 'Jakarta', 'ID'),
           'australia-southeast1': (151.21, -33.87, 'Sydney', 'AU'), 'australia-southeast2': (144.96, -37.81, 'Melbourne', 'AU'),
           'me-west1': (34.78, 32.08, 'Tel Aviv', 'IL'), 'me-central1': (51.53, 25.29, 'Doha', 'QA'), 'me-central2': (50.1, 26.43, 'Dammam', 'SA'),
           'africa-south1': (28.05, -26.2, 'Johannesburg', 'ZA')}
CF_POP = {'FRA': (8.68, 50.11, 'Frankfurt', 'DE'), 'AMS': (4.9, 52.37, 'Amsterdam', 'NL'), 'LHR': (-0.13, 51.5, 'London', 'GB'), 'MAN': (-2.24, 53.48, 'Manchester', 'GB'),
          'CDG': (2.35, 48.86, 'Paris', 'FR'), 'MRS': (5.37, 43.3, 'Marseille', 'FR'), 'MAD': (-3.7, 40.42, 'Madrid', 'ES'), 'BCN': (2.17, 41.39, 'Barcelona', 'ES'),
          'LIS': (-9.14, 38.72, 'Lisbon', 'PT'), 'MXP': (9.19, 45.46, 'Milan', 'IT'), 'FCO': (12.5, 41.9, 'Rome', 'IT'), 'ZRH': (8.54, 47.38, 'Zurich', 'CH'),
          'VIE': (16.37, 48.21, 'Vienna', 'AT'), 'WAW': (21.0, 52.23, 'Warsaw', 'PL'), 'PRG': (14.42, 50.08, 'Prague', 'CZ'), 'ARN': (18.07, 59.33, 'Stockholm', 'SE'),
          'CPH': (12.57, 55.68, 'Copenhagen', 'DK'), 'OSL': (10.75, 59.91, 'Oslo', 'NO'), 'HEL': (24.94, 60.17, 'Helsinki', 'FI'), 'DUB': (-6.26, 53.35, 'Dublin', 'IE'),
          'BRU': (4.35, 50.85, 'Brussels', 'BE'), 'HAM': (10.0, 53.55, 'Hamburg', 'DE'), 'MUC': (11.58, 48.14, 'Munich', 'DE'), 'DUS': (6.78, 51.23, 'Düsseldorf', 'DE'),
          'BUD': (19.04, 47.5, 'Budapest', 'HU'), 'OTP': (26.1, 44.43, 'Bucharest', 'RO'), 'SOF': (23.32, 42.7, 'Sofia', 'BG'), 'ATH': (23.73, 37.98, 'Athens', 'GR'),
          'KBP': (30.52, 50.45, 'Kyiv', 'UA'), 'RIX': (24.1, 56.95, 'Riga', 'LV'), 'TLL': (24.75, 59.44, 'Tallinn', 'EE'), 'VNO': (25.28, 54.69, 'Vilnius', 'LT'),
          'IAD': (-77.49, 39.04, 'Ashburn', 'US'), 'EWR': (-74.17, 40.69, 'Newark', 'US'), 'ORD': (-87.63, 41.88, 'Chicago', 'US'), 'DFW': (-96.8, 32.78, 'Dallas', 'US'),
          'LAX': (-118.24, 34.05, 'Los Angeles', 'US'), 'SJC': (-121.89, 37.34, 'San Jose', 'US'), 'SEA': (-122.33, 47.61, 'Seattle', 'US'), 'MIA': (-80.19, 25.76, 'Miami', 'US'),
          'ATL': (-84.39, 33.75, 'Atlanta', 'US'), 'YYZ': (-79.38, 43.65, 'Toronto', 'CA'), 'GRU': (-46.63, -23.55, 'São Paulo', 'BR'), 'EZE': (-58.38, -34.6, 'Buenos Aires', 'AR'),
          'SCL': (-70.67, -33.45, 'Santiago', 'CL'), 'BOG': (-74.07, 4.71, 'Bogotá', 'CO'), 'QRO': (-100.39, 20.59, 'Querétaro', 'MX'), 'NRT': (139.69, 35.69, 'Tokyo', 'JP'),
          'KIX': (135.5, 34.69, 'Osaka', 'JP'), 'ICN': (126.98, 37.57, 'Seoul', 'KR'), 'HKG': (114.17, 22.32, 'Hong Kong', 'HK'), 'SIN': (103.82, 1.35, 'Singapore', 'SG'),
          'SYD': (151.21, -33.87, 'Sydney', 'AU'), 'MEL': (144.96, -37.81, 'Melbourne', 'AU'), 'BOM': (72.88, 19.08, 'Mumbai', 'IN'), 'DEL': (77.21, 28.61, 'Delhi', 'IN'),
          'DXB': (55.3, 25.27, 'Dubai', 'AE'), 'JNB': (28.05, -26.2, 'Johannesburg', 'ZA'), 'CPT': (18.42, -33.92, 'Cape Town', 'ZA'), 'LOS': (3.38, 6.52, 'Lagos', 'NG'),
          'CAI': (31.24, 30.04, 'Cairo', 'EG'), 'IST': (28.98, 41.01, 'Istanbul', 'TR'), 'TLV': (34.78, 32.08, 'Tel Aviv', 'IL'), 'BKK': (100.5, 13.76, 'Bangkok', 'TH'),
          'CGK': (106.85, -6.21, 'Jakarta', 'ID'), 'MNL': (120.98, 14.6, 'Manila', 'PH'), 'TPE': (121.56, 25.03, 'Taipei', 'TW'), 'AKL': (174.76, -36.85, 'Auckland', 'NZ')}
METODO = {'bgp': 'perda de rotas BGP', 'ping-slash24': 'redes que deixaram de responder', 'gtr': 'quebra de tráfego para os serviços Google'}


def falha(id_, date, cc, title, summary, link, source, geo=None, k=None, v=None, lang=None):
    e = {'id': id_, 'date': date, 'type': 'falha', 'countries': [cc], 'title': title, 'summary': summary,
         'sector': 'Infraestrutura de internet', 'actor': '', 'link': link, 'source': source, 'confirmed': True}
    if k:
        e['k'], e['v'] = k, v
    if lang:
        e['lang'] = lang
    if geo:
        e['geo'] = [geo[0], geo[1], geo[2]]
    return e


def src_ioda():
    now = int(time.time())
    url = f'https://api.ioda.inetintel.cc.gatech.edu/v2/outages/events?from={now - 3 * 86400}&until={now}&entityType=country&limit=500'
    out = []
    for x in get(url, True).get('data', []):
        cc = x['location'].split('/')[-1]
        # Só sinais fiáveis e com duração plausível (10 min a 3 dias)
        if cc not in WORLD or x.get('datasource') not in METODO or not 600 <= x.get('duration', 0) <= 3 * 86400:
            continue
        h = x['duration'] / 3600
        dur = f'{round(h * 60)} min' if h < 1 else f'{h:.1f} h'.replace('.', ',')
        out.append(falha(f"ioda:{cc}:{x['start']}:{x['datasource']}",
                         datetime.fromtimestamp(x['start'], timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), cc,
                         f'Falha de internet detetada em {WORLD[cc]}',
                         f"Quebra medida durante {dur} ({METODO[x['datasource']]}). Pode ter causa técnica, corte de energia, decisão de um operador ou ataque.",
                         f'https://ioda.inetintel.cc.gatech.edu/country/{cc}', 'IODA (Georgia Tech)',
                         k='ioda', v={'min': round(x['duration'] / 60), 'method': x['datasource']}))
    return out


def src_gcp():
    out = []
    for x in get('https://status.cloud.google.com/incidents.json', True)[:40]:
        locs = [l.get('id', '') for l in x.get('currently_affected_locations', []) + x.get('previously_affected_locations', [])]
        reg = next((l for l in locs if l in GCP_REG), None)
        if not reg and 'global' not in locs:
            continue
        g = GCP_REG.get(reg)
        out.append(falha('gcp:' + x['id'], iso(x['begin']), g[3] if g else 'WW',
                         f'Falha na Google Cloud em {g[2]} ({reg})' if g else 'Falha global na Google Cloud',
                         txt(x.get('external_desc'))[:400], 'https://status.cloud.google.com/', 'Google Cloud Status', g,
                         k='cloud', v={'prov': 'Google Cloud', 'city': g[2] if g else '', 'region': reg or ''}, lang='en'))
    return out


def src_aws():
    out, done = [], set()
    for it in get('https://status.aws.amazon.com/rss/all.rss').split('<item>')[1:]:
        gid = txt(tag(it, 'guid'))
        # cada incidente tem várias atualizações: fica só a mais recente
        key = gid.split('_')[0]
        if key in done:
            continue
        done.add(key)
        reg = next((r for r in AWS_REG if re.search(r'(?<![a-z])%s(?!\d)' % r, gid)), None)
        title = txt(tag(it, 'title'))
        if not reg or re.search(r'resolved|operating normally', title, re.I):
            continue
        g = AWS_REG[reg]
        out.append(falha('aws:' + gid, iso(txt(tag(it, 'pubDate'))), g[3], f'Falha na AWS em {g[2]} ({reg})',
                         txt(tag(it, 'description'))[:400], 'https://health.aws.amazon.com/health/status', 'AWS Health', g,
                         k='cloud', v={'prov': 'AWS', 'city': g[2], 'region': reg}, lang='en'))
    return out


def src_cloudflare():
    out = []
    for it in get('https://www.cloudflarestatus.com/history.rss').split('<item>')[1:]:
        title, desc = txt(tag(it, 'title')), txt(tag(it, 'description'))
        if 'Scheduled' in desc[:200] or 'maintenance' in title.lower():
            continue
        code = next((c for c in CF_POP if re.search(r'\b%s\b' % c, title)), None)
        g = CF_POP.get(code)
        cc = g[3] if g else 'WW'
        out.append(falha('cf:' + txt(tag(it, 'link')) + title, iso(txt(tag(it, 'pubDate'))), cc,
                         f'Falha na Cloudflare: {title}', desc[:400], txt(tag(it, 'link')) or 'https://www.cloudflarestatus.com/',
                         'Cloudflare Status', g, k='cloud', v={'prov': 'Cloudflare', 'city': g[2] if g else '', 'what': title}, lang='en'))
    return out


for _e in events:
    migrate(_e)
seen.update(e['id'] for e in events)

SOURCES = [('ransomware.live', 5, src_ransomware),
           ('IODA (falhas de internet)', 10, src_ioda),
           ('Google Cloud', 15, src_gcp),
           ('AWS', 10, src_aws),
           ('Cloudflare', 10, src_cloudflare),
           ('The Record', 5, src_news('The Record', 'https://therecord.media/feed')),
           ('BleepingComputer', 5, src_news('BleepingComputer', 'https://www.bleepingcomputer.com/feed/')),
           ('CERT-EU', 30, src_certeu),
           ('Feodo Tracker', 15, src_feodo)]


def poller(name, minutes, fn):
    while True:
        now = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        try:
            status[name] = {'ok': True, 'at': now, 'novos': add(fn())}
        except Exception as e:
            status[name] = {'ok': False, 'at': now, 'erro': str(e)[:120]}
        print(time.strftime('%H:%M:%S'), name, status[name], flush=True)
        broadcast('estado', status)
        time.sleep(minutes * 60)


# ---------- Servidor HTTP ----------
class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype='application/json; charset=utf-8'):
        b = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code); self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(b))); self.security(); self.end_headers(); self.wfile.write(b)

    def security(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', CSP)


    def do_GET(self):
        p = self.path.split('?')[0]
        if p == '/api/eventos':
            with lock:
                return self.send(200, {'eventos': events, 'estado': status})
        if p == '/healthz':
            return self.send(200, {'ok': True, 'eventos': len(events)})
        if p == '/stream':
            if len(clients) >= MAX_CLIENTS:
                return self.send(503, {'erro': 'Demasiados visitantes ligados'})
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream'); self.send_header('Cache-Control', 'no-cache')
            self.send_header('X-Accel-Buffering', 'no')
            self.end_headers()
            q = queue.Queue(); clients.add(q)
            try:
                self.wfile.write(f'event: estado\ndata: {json.dumps(status)}\n\n'.encode()); self.wfile.flush()
                while True:
                    try:
                        msg = q.get(timeout=25)
                    except queue.Empty:
                        msg = b': ping\n\n'
                    self.wfile.write(msg); self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                clients.discard(q)
            return
        static = {'/': ('index.html', 'text/html; charset=utf-8'), '/index.html': ('index.html', 'text/html; charset=utf-8'),
                  '/mundo.js': ('mundo.js', 'text/javascript; charset=utf-8')}
        if p in static:
            name, ctype = static[p]
            with open(os.path.join(DIR, 'public', name), 'rb') as f:
                return self.send(200, f.read(), ctype)
        self.send(404, {'erro': 'Não encontrado'})

    def do_POST(self):
        # Site apenas informativo: não recebe dados de visitantes.
        self.send(405, {'erro': 'Método não permitido'})

if __name__ == '__main__':
    for s in SOURCES:
        threading.Thread(target=poller, args=s, daemon=True).start()
    ThreadingHTTPServer.daemon_threads = True
    print(f'Radar Ciber em http://{HOST}:{PORT}', flush=True)
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
