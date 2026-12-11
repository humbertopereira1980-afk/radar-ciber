"""Radar Ciber — ciberataques na Europa — recolhe feeds públicos e envia-os em tempo real (SSE).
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

EU = {'AL':'Albânia','AD':'Andorra','AT':'Áustria','BY':'Bielorrússia','BE':'Bélgica','BA':'Bósnia','BG':'Bulgária','HR':'Croácia','CY':'Chipre','CZ':'Chéquia','DK':'Dinamarca','EE':'Estónia','FI':'Finlândia','FR':'França','DE':'Alemanha','GR':'Grécia','HU':'Hungria','IS':'Islândia','IE':'Irlanda','IT':'Itália','XK':'Kosovo','LV':'Letónia','LI':'Listenstaine','LT':'Lituânia','LU':'Luxemburgo','MT':'Malta','MD':'Moldávia','MC':'Mónaco','ME':'Montenegro','NL':'Países Baixos','MK':'Macedónia do Norte','NO':'Noruega','PL':'Polónia','PT':'Portugal','RO':'Roménia','SM':'São Marinho','RS':'Sérvia','SK':'Eslováquia','SI':'Eslovénia','ES':'Espanha','SE':'Suécia','CH':'Suíça','UA':'Ucrânia','GB':'Reino Unido','VA':'Vaticano'}
# Nomes em inglês usados nas notícias -> código do país
NAMES = {'Albania':'AL','Austria':'AT','Austrian':'AT','Belarus':'BY','Belgium':'BE','Belgian':'BE','Bosnia':'BA','Bulgaria':'BG','Croatia':'HR','Cyprus':'CY','Czech':'CZ','Denmark':'DK','Danish':'DK','Estonia':'EE','Finland':'FI','Finnish':'FI','France':'FR','French':'FR','Germany':'DE','German':'DE','Greece':'GR','Greek':'GR','Hungary':'HU','Iceland':'IS','Ireland':'IE','Irish':'IE','Italy':'IT','Italian':'IT','Kosovo':'XK','Latvia':'LV','Lithuania':'LT','Luxembourg':'LU','Malta':'MT','Moldova':'MD','Montenegro':'ME','Netherlands':'NL','Dutch':'NL','North Macedonia':'MK','Norway':'NO','Norwegian':'NO','Poland':'PL','Polish':'PL','Portugal':'PT','Portuguese':'PT','Romania':'RO','Serbia':'RS','Slovakia':'SK','Slovenia':'SI','Spain':'ES','Spanish':'ES','Sweden':'SE','Swedish':'SE','Switzerland':'CH','Swiss':'CH','Ukraine':'UA','Ukrainian':'UA','United Kingdom':'GB','Britain':'GB','British':'GB','UK':'GB','England':'GB','Scotland':'GB','Wales':'GB'}
NAME_RE = [(re.compile(r'\b%s\b' % re.escape(n)), c) for n, c in NAMES.items()]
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
seen = {e['id'] for e in events}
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
        if v.get('country') not in EU:
            continue
        out.append({'id': 'rw:' + (v.get('url') or v['victim'] + v['group']),
                    'date': iso(v.get('discovered') or v.get('attackdate') or ''), 'type': 'ransomware',
                    'countries': [v['country']], 'title': f"{v['victim']} reivindicada pelo grupo {v['group']}",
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
            cs = countries(s)
            if not cs and not EU_WIDE.search(s):
                continue
            link = txt(tag(it, 'link'))
            out.append({'id': 'news:' + link, 'date': iso(txt(tag(it, 'pubDate'))), 'type': classify(s),
                        'countries': cs or ['EU'], 'title': title, 'summary': summary, 'sector': '', 'actor': '',
                        'link': link, 'source': name, 'confirmed': True})
        return out
    return run


def src_certeu():
    out = []
    for it in get('https://cert.europa.eu/publications/security-advisories-rss').split('<item>')[1:]:
        title = txt(tag(it, 'title'))
        out.append({'id': 'certeu:' + title, 'date': iso(txt(tag(it, 'pubDate'))), 'type': 'alerta', 'countries': ['EU'],
                    'title': title, 'summary': txt(tag(it, 'description'))[:400], 'sector': '', 'actor': '',
                    'link': txt(tag(it, 'link')), 'source': 'CERT-EU', 'confirmed': True})
    return out


def src_feodo():
    out = []
    for x in get('https://feodotracker.abuse.ch/downloads/ipblocklist.json', True):
        if x.get('country') not in EU or x.get('status') != 'online':
            continue
        out.append({'id': f"c2:{x['ip_address']}:{x['port']}", 'date': iso(x['first_seen']), 'type': 'botnet',
                    'countries': [x['country']], 'title': f"Servidor de controlo {x['malware']} ativo em {EU[x['country']]}",
                    'summary': f"Servidor de comando e controlo (C2) da botnet {x['malware']}, alojado em {x['as_name']}. Bloqueie este endereço na firewall.",
                    'sector': 'Alojamento', 'actor': x['malware'], 'link': 'https://feodotracker.abuse.ch/',
                    'source': 'Feodo Tracker (abuse.ch)', 'confirmed': True, 'ioc': f"{x['ip_address']}:{x['port']}"})
    return out


# ---------- Falhas de internet ----------
# Regiões das nuvens na Europa -> (lon, lat, cidade, país)
AWS_REG = {'eu-west-1': (-6.26, 53.35, 'Dublin', 'IE'), 'eu-west-2': (-0.13, 51.5, 'Londres', 'GB'), 'eu-west-3': (2.35, 48.86, 'Paris', 'FR'),
           'eu-central-1': (8.68, 50.11, 'Frankfurt', 'DE'), 'eu-central-2': (8.54, 47.38, 'Zurique', 'CH'), 'eu-north-1': (18.07, 59.33, 'Estocolmo', 'SE'),
           'eu-south-1': (9.19, 45.46, 'Milão', 'IT'), 'eu-south-2': (-0.88, 41.65, 'Saragoça', 'ES')}
GCP_REG = {'europe-west1': (3.8, 50.47, 'Saint-Ghislain', 'BE'), 'europe-west2': (-0.13, 51.5, 'Londres', 'GB'), 'europe-west3': (8.68, 50.11, 'Frankfurt', 'DE'),
           'europe-west4': (6.83, 53.44, 'Eemshaven', 'NL'), 'europe-west6': (8.54, 47.38, 'Zurique', 'CH'), 'europe-west8': (9.19, 45.46, 'Milão', 'IT'),
           'europe-west9': (2.35, 48.86, 'Paris', 'FR'), 'europe-west10': (13.4, 52.52, 'Berlim', 'DE'), 'europe-west12': (7.69, 45.07, 'Turim', 'IT'),
           'europe-north1': (27.19, 60.57, 'Hamina', 'FI'), 'europe-central2': (21.0, 52.23, 'Varsóvia', 'PL'), 'europe-southwest1': (-3.7, 40.42, 'Madrid', 'ES')}
CF_POP = {'FRA': (8.68, 50.11, 'Frankfurt', 'DE'), 'AMS': (4.9, 52.37, 'Amesterdão', 'NL'), 'LHR': (-0.13, 51.5, 'Londres', 'GB'), 'MAN': (-2.24, 53.48, 'Manchester', 'GB'),
          'CDG': (2.35, 48.86, 'Paris', 'FR'), 'MRS': (5.37, 43.3, 'Marselha', 'FR'), 'MAD': (-3.7, 40.42, 'Madrid', 'ES'), 'BCN': (2.17, 41.39, 'Barcelona', 'ES'),
          'LIS': (-9.14, 38.72, 'Lisboa', 'PT'), 'MXP': (9.19, 45.46, 'Milão', 'IT'), 'FCO': (12.5, 41.9, 'Roma', 'IT'), 'ZRH': (8.54, 47.38, 'Zurique', 'CH'),
          'VIE': (16.37, 48.21, 'Viena', 'AT'), 'WAW': (21.0, 52.23, 'Varsóvia', 'PL'), 'PRG': (14.42, 50.08, 'Praga', 'CZ'), 'ARN': (18.07, 59.33, 'Estocolmo', 'SE'),
          'CPH': (12.57, 55.68, 'Copenhaga', 'DK'), 'OSL': (10.75, 59.91, 'Oslo', 'NO'), 'HEL': (24.94, 60.17, 'Helsínquia', 'FI'), 'DUB': (-6.26, 53.35, 'Dublin', 'IE'),
          'BRU': (4.35, 50.85, 'Bruxelas', 'BE'), 'HAM': (10.0, 53.55, 'Hamburgo', 'DE'), 'MUC': (11.58, 48.14, 'Munique', 'DE'), 'DUS': (6.78, 51.23, 'Düsseldorf', 'DE'),
          'BUD': (19.04, 47.5, 'Budapeste', 'HU'), 'OTP': (26.1, 44.43, 'Bucareste', 'RO'), 'SOF': (23.32, 42.7, 'Sófia', 'BG'), 'ATH': (23.73, 37.98, 'Atenas', 'GR'),
          'KBP': (30.52, 50.45, 'Kiev', 'UA'), 'RIX': (24.1, 56.95, 'Riga', 'LV'), 'TLL': (24.75, 59.44, 'Taline', 'EE'), 'VNO': (25.28, 54.69, 'Vílnius', 'LT')}
METODO = {'bgp': 'perda de rotas BGP', 'ping-slash24': 'redes que deixaram de responder', 'gtr': 'quebra de tráfego para os serviços Google'}


def falha(id_, date, cc, title, summary, link, source, geo=None):
    e = {'id': id_, 'date': date, 'type': 'falha', 'countries': [cc], 'title': title, 'summary': summary,
         'sector': 'Infraestrutura de internet', 'actor': '', 'link': link, 'source': source, 'confirmed': True}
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
        if cc not in EU or x.get('datasource') not in METODO or not 600 <= x.get('duration', 0) <= 3 * 86400:
            continue
        h = x['duration'] / 3600
        dur = f'{round(h * 60)} min' if h < 1 else f'{h:.1f} h'.replace('.', ',')
        out.append(falha(f"ioda:{cc}:{x['start']}:{x['datasource']}",
                         datetime.fromtimestamp(x['start'], timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), cc,
                         f'Falha de internet detetada em {EU[cc]}',
                         f"Quebra medida durante {dur} ({METODO[x['datasource']]}). Pode ter causa técnica, corte de energia, decisão de um operador ou ataque.",
                         f'https://ioda.inetintel.cc.gatech.edu/country/{cc}', 'IODA (Georgia Tech)'))
    return out


def src_gcp():
    out = []
    for x in get('https://status.cloud.google.com/incidents.json', True)[:40]:
        locs = [l.get('id', '') for l in x.get('currently_affected_locations', []) + x.get('previously_affected_locations', [])]
        reg = next((l for l in locs if l in GCP_REG), None)
        if not reg:
            continue
        g = GCP_REG[reg]
        out.append(falha('gcp:' + x['id'], iso(x['begin']), g[3], f'Falha na Google Cloud em {g[2]} ({reg})',
                         txt(x.get('external_desc'))[:400], 'https://status.cloud.google.com/', 'Google Cloud Status', g))
    return out


def src_aws():
    out = []
    for it in get('https://status.aws.amazon.com/rss/all.rss').split('<item>')[1:]:
        gid = txt(tag(it, 'guid'))
        reg = next((r for r in AWS_REG if r in gid), None)
        title = txt(tag(it, 'title'))
        if not reg or re.search(r'resolved|operating normally', title, re.I):
            continue
        g = AWS_REG[reg]
        out.append(falha('aws:' + gid, iso(txt(tag(it, 'pubDate'))), g[3], f'Falha na AWS em {g[2]} ({reg})',
                         txt(tag(it, 'description'))[:400], 'https://health.aws.amazon.com/health/status', 'AWS Health', g))
    return out


def src_cloudflare():
    out = []
    for it in get('https://www.cloudflarestatus.com/history.rss').split('<item>')[1:]:
        title, desc = txt(tag(it, 'title')), txt(tag(it, 'description'))
        if 'Scheduled' in desc[:200] or 'maintenance' in title.lower():
            continue
        code = next((c for c in CF_POP if re.search(r'\b%s\b' % c, title)), None)
        g = CF_POP.get(code)
        if not g and not EU_WIDE.search(title + ' ' + desc[:300]):
            continue
        cc = g[3] if g else 'EU'
        out.append(falha('cf:' + txt(tag(it, 'link')) + title, iso(txt(tag(it, 'pubDate'))), cc,
                         f'Falha na Cloudflare: {title}', desc[:400], txt(tag(it, 'link')) or 'https://www.cloudflarestatus.com/',
                         'Cloudflare Status', g))
    return out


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
                return self.send(200, {'eventos': events, 'estado': status, 'paises': EU})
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
                  '/europe.js': ('europe.js', 'text/javascript; charset=utf-8')}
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
