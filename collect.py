"""Radar Ciber — recolha única para alojamento estático (GitHub Pages).

Vai buscar todas as fontes uma vez, junta com os casos já publicados no site
e grava public/data/feed.json. Corre de 10 em 10 minutos no GitHub Actions.

Uso local:  python3 collect.py
Variáveis:  SITE_URL  endereço do site publicado, para recuperar o histórico
"""
import json, os, sys, tempfile, urllib.request
from datetime import datetime, timezone

DIR = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(DIR, 'public', 'data', 'feed.json')
SITE_URL = os.environ.get('SITE_URL', '').rstrip('/')

# O servidor guarda os casos em DATA_DIR/eventos.json: usamos uma pasta temporária
work = tempfile.mkdtemp(prefix='radar-')
os.environ['DATA_DIR'] = work

# Histórico: o que já está publicado online, ou o último feed gerado localmente
previous = []
if SITE_URL:
    try:
        req = urllib.request.Request(SITE_URL + '/data/feed.json', headers={'User-Agent': 'radar-ciber'})
        with urllib.request.urlopen(req, timeout=20) as r:
            previous = json.load(r).get('eventos', [])
        print(f'Histórico online: {len(previous)} casos')
    except Exception as e:
        print(f'Sem histórico online ({e})')
if not previous and os.path.exists(OUT):
    try:
        previous = json.load(open(OUT, encoding='utf-8')).get('eventos', [])
    except Exception:
        pass
with open(os.path.join(work, 'eventos.json'), 'w', encoding='utf-8') as f:
    json.dump(previous, f)

sys.path.insert(0, DIR)
import server  # noqa: E402  (lê o histórico ao ser importado)

now = lambda: datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
for name, _minutes, fn in server.SOURCES:
    try:
        n = server.add(fn())
        server.status[name] = {'ok': True, 'at': now(), 'novos': n}
    except Exception as e:
        server.status[name] = {'ok': False, 'at': now(), 'erro': str(e)[:120]}
    print(name, server.status[name])

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, 'w', encoding='utf-8') as f:
    json.dump({'gerado': now(), 'eventos': server.events, 'estado': server.status, 'paises': server.EU},
              f, ensure_ascii=False, separators=(',', ':'))
print(f'{len(server.events)} casos gravados em {OUT}')
# Falha só se nenhuma fonte respondeu
sys.exit(0 if any(v['ok'] for v in server.status.values()) else 1)
