"""Gera public/europe.js (contornos SVG já projetados) a partir do TopoJSON world-atlas 50m.
Uso: python3 tools/gerar_mapa.py caminho/para/countries-50m.json
Projeção: Lambert azimutal de área igual centrada em 15°E 53°N (a mesma do JS da página).
"""
import json, math, sys, os

W, H = 1000, 900
LON0, LAT0, K = 15.0, 53.0, 1650.0       # centro e escala
X0, Y0 = 470.0, 470.0                    # onde o centro cai no viewBox

ISO = {'008':'AL','020':'AD','040':'AT','112':'BY','056':'BE','070':'BA','100':'BG','191':'HR','196':'CY','203':'CZ','208':'DK','233':'EE','246':'FI','250':'FR','276':'DE','300':'GR','348':'HU','352':'IS','372':'IE','380':'IT','428':'LV','438':'LI','440':'LT','442':'LU','470':'MT','498':'MD','492':'MC','499':'ME','528':'NL','807':'MK','578':'NO','616':'PL','620':'PT','642':'RO','674':'SM','688':'RS','703':'SK','705':'SI','724':'ES','752':'SE','756':'CH','804':'UA','826':'GB','336':'VA'}
BYNAME = {'Kosovo': 'XK', 'N. Cyprus': 'CY'}


def proj(lon, lat):
    l, p, l0, p0 = map(math.radians, (lon, lat, LON0, LAT0))
    k = math.sqrt(2 / (1 + math.sin(p0) * math.sin(p) + math.cos(p0) * math.cos(p) * math.cos(l - l0)))
    x = k * math.cos(p) * math.sin(l - l0)
    y = k * (math.cos(p0) * math.sin(p) - math.sin(p0) * math.cos(p) * math.cos(l - l0))
    return X0 + K * x, Y0 - K * y


topo = json.load(open(sys.argv[1]))
sx, sy = topo['transform']['scale']; tx, ty = topo['transform']['translate']
arcs = []
for a in topo['arcs']:
    x = y = 0; pts = []
    for dx, dy in a:
        x += dx; y += dy; pts.append((x * sx + tx, y * sy + ty))
    arcs.append(pts)


def ring(idx):
    pts = []
    for i in idx:
        seg = arcs[i] if i >= 0 else arcs[~i][::-1]
        pts.extend(seg if not pts else seg[1:])
    return pts


def path(rings):
    out = []
    for r in rings:
        if not any(-35 < lon < 50 and 30 < lat < 75 for lon, lat in r):
            continue
        last = None; d = []
        for lon, lat in r:
            X, Y = proj(lon, lat)
            if last and abs(X - last[0]) + abs(Y - last[1]) < 1.2:
                continue
            d.append(f'{X:.0f},{Y:.0f}'); last = (X, Y)
        if len(d) > 2:
            out.append('M' + 'L'.join(d) + 'Z')
    return ''.join(out)


countries, bg = [], []
for g in topo['objects']['countries']['geometries']:
    polys = [g['arcs']] if g['type'] == 'Polygon' else g.get('arcs', [])
    rings = [ring(r) for poly in polys for r in poly]
    d = path(rings)
    if not d:
        continue
    code = ISO.get(str(g.get('id', '')).zfill(3)) or BYNAME.get(g['properties'].get('name'))
    (countries if code else bg).append({'c': code, 'd': d} if code else d)

out = os.path.join(os.path.dirname(__file__), '..', 'public', 'europe.js')
with open(out, 'w') as f:
    f.write('// Gerado por tools/gerar_mapa.py a partir de world-atlas (Natural Earth, domínio público)\n')
    f.write('const EUROPE=' + json.dumps({'w': W, 'h': H, 'lon0': LON0, 'lat0': LAT0, 'k': K, 'x0': X0, 'y0': Y0,
                                         'paises': countries, 'fundo': bg}, separators=(',', ':')) + ';\n')
print(len(countries), 'países,', len(bg), 'fundo,', os.path.getsize(out) // 1024, 'KB')
