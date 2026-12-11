"""Gera public/mundo.js (mapa-múndi em SVG já projetado) a partir do TopoJSON world-atlas 50m.
Uso: python3 tools/gerar_mundo.py caminho/para/countries-50m.json
Projeção: Equal Earth (a mesma do JS da página), sem a Antártida.
Cada país leva também o centro da sua maior área, onde caem os casos sem cidade.
"""
import json, math, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
NAMES = json.load(open(os.path.join(HERE, 'paises.json'), encoding='utf-8'))['map']
K = 175.0                    # escala: o mundo fica com cerca de 950 de largura
A1, A2, A3, A4 = 1.340264, -0.081106, 0.000893, 0.003796
M = math.sqrt(3) / 2
X0, Y0 = 480.0, 250.0         # onde cai o ponto 0°, 0°


def proj(lon, lat):
    l, p = math.radians(lon), math.radians(lat)
    t = math.asin(M * math.sin(p)); t2 = t * t; t6 = t2 * t2 * t2
    x = l * math.cos(t) / (M * (A1 + 3 * A2 * t2 + t6 * (7 * A3 + 9 * A4 * t2)))
    y = t * (A1 + A2 * t2 + t6 * (A3 + A4 * t2))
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


def area_cent(pts):
    a = cx = cy = 0
    for (x1, y1), (x2, y2) in zip(pts, pts[1:] + pts[:1]):
        c = x1 * y2 - x2 * y1; a += c; cx += (x1 + x2) * c; cy += (y1 + y2) * c
    if abs(a) < 1e-9:
        return 0, pts[0]
    return abs(a / 2), (cx / (3 * a), cy / (3 * a))


countries, centers = {}, {}
for g in topo['objects']['countries']['geometries']:
    code = NAMES.get(g['properties'].get('name'))
    if not code or code == 'AQ':
        continue
    polys = [g['arcs']] if g['type'] == 'Polygon' else g.get('arcs', [])
    d, best = [], (0, None)
    for poly in polys:
        for k, r in enumerate(poly):
            raw = ring(r)
            # anéis que atravessam a linha de data (Rússia, Fiji): dividir em lado leste e lado oeste
            if any(abs(p1[0] - p2[0]) > 180 for p1, p2 in zip(raw, raw[1:])):
                parts = [[(lon if lon > 0 else 180, lat) for lon, lat in raw], [(lon if lon < 0 else -180, lat) for lon, lat in raw]]
            else:
                parts = [raw]
            for part in parts:
                pts = [proj(lon, lat) for lon, lat in part]
                simple, last = [], None
                for X, Y in pts:
                    if last and abs(X - last[0]) + abs(Y - last[1]) < 0.9:
                        continue
                    simple.append((X, Y)); last = (X, Y)
                if len(simple) > 2:
                    d.append('M' + 'L'.join(f'{X:.1f},{Y:.1f}' for X, Y in simple) + 'Z')
                if k == 0:
                    a, c = area_cent(pts)
                    if a > best[0]:
                        best = (a, c)
    if d:
        countries[code] = countries.get(code, '') + ''.join(d)
        if best[1] and (code not in centers or best[0] > centers[code][0]):
            centers[code] = (best[0], best[1])

# a geometria fica em ~1 casa decimal; retiramos ".0" para poupar espaço
paises = [{'c': c, 'd': d.replace('.0,', ',').replace('.0L', 'L').replace('.0Z', 'Z')} for c, d in countries.items()]
cen = {c: [round(v[1][0], 1), round(v[1][1], 1)] for c, v in centers.items()}
xs = [float(n) for p in paises for n in p['d'].replace('M', ' ').replace('L', ' ').replace('Z', ' ').replace(',', ' ').split()]
bx, by = xs[0::2], xs[1::2]
box = [math.floor(min(bx)) - 6, math.floor(min(by)) - 6, math.ceil(max(bx) - min(bx)) + 12, math.ceil(max(by) - min(by)) + 12]

out = os.path.join(HERE, '..', 'public', 'mundo.js')
with open(out, 'w') as f:
    f.write('// Gerado por tools/gerar_mundo.py a partir de world-atlas (Natural Earth, domínio público)\n')
    f.write('const MUNDO=' + json.dumps({'k': K, 'x0': X0, 'y0': Y0, 'box': box, 'paises': paises, 'cen': cen},
                                        separators=(',', ':')) + ';\n')
print(len(paises), 'países, caixa', box, os.path.getsize(out) // 1024, 'KB')
