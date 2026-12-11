# Radar Ciber

Ciberataques e falhas de internet na Europa, num mapa em tempo real. Site apenas informativo: não recolhe dados de quem o visita.

- `public/` — o site (página, mapa)
- `collect.py` — recolhe as fontes e grava `public/data/feed.json` (corre no GitHub Actions de 10 em 10 minutos)
- `server.py` — versão com servidor próprio e atualização imediata (para correr num Mac ou num servidor)
- `tools/gerar_mapa.py` — gera o mapa a partir dos dados livres do Natural Earth

Fontes: ransomware.live, The Record, BleepingComputer, CERT-EU, Feodo Tracker (abuse.ch), IODA (Georgia Tech), Google Cloud Status, AWS Health, Cloudflare Status.
