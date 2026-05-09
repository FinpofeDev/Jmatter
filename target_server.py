#!/usr/bin/env python3
"""
JMeter Target Practice Server — Classroom Edition
==================================================
Servidor de prueba para load testing con dashboard en vivo y leaderboard
de atacantes. Pensado para que un salón completo le pegue al mismo tiempo.

Instalación:
    pip install flask waitress

Uso (servidor):
    python3 target_server.py
    -> imprime las IPs en la red local para que las compartas

Cómo se identifica cada estudiante (cualquiera de las dos):
    A) Por header HTTP:    X-Attacker: bruno
    B) Por query string:   ?from=bruno
    Si no se pone nada, se usa la IP.

Endpoints de prueba (públicos):
    GET  /              - rápido, 200 OK
    GET  /api/users     - lista fake
    POST /api/echo      - regresa el body (POST sin auth)
    GET  /api/slow      - 1s de delay
    GET  /api/error     - ~30% chance de 500
    GET  /api/auth      - token estático: Authorization: Bearer secret123
    GET  /api/posts     - lista los últimos posts creados

Flujo de auth realista (login + token dinámico):
    POST /login         - body: {"user":"x","pass":"y"} -> regresa token
    POST /api/post      - body: {"content":"..."}  REQUIERE Authorization: Bearer <token>
    POST /api/like      - body: {"post_id":"..."}  REQUIERE Authorization: Bearer <token>

Dashboard:    http://<tu-ip>:8000/dashboard
Reset:        POST http://<tu-ip>:8000/reset
"""
from flask import Flask, request, jsonify, Response
from werkzeug.middleware.proxy_fix import ProxyFix
from collections import defaultdict, deque
from threading import Lock
from datetime import datetime
import time
import random
import socket
import secrets
import os

app = Flask(__name__)
# Para que detecte la IP real del cliente cuando hay un proxy/tunnel
# (cloudflared, ngrok, nginx, etc.) — lee el header X-Forwarded-For
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
lock = Lock()
START_TIME = time.time()

stats = {
    'total': 0,
    'by_endpoint': defaultdict(int),
    'by_method': defaultdict(int),
    'by_status': defaultdict(int),
    'by_attacker': defaultdict(int),
    'attacker_first_seen': {},
    'attacker_last_seen': {},
}
recent_timestamps = deque(maxlen=30000)
recent_requests = deque(maxlen=100)
attacker_timestamps = defaultdict(lambda: deque(maxlen=3000))

# Auth + datos en memoria para los endpoints autenticados
tokens = {}      # token -> {'user': str, 'created': float}
posts = []       # lista de "posts" creados por usuarios autenticados

INTERNAL = {'/dashboard', '/stats', '/reset', '/favicon.ico'}


def require_token():
    """Extrae y valida el Bearer token. Devuelve el username o None."""
    auth = request.headers.get('Authorization', '')
    if not auth.startswith('Bearer '):
        return None
    token = auth[7:].strip()
    info = tokens.get(token)
    return info['user'] if info else None


def attacker_id():
    """Devuelve el identificador del atacante: nombre custom o IP."""
    name = request.headers.get('X-Attacker') or request.args.get('from')
    ip = request.remote_addr or '?'
    if name:
        clean = ''.join(c for c in name if c.isalnum() or c in '-_.')[:20]
        return f"{clean or 'anon'} ({ip})"
    return ip


@app.after_request
def record(response):
    if request.path in INTERNAL:
        return response
    with lock:
        att = attacker_id()
        now = time.time()
        stats['total'] += 1
        stats['by_endpoint'][f"{request.method} {request.path}"] += 1
        stats['by_method'][request.method] += 1
        stats['by_status'][response.status_code] += 1
        stats['by_attacker'][att] += 1
        if att not in stats['attacker_first_seen']:
            stats['attacker_first_seen'][att] = now
        stats['attacker_last_seen'][att] = now
        recent_timestamps.append(now)
        attacker_timestamps[att].append(now)
        recent_requests.appendleft({
            'time': datetime.now().strftime('%H:%M:%S.%f')[:-3],
            'method': request.method,
            'path': request.path,
            'status': response.status_code,
            'attacker': att,
        })
    return response


# ============== ENDPOINTS DE PRUEBA ==============

@app.route('/')
def home():
    return jsonify({"msg": "atacame >:)", "tip": "abre /dashboard para ver el leaderboard"})


@app.route('/api/users')
def users():
    return jsonify([
        {"id": i, "name": f"user_{i}", "email": f"u{i}@test.local"}
        for i in range(1, 11)
    ])


@app.route('/api/echo', methods=['POST'])
def echo():
    body = request.get_json(silent=True) or request.form.to_dict() or request.data.decode(errors='ignore')
    return jsonify({"received": body})


@app.route('/api/slow')
def slow():
    time.sleep(1)
    return jsonify({"msg": "tardé 1s"})


@app.route('/api/error')
def err_endpoint():
    if random.random() < 0.3:
        return jsonify({"error": "kaboom"}), 500
    return jsonify({"ok": True})


@app.route('/api/auth')
def auth():
    if request.headers.get('Authorization') != 'Bearer secret123':
        return jsonify({"error": "unauthorized"}), 401
    return jsonify({"msg": "secreto desbloqueado", "flag": "test{jmeter_pwn}"})


# ============== FLUJO DE AUTH REALISTA (login + token) ==============

@app.route('/login', methods=['POST'])
def login():
    """
    Login fake — acepta CUALQUIER usuario/password (es un lab).
    Body: {"user": "bruno", "pass": "loquesea"}
    Devuelve un token que debes mandar como:
        Authorization: Bearer <token>
    """
    data = request.get_json(silent=True) or {}
    user = (data.get('user') or data.get('username') or '').strip()
    pwd = (data.get('pass') or data.get('password') or '').strip()
    if not user or not pwd:
        return jsonify({"error": "se requiere 'user' y 'pass' en el body"}), 400
    token = secrets.token_hex(16)
    with lock:
        tokens[token] = {'user': user[:30], 'created': time.time()}
    return jsonify({
        "token": token,
        "user": user[:30],
        "msg": "login OK — usa el token en el header Authorization: Bearer <token>",
    })


@app.route('/api/post', methods=['POST'])
def create_post():
    """Crea un 'post' — REQUIERE token. Body: {"content": "texto"}"""
    user = require_token()
    if not user:
        return jsonify({"error": "token inválido o ausente"}), 401
    data = request.get_json(silent=True) or {}
    content = (data.get('content') or '').strip()[:280]
    pid = secrets.token_hex(4)
    with lock:
        posts.append({'id': pid, 'user': user, 'content': content, 'time': time.time()})
        if len(posts) > 1000:
            posts.pop(0)
    return jsonify({"id": pid, "user": user, "content": content}), 201


@app.route('/api/like', methods=['POST'])
def like_post():
    """Da like a un post — REQUIERE token. Body: {"post_id": "abc123"}"""
    user = require_token()
    if not user:
        return jsonify({"error": "token inválido o ausente"}), 401
    data = request.get_json(silent=True) or {}
    return jsonify({"liked_by": user, "post_id": data.get('post_id', '?'), "ok": True})


@app.route('/api/posts')
def list_posts():
    """Lista los últimos posts (público, no requiere auth)."""
    with lock:
        return jsonify({"count": len(posts), "posts": posts[-20:]})


# ============== STATS ==============

@app.route('/stats')
def get_stats():
    with lock:
        now = time.time()
        cutoff_10 = now - 10
        cutoff_1 = now - 1
        rps_avg = sum(1 for t in recent_timestamps if t > cutoff_10) / 10
        rps_now = sum(1 for t in recent_timestamps if t > cutoff_1)

        leaderboard = []
        for att, total in stats['by_attacker'].items():
            ts = attacker_timestamps[att]
            rps = sum(1 for t in ts if t > cutoff_10) / 10
            active = stats['attacker_last_seen'].get(att, 0) > now - 5
            leaderboard.append({
                'name': att,
                'total': total,
                'rps': round(rps, 1),
                'active': active,
            })
        leaderboard.sort(key=lambda x: x['total'], reverse=True)

        return jsonify({
            'total': stats['total'],
            'rps_now': rps_now,
            'rps_avg_10s': round(rps_avg, 2),
            'uptime': round(now - START_TIME, 1),
            'unique_attackers': len(stats['by_attacker']),
            'active_attackers': sum(1 for a in leaderboard if a['active']),
            'by_endpoint': dict(stats['by_endpoint']),
            'by_method': dict(stats['by_method']),
            'by_status': {str(k): v for k, v in stats['by_status'].items()},
            'leaderboard': leaderboard[:20],
            'recent': list(recent_requests)[:25],
        })


@app.route('/reset', methods=['POST'])
def reset():
    with lock:
        stats['total'] = 0
        stats['by_endpoint'].clear()
        stats['by_method'].clear()
        stats['by_status'].clear()
        stats['by_attacker'].clear()
        stats['attacker_first_seen'].clear()
        stats['attacker_last_seen'].clear()
        recent_timestamps.clear()
        recent_requests.clear()
        attacker_timestamps.clear()
        tokens.clear()
        posts.clear()
    return jsonify({"reset": True})


# ============== DASHBOARD ==============

DASHBOARD = r"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>// TARGET CONSOLE //</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;700;800&family=VT323&display=swap" rel="stylesheet">
<style>
  :root {
    --bg: #0a0e0a;
    --bg-2: #0f1410;
    --grid: #1a2620;
    --green: #00ff88;
    --green-dim: #2a8050;
    --amber: #ffb454;
    --gold: #ffd700;
    --silver: #c0d8e0;
    --bronze: #cd7f32;
    --red: #ff4444;
    --cyan: #00d4ff;
    --magenta: #ff00aa;
    --text: #c8d4cc;
    --dim: #4a5a4f;
  }
  * { margin:0; padding:0; box-sizing:border-box; }
  html, body { background: var(--bg); color: var(--text); font-family: 'JetBrains Mono', monospace; min-height: 100vh; overflow-x:hidden; }
  body::before {
    content:""; position:fixed; inset:0; pointer-events:none; z-index:1;
    background:
      linear-gradient(rgba(0,255,136,0.025) 1px, transparent 1px) 0 0 / 100% 3px,
      radial-gradient(ellipse at top, rgba(0,255,136,0.04), transparent 70%);
  }
  body::after {
    content:""; position:fixed; inset:0; pointer-events:none; z-index:2;
    background: repeating-linear-gradient(0deg, transparent 0, rgba(0,0,0,0.15) 1px, transparent 2px, transparent 4px);
    mix-blend-mode: multiply;
  }
  .wrap { position:relative; z-index:3; padding: 24px 32px; max-width:1700px; margin:0 auto; }

  .topbar { display:flex; justify-content:space-between; align-items:flex-end; padding-bottom:16px; border-bottom: 1px dashed var(--green-dim); margin-bottom:24px; flex-wrap:wrap; gap:16px; }
  .brand { font-family:'VT323', monospace; font-size:42px; line-height:1; color: var(--green); text-shadow: 0 0 12px rgba(0,255,136,0.5); letter-spacing: 2px; }
  .brand .bracket { color: var(--magenta); }
  .sub { font-size:11px; color: var(--dim); letter-spacing: 4px; text-transform:uppercase; margin-top:6px; }
  .meta { display:flex; gap:12px; align-items:center; font-size:12px; flex-wrap:wrap; }
  .pill { display:inline-flex; align-items:center; gap:8px; padding:6px 12px; border:1px solid var(--green-dim); background: rgba(0,255,136,0.04); }
  .pill.live::before { content:""; width:8px; height:8px; border-radius:50%; background: var(--green); box-shadow:0 0 10px var(--green); animation: pulse 1.2s infinite; }
  @keyframes pulse { 0%,100%{opacity:1;} 50%{opacity:0.3;} }
  .btn-reset { background:transparent; border:1px solid var(--red); color:var(--red); padding:8px 16px; font-family:inherit; font-size:11px; letter-spacing:2px; cursor:pointer; text-transform:uppercase; transition:all .2s; }
  .btn-reset:hover { background:var(--red); color:var(--bg); box-shadow:0 0 20px var(--red); }

  .hero { background:
    linear-gradient(135deg, var(--bg-2) 0%, transparent 100%),
    repeating-linear-gradient(45deg, transparent 0 20px, rgba(0,255,136,0.02) 20px 21px);
    border:1px solid var(--green-dim); padding:36px 32px; margin-bottom:20px; position:relative; overflow:hidden; }
  .hero::before { content:"[ INCOMING TRAFFIC ]"; position:absolute; top:8px; left:16px; font-size:10px; color:var(--green-dim); letter-spacing:3px; }
  .hero::after { content:"//"; position:absolute; bottom:8px; right:16px; font-size:10px; color:var(--green-dim); letter-spacing:2px; }
  .hero-grid { display:grid; grid-template-columns: 2fr 1fr 1fr 1fr; gap:24px; align-items:center; }
  .total-num { font-family:'VT323', monospace; font-size:110px; line-height:1; color:var(--green); text-shadow: 0 0 30px rgba(0,255,136,0.4); }
  .total-num .cursor { display:inline-block; width:0.5ch; background:var(--green); margin-left:4px; animation: blink 1s steps(1) infinite; }
  @keyframes blink { 50%{opacity:0;} }
  .total-label { font-size:11px; color:var(--dim); letter-spacing:4px; text-transform:uppercase; margin-top:-8px; }
  .stat-block { border-left:2px solid var(--green-dim); padding-left:20px; }
  .stat-num { font-family:'VT323', monospace; font-size:54px; line-height:1; color: var(--cyan); text-shadow: 0 0 12px rgba(0,212,255,0.4); }
  .stat-num.amber { color: var(--amber); text-shadow: 0 0 12px rgba(255,180,84,0.4); }
  .stat-num.magenta { color: var(--magenta); text-shadow: 0 0 12px rgba(255,0,170,0.4); }
  .stat-label { font-size:10px; color:var(--dim); letter-spacing:3px; text-transform:uppercase; margin-top:6px; }

  .leaderboard { background: var(--bg-2); border:1px solid var(--green-dim); padding:24px; margin-bottom:20px; position:relative; }
  .leaderboard::before { content:"[ ★ LEADERBOARD ★ ]"; position:absolute; top:-8px; left:20px; background:var(--bg); padding:0 12px; font-size:11px; color:var(--gold); letter-spacing:3px; text-shadow:0 0 8px rgba(255,215,0,0.4); }
  .lb-empty { text-align:center; padding:40px; color:var(--dim); font-size:13px; }
  .lb-empty::before { content:"> "; color:var(--green); }
  .lb-rows { display:grid; grid-template-columns: 1fr 1fr; gap:8px 24px; }
  .lb-row { display:grid; grid-template-columns: 40px 1fr 90px 80px; gap:14px; align-items:center; padding:10px 12px; background: rgba(255,255,255,0.015); border-left:3px solid var(--grid); transition: all .2s; }
  .lb-row.active { border-left-color: var(--green); background: rgba(0,255,136,0.05); }
  .lb-row.rank-1 { border-left-color: var(--gold); background: linear-gradient(90deg, rgba(255,215,0,0.1), transparent); }
  .lb-row.rank-2 { border-left-color: var(--silver); background: linear-gradient(90deg, rgba(192,216,224,0.08), transparent); }
  .lb-row.rank-3 { border-left-color: var(--bronze); background: linear-gradient(90deg, rgba(205,127,50,0.08), transparent); }
  .lb-rank { font-family:'VT323', monospace; font-size:28px; color:var(--dim); text-align:center; }
  .lb-row.rank-1 .lb-rank { color: var(--gold); text-shadow: 0 0 10px rgba(255,215,0,0.5); }
  .lb-row.rank-2 .lb-rank { color: var(--silver); }
  .lb-row.rank-3 .lb-rank { color: var(--bronze); }
  .lb-name { font-size:14px; color:var(--text); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .lb-name .dot { display:inline-block; width:6px; height:6px; border-radius:50%; background:var(--green); margin-right:8px; box-shadow:0 0 8px var(--green); }
  .lb-name .dot.idle { background: var(--dim); box-shadow:none; }
  .lb-total { font-family:'VT323', monospace; font-size:24px; color:var(--green); text-align:right; }
  .lb-rps { font-size:11px; color:var(--cyan); text-align:right; letter-spacing:1px; }
  .lb-rps::after { content:" rps"; color:var(--dim); font-size:9px; }

  .panels { display:grid; grid-template-columns: 1fr 1fr 1fr; gap:16px; margin-bottom:16px; }
  .panel { background: var(--bg-2); border:1px solid var(--grid); padding:18px; position:relative; }
  .panel::before { content: attr(data-title); position:absolute; top:-8px; left:14px; background:var(--bg); padding:0 10px; font-size:10px; color:var(--green-dim); letter-spacing:3px; }
  .bar-row { display:grid; grid-template-columns: 1fr auto; align-items:center; gap:12px; padding:7px 0; font-size:12px; border-bottom:1px dotted rgba(74,90,79,0.3); }
  .bar-row:last-child { border-bottom:none; }
  .bar-cell { display:flex; align-items:center; gap:10px; min-width:0; }
  .bar-key { color:var(--text); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; flex:1; min-width:0; }
  .bar-track { flex: 0 0 80px; height:6px; background:var(--grid); position:relative; }
  .bar-fill { height:100%; background: linear-gradient(90deg, var(--green-dim), var(--green)); box-shadow: 0 0 8px rgba(0,255,136,0.4); transition: width .3s ease; }
  .bar-num { color:var(--green); font-weight:700; font-size:13px; min-width:60px; text-align:right; }

  .method { display:inline-block; padding:1px 6px; font-size:11px; font-weight:700; border:1px solid currentColor; }
  .method-GET { color: var(--green); }
  .method-POST { color: var(--amber); }
  .method-PUT { color: var(--cyan); }
  .method-DELETE { color: var(--red); }
  .method-PATCH { color: var(--magenta); }

  .status-2 { color: var(--green); }
  .status-3 { color: var(--cyan); }
  .status-4 { color: var(--amber); }
  .status-5 { color: var(--red); }

  .feed { background: var(--bg-2); border:1px solid var(--grid); padding:18px; position:relative; }
  .feed::before { content:"[ LIVE FEED ]"; position:absolute; top:-8px; left:14px; background:var(--bg); padding:0 10px; font-size:10px; color:var(--green-dim); letter-spacing:3px; }
  .feed-rows { max-height: 380px; overflow-y:auto; font-size:12px; }
  .feed-rows::-webkit-scrollbar { width:8px; }
  .feed-rows::-webkit-scrollbar-track { background: var(--grid); }
  .feed-rows::-webkit-scrollbar-thumb { background: var(--green-dim); }
  .feed-row { display:grid; grid-template-columns: 110px 80px 1fr 70px 200px; gap:16px; padding:6px 8px; border-bottom:1px dotted rgba(74,90,79,0.2); align-items:center; }
  .feed-row:hover { background: rgba(0,255,136,0.04); }
  .feed-row.new { animation: flash .8s ease-out; }
  @keyframes flash { 0%{background:rgba(0,255,136,0.2);} 100%{background:transparent;} }
  .dim { color: var(--dim); }
  .empty { color: var(--dim); text-align:center; padding:40px; font-size:13px; }
  .empty::before { content:"> "; color:var(--green); }

  .footer { margin-top:24px; text-align:center; font-size:10px; color:var(--dim); letter-spacing:3px; }
  .footer .blink { color: var(--green); animation: blink 1s steps(1) infinite; }

  @media (max-width: 1200px) {
    .lb-rows { grid-template-columns: 1fr; }
    .hero-grid { grid-template-columns: 1fr 1fr; }
  }
  @media (max-width: 800px) {
    .hero-grid, .panels { grid-template-columns: 1fr; }
    .total-num { font-size:72px; }
    .feed-row { grid-template-columns: 80px 60px 1fr 60px; }
    .feed-row > :last-child { display:none; }
  }
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div>
      <div class="brand"><span class="bracket">&lt;</span> TARGET_CONSOLE <span class="bracket">/&gt;</span></div>
      <div class="sub">classroom edition // jmeter ctf // port :8000</div>
    </div>
    <div class="meta">
      <span class="pill"><span id="uptime">00:00:00</span></span>
      <span class="pill live">LIVE</span>
      <button class="btn-reset" onclick="resetStats()">[ reset ]</button>
    </div>
  </div>

  <div class="hero">
    <div class="hero-grid">
      <div>
        <div class="total-num"><span id="total">0</span><span class="cursor">_</span></div>
        <div class="total-label">total requests received</div>
      </div>
      <div class="stat-block">
        <div class="stat-num" id="rps_now">0</div>
        <div class="stat-label">req / sec — now</div>
      </div>
      <div class="stat-block">
        <div class="stat-num amber" id="rps_avg">0.0</div>
        <div class="stat-label">avg last 10s</div>
      </div>
      <div class="stat-block">
        <div class="stat-num magenta" id="attackers">0</div>
        <div class="stat-label">atacantes <span id="active_count" style="color:var(--green)"></span></div>
      </div>
    </div>
  </div>

  <div class="leaderboard">
    <div id="lb"><div class="lb-empty">esperando atacantes...</div></div>
  </div>

  <div class="panels">
    <div class="panel" data-title="// BY METHOD"><div id="methods"></div></div>
    <div class="panel" data-title="// BY STATUS"><div id="statuses"></div></div>
    <div class="panel" data-title="// TOP ENDPOINTS"><div id="endpoints"></div></div>
  </div>

  <div class="feed">
    <div class="feed-rows" id="feed">
      <div class="empty">waiting for incoming traffic...</div>
    </div>
  </div>

  <div class="footer">
    [ point jmeter at <span style="color:var(--green)">http://&lt;ip-del-server&gt;:8000</span> — set header <span style="color:var(--cyan)">X-Attacker</span> con tu nombre <span class="blink">▮</span> ]
  </div>
</div>

<script>
let lastFeedKeys = new Set();

async function update() {
  try {
    const r = await fetch('/stats');
    const d = await r.json();
    document.getElementById('total').textContent = d.total.toLocaleString();
    document.getElementById('rps_now').textContent = d.rps_now;
    document.getElementById('rps_avg').textContent = d.rps_avg_10s.toFixed(1);
    document.getElementById('uptime').textContent = formatUptime(d.uptime);
    document.getElementById('attackers').textContent = d.unique_attackers;
    document.getElementById('active_count').textContent = d.active_attackers > 0 ? '· ' + d.active_attackers + ' activos' : '';

    renderLeaderboard(d.leaderboard);
    renderBars('methods', d.by_method, k => `<span class="method method-${k}">${k}</span>`);
    renderBars('statuses', d.by_status, k => `<span class="status-${k[0]}">[${k}]</span>`);
    renderBars('endpoints', d.by_endpoint);
    renderFeed(d.recent);
  } catch(e) {}
}

function renderLeaderboard(lb) {
  const el = document.getElementById('lb');
  if (!lb || lb.length === 0) {
    el.innerHTML = '<div class="lb-empty">esperando atacantes...</div>';
    return;
  }
  el.innerHTML = '<div class="lb-rows">' + lb.map((a, i) => {
    const rank = i + 1;
    const rankClass = rank <= 3 ? `rank-${rank}` : '';
    const activeClass = a.active ? 'active' : '';
    const dotClass = a.active ? '' : 'idle';
    const medal = rank === 1 ? '★' : rank === 2 ? '☆' : rank === 3 ? '✦' : String(rank).padStart(2, '0');
    return `<div class="lb-row ${rankClass} ${activeClass}">
      <div class="lb-rank">${medal}</div>
      <div class="lb-name"><span class="dot ${dotClass}"></span>${escapeHtml(a.name)}</div>
      <div class="lb-total">${a.total.toLocaleString()}</div>
      <div class="lb-rps">${a.rps}</div>
    </div>`;
  }).join('') + '</div>';
}

function renderBars(id, data, labelFn) {
  const entries = Object.entries(data).sort((a,b) => b[1] - a[1]).slice(0, 8);
  if (entries.length === 0) {
    document.getElementById(id).innerHTML = '<div class="empty" style="padding:20px;">no data</div>';
    return;
  }
  const max = Math.max(...entries.map(e => e[1]));
  document.getElementById(id).innerHTML = entries.map(([k, v]) => `
    <div class="bar-row">
      <div class="bar-cell">
        <span class="bar-key">${labelFn ? labelFn(k) : escapeHtml(k)}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${(v/max)*100}%"></div></div>
      </div>
      <span class="bar-num">${v.toLocaleString()}</span>
    </div>`).join('');
}

function renderFeed(rows) {
  const feed = document.getElementById('feed');
  if (!rows || rows.length === 0) {
    feed.innerHTML = '<div class="empty">waiting for incoming traffic...</div>';
    return;
  }
  const newKeys = new Set(rows.map(r => r.time + r.path + r.attacker));
  feed.innerHTML = rows.map(r => {
    const key = r.time + r.path + r.attacker;
    const isNew = !lastFeedKeys.has(key);
    return `<div class="feed-row${isNew ? ' new' : ''}">
      <span class="dim">${r.time}</span>
      <span><span class="method method-${r.method}">${r.method}</span></span>
      <span>${escapeHtml(r.path)}</span>
      <span class="status-${String(r.status)[0]}">[${r.status}]</span>
      <span class="dim">${escapeHtml(r.attacker)}</span>
    </div>`;
  }).join('');
  lastFeedKeys = newKeys;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function formatUptime(s) {
  const h = String(Math.floor(s/3600)).padStart(2,'0');
  const m = String(Math.floor((s%3600)/60)).padStart(2,'0');
  const sec = String(Math.floor(s%60)).padStart(2,'0');
  return `${h}:${m}:${sec}`;
}

async function resetStats() {
  if (!confirm('borrar todas las stats y el leaderboard?')) return;
  await fetch('/reset', {method:'POST'});
  lastFeedKeys.clear();
  update();
}

update();
setInterval(update, 400);
</script>
</body>
</html>"""


@app.route('/dashboard')
def dashboard():
    return Response(DASHBOARD, mimetype='text/html')


# ============== HELPERS DE ARRANQUE ==============

def get_local_ips():
    """Encuentra las IPs locales para que los compañeros se puedan conectar."""
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ip = info[4][0]
            if ':' not in ip and not ip.startswith('127.'):
                ips.add(ip)
    except Exception:
        pass
    return sorted(ips)


def banner(ips):
    print()
    print("    ╔══════════════════════════════════════════════════════════╗")
    print("    ║     JMETER TARGET — CLASSROOM EDITION  //  v2.0          ║")
    print("    ╠══════════════════════════════════════════════════════════╣")
    print("    ║                                                          ║")
    print("    ║  COMPARTE estas URLs con tu salón:                       ║")
    if ips:
        for ip in ips:
            line = f"    ║    >> http://{ip}:8000"
            print(line + " " * (62 - len(line)) + "║")
    else:
        print("    ║    (no se detectaron IPs en la red)                      ║")
    print("    ║                                                          ║")
    print("    ║  Tú abre en tu browser:                                  ║")
    if ips:
        line = f"    ║    http://{ips[0]}:8000/dashboard"
        print(line + " " * (62 - len(line)) + "║")
    else:
        print("    ║    http://localhost:8000/dashboard                       ║")
    print("    ║                                                          ║")
    print("    ║  Cómo se identifica cada estudiante en JMeter:           ║")
    print("    ║    HTTP Header Manager → X-Attacker: tu_nombre           ║")
    print("    ║    O en el path: /api/users?from=tu_nombre               ║")
    print("    ║                                                          ║")
    print("    ║  ¿Firewall? abre el puerto:                              ║")
    print("    ║    sudo ufw allow 8000/tcp                               ║")
    print("    ║                                                          ║")
    print("    ╚══════════════════════════════════════════════════════════╝")
    print()


if __name__ == '__main__':
    PORT = int(os.environ.get('PORT', 8000))
    ips = get_local_ips()
    banner(ips)
    try:
        from waitress import serve
        print(f"    [+] usando Waitress en puerto {PORT}\n")
        serve(app, host='0.0.0.0', port=PORT, threads=16, _quiet=False)
    except ImportError:
        print(f"    [!] waitress no instalado — usando Flask dev server en puerto {PORT}")
        print("    [!] para mejor performance:  pip install waitress\n")
        app.run(host='0.0.0.0', port=PORT, threaded=True, debug=False)
