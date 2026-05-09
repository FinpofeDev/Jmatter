# JMeter Target — Classroom Edition

Servidor de prueba con dashboard en vivo para que un salón completo le pegue
con JMeter desde cualquier red.

## Archivos

- `target_server.py` — el servidor Flask con dashboard
- `requirements.txt` — dependencias Python

## Correr local (LAN)

```bash
pip install -r requirements.txt
python3 target_server.py
```

El servidor arranca en `http://localhost:8000`.

## Deploy a Render (público en internet)

1. Sube los archivos a un repo de GitHub
2. Ve a https://render.com → crea cuenta con GitHub
3. **New + → Web Service** → conecta tu repo
4. Configura:
   - **Runtime:** Python 3
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `python target_server.py`
   - **Plan:** Free
5. Click **Create Web Service**
6. Espera 2-3 min al primer deploy → te da una URL `https://tu-app.onrender.com`

Comparte esa URL + `/dashboard` con tus compañeros.

## Endpoints

| Method | Path | Descripción |
|--------|------|-------------|
| GET | `/` | Health check |
| GET | `/api/users` | Lista fake de usuarios |
| POST | `/api/echo` | Regresa el body |
| GET | `/api/slow` | 1s de latencia |
| GET | `/api/error` | ~30% chance de 500 |
| POST | `/login` | Devuelve un token (Bearer) |
| POST | `/api/post` | Requiere token |
| POST | `/api/like` | Requiere token |
| GET | `/dashboard` | UI de stats en vivo |
| GET | `/stats` | Stats en JSON |
| POST | `/reset` | Borra todas las stats |

## Identificación en JMeter

Cada estudiante debe poner su nombre en el header HTTP:

```
X-Attacker: su-nombre
```

(o `?from=su-nombre` en la URL)
