"""
TiendaSegura - Versión CORREGIDA
OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3
Autor: Emilio Jaramillo

Este archivo es el app.py original con las vulnerabilidades corregidas.
Cada cambio que hice lo marqué con un comentario [FIX-XX] para poder
relacionarlo con la tabla de vulnerabilidades del informe y con las
pruebas automatizadas de tests/test_seguridad.py (VULN-01 a VULN-16).
"""
import base64
import binascii
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import subprocess  # nosec B404 - se usa solo para el ping, sin shell (ver FIX-14)
import time
from collections import defaultdict, deque
from functools import wraps
from urllib.parse import urlparse

import requests
from flask import Flask, abort, g, redirect, render_template_string, request, session
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------
# [FIX-01] Antes la SECRET_KEY estaba escrita en el código ("duoc-super-secreto-123")
# y cualquiera que viera el repo podía falsificar cookies de sesión. Ahora la leo
# de una variable de entorno; si no existe, genero una aleatoria al iniciar.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

# [FIX-02] La cookie de sesión tenía HttpOnly=False, por eso con el XSS se podía
# leer con document.cookie. La dejé HttpOnly, con SameSite=Lax (ayuda contra CSRF)
# y Secure configurable (en local uso http, en producción debería ir en 1).
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"
app.config["PERMANENT_SESSION_LIFETIME"] = 1800  # la sesión dura 30 minutos

# [FIX-03] DEBUG=True mostraba el depurador de Werkzeug cuando había un error
# (lo vi al probar el XSS con comillas). Ese depurador deja ejecutar código Python
# desde el navegador, así que en producción tiene que ir apagado.
app.config["DEBUG"] = False

# Limito el tamaño de las peticiones a 64 KB para evitar abusos.
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "data", "tienda.db")
FACTURAS_DIR = os.path.join(BASE_DIR, "data", "facturas")

ADMIN_USER = "admin"
# [FIX-01] La clave del admin ("admin123") y la API key de pagos también estaban
# en el código. Ahora vienen de variables de entorno que Jenkins entrega al
# desplegar el contenedor. Si no se define la clave, se genera una aleatoria.
ADMIN_PASS = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(16)
API_KEY_PAGOS = os.environ.get("API_KEY_PAGOS", "")

# Lista de dominios permitidos para la vista previa de imágenes (ver FIX-17).
HOSTS_VISTA_PREVIA = {
    h.strip().lower()
    for h in os.environ.get("PREVIEW_ALLOWED_HOSTS", "images.unsplash.com").split(",")
    if h.strip()
}

# [FIX-04] El logging estaba en DEBUG y además guardaba la contraseña de cada
# intento de login. Lo bajé a INFO y nunca registro contraseñas.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("tiendasegura")

# Métricas para Prometheus / Grafana (endpoint /metrics)
metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="2.0.0-secure")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")

# Métrica nueva que agregué: cuenta cada ataque que la app bloquea, separado por
# tipo. Con esto en Grafana no solo veo que hay un ataque, también veo que se
# está bloqueando (en la versión vulnerable este panel quedaba en 0).
EVENTOS_SEG = Counter(
    "tiendasegura_eventos_seguridad_total",
    "Eventos de seguridad bloqueados por la aplicación",
    ["tipo"],
)


def evento_seguridad(tipo, detalle=""):
    """Suma 1 a la métrica y deja un registro en el log para auditoría."""
    EVENTOS_SEG.labels(tipo=tipo).inc()
    ip = request.remote_addr if request else "-"
    log.warning("EVENTO_SEGURIDAD tipo=%s ip=%s detalle=%s", tipo, ip, _limpiar_log(detalle))


def _limpiar_log(valor):
    # [FIX-04] Quito saltos de línea para que un atacante no pueda inyectar
    # líneas falsas en el log (log injection) y corto el texto a 100 caracteres.
    return re.sub(r"[\r\n\t]", "_", str(valor))[:100]


# ---------------------------------------------------------------------------
# Base de datos
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def hash_password(texto):
    # [FIX-05] Antes se usaba MD5 sin sal. Comprobé que los hashes de jperez y
    # mgonzalez ("123456" y "password") se revierten al tiro buscándolos en
    # internet. Ahora uso PBKDF2-SHA256 con sal y 600.000 iteraciones
    # (lo que recomienda OWASP), usando la función que ya trae Werkzeug.
    return generate_password_hash(texto, method="pbkdf2:sha256:600000")


def init_db():
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript(
        """
        DROP TABLE IF EXISTS usuarios;
        DROP TABLE IF EXISTS productos;
        DROP TABLE IF EXISTS comentarios;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT, password TEXT,
                               email TEXT, rut TEXT, tarjeta TEXT, rol TEXT);
        CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
        CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        """
    )
    usuarios = [
        (1, ADMIN_USER, hash_password(ADMIN_PASS), "admin@tiendasegura.cl", "11.111.111-1", "4111111111111111", "admin"),
        (2, "jperez", hash_password("123456"), "jperez@correo.cl", "12.345.678-9", "5500000000000004", "cliente"),
        (3, "mgonzalez", hash_password("password"), "mgonzalez@correo.cl", "9.876.543-2", "340000000000009", "cliente"),
    ]
    c.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?,?,?)", usuarios)
    productos = [
        (1, "Zapatilla Running", 49990),
        (2, "Zapato Formal", 59990),
        (3, "Sandalia Verano", 19990),
        (4, "Bota Trekking", 89990),
    ]
    c.executemany("INSERT INTO productos VALUES (?,?,?)", productos)
    conn.commit()
    conn.close()
    for i in (1, 2, 3):
        with open(os.path.join(FACTURAS_DIR, f"factura_{i}.txt"), "w", encoding="utf-8") as f:
            f.write(f"Factura N° {1000 + i} - TiendaSegura\n")


# ---------------------------------------------------------------------------
# Controles generales: CSRF, autenticación, cabeceras y límite de intentos
# ---------------------------------------------------------------------------
def csrf_token():
    """Genera (una vez por sesión) el token anti-CSRF que va en los formularios."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def proteger_csrf():
    # [FIX-06] ZAP marcó "Absence of Anti-CSRF Tokens". Ahora cada formulario POST
    # lleva un token oculto y aquí reviso que coincida con el de la sesión.
    # Uso hmac.compare_digest para que la comparación no filtre info por tiempo.
    if request.method == "POST":
        enviado = request.form.get("csrf_token", "")
        esperado = session.get("csrf", "")
        if not esperado or not hmac.compare_digest(enviado, esperado):
            evento_seguridad("csrf_invalido", request.path)
            abort(400)


@app.after_request
def cabeceras_seguridad(resp):
    # [FIX-07] ZAP reportó que faltaban varias cabeceras de seguridad. Las agrego
    # a todas las respuestas:
    #  - CSP: el navegador solo ejecuta scripts del propio sitio (segunda capa contra XSS)
    #  - X-Frame-Options / frame-ancestors: evita clickjacking
    #  - nosniff: el navegador no "adivina" el tipo de archivo
    #  - Server: oculto la versión de Werkzeug/Python que antes se mostraba
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Server"] = "TiendaSegura"
    return resp


def login_requerido(f):
    """Decorador: si no hay sesión iniciada, manda al login."""
    @wraps(f)
    def envoltura(*args, **kwargs):
        if "id" not in session:
            evento_seguridad("acceso_no_autenticado", request.path)
            return redirect("/login")
        return f(*args, **kwargs)
    return envoltura


def admin_requerido(f):
    # [FIX-08] Antes bastaba con agregar ?rol=admin a la URL para entrar al panel
    # de admin (lo probé y funcionó). El rol nunca debe venir del cliente; ahora
    # solo se revisa el rol guardado en la sesión del servidor al hacer login.
    @wraps(f)
    def envoltura(*args, **kwargs):
        if session.get("rol") != "admin":
            evento_seguridad("acceso_admin_denegado", request.path)
            return pagina("<p>Acceso denegado</p>"), 403
        return f(*args, **kwargs)
    return envoltura


# [FIX-09] Con el simulador vi que se podían hacer 25 intentos de login seguidos
# sin ningún bloqueo. Ahora permito máximo 5 intentos fallidos por IP cada
# 5 minutos; después responde 429 (Too Many Requests).
MAX_INTENTOS = 5
VENTANA_SEG = 300
_intentos = defaultdict(deque)


def bloqueado(ip):
    ahora = time.time()
    cola = _intentos[ip]
    # borro los intentos que ya salieron de la ventana de 5 minutos
    while cola and ahora - cola[0] > VENTANA_SEG:
        cola.popleft()
    return len(cola) >= MAX_INTENTOS


# ---------------------------------------------------------------------------
# Plantillas
# ---------------------------------------------------------------------------
BASE_INICIO = """
<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav><a href="/">Inicio</a> | <a href="/buscar">Buscar</a> | <a href="/comentarios">Comentarios</a> |
<a href="/diagnostico">Diagnóstico</a> | <a href="/preferencias">Preferencias</a> |
<a href="/vista-previa">Vista previa</a> | <a href="/login">Login</a> | <a href="/logout">Salir</a></nav>
<hr>
"""
BASE_FIN = "</body></html>"


def pagina(plantilla, **contexto):
    # [FIX-10] Esta es la corrección principal del XSS. Antes el HTML se armaba con
    # f-strings y se mostraba con "| safe", entonces lo que escribía el usuario
    # se insertaba tal cual (por eso funcionó el "SITIO HACKEADO").
    # Ahora la plantilla es fija y los datos se pasan como variables {{ }}, así
    # Jinja2 los escapa automáticamente (< pasa a &lt;) y quedan como texto.
    return render_template_string(BASE_INICIO + plantilla + BASE_FIN, **contexto)


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------
@app.route("/")
def inicio():
    usuario = session.get("usuario", "visitante")
    return pagina("<p>Bienvenido, {{ u }}.</p><p>Tu tienda de calzado favorita.</p>", u=usuario)


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina(
            """<form method="post">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            Usuario: <input name="usuario" maxlength="50"><br>
            Contraseña: <input name="password" type="password" maxlength="128"><br>
            <button>Ingresar</button></form>"""
        )

    ip = request.remote_addr or "-"
    # [FIX-09] Primero reviso si esta IP ya superó el límite de intentos.
    if bloqueado(ip):
        evento_seguridad("login_bloqueado_rate_limit", ip)
        return pagina("<p>Demasiados intentos. Espera unos minutos.</p>"), 429

    usuario = request.form.get("usuario", "")[:50]
    password = request.form.get("password", "")[:128]
    # [FIX-04] Antes aquí se escribía la contraseña en el log. Ahora solo usuario e IP.
    log.info("Intento de login usuario=%s ip=%s", _limpiar_log(usuario), ip)

    # [FIX-11] SQL Injection: antes la consulta se armaba concatenando texto, y con
    # "admin' --" se comentaba la parte de la contraseña y entraba como admin.
    # Ahora uso una consulta parametrizada (?): el valor viaja separado de la
    # consulta y la base de datos nunca lo interpreta como código SQL.
    # Además la contraseña ya no se compara en el SQL, se verifica con su hash.
    fila = get_db().execute("SELECT * FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
    if fila and check_password_hash(fila["password"], password):
        LOGIN_OK.inc()
        _intentos.pop(ip, None)
        # [FIX-02] Limpio la sesión antes de crear la nueva (evita fijación de sesión).
        session.clear()
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        # [FIX-02] Eliminé la cookie "recordar_usuario": guardaba el usuario en texto
        # plano y sin ninguna protección, y no era necesaria.
        return redirect(f"/perfil/{fila['id']}")

    LOGIN_FAIL.inc()
    _intentos[ip].append(time.time())
    # Mensaje genérico: no digo si falló el usuario o la contraseña, y tampoco
    # devuelvo lo que escribió el usuario (antes se reflejaba sin escapar).
    return pagina("<p>Usuario o contraseña incorrecta.</p>"), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/perfil/<int:user_id>")
@login_requerido
def perfil(user_id):
    # [FIX-12] IDOR: logueado como jperez pude ver /perfil/1 (el admin) con su
    # tarjeta completa. Ahora solo puedes ver tu propio perfil, salvo que seas admin.
    if session.get("id") != user_id and session.get("rol") != "admin":
        evento_seguridad("idor_perfil", user_id)
        return pagina("<p>Acceso denegado</p>"), 403
    fila = get_db().execute("SELECT * FROM usuarios WHERE id = ?", (user_id,)).fetchone()
    if not fila:
        return pagina("<p>No existe.</p>"), 404
    # [FIX-13] Minimización de datos: no hay razón para mostrar la tarjeta completa,
    # así que solo muestro los últimos 4 dígitos.
    tarjeta = "**** **** **** " + fila["tarjeta"][-4:]
    return pagina(
        """<h2>Perfil de {{ f['usuario'] }}</h2>
        <p>Email: {{ f['email'] }}</p><p>RUT: {{ f['rut'] }}</p>
        <p>Tarjeta: {{ tarjeta }}</p><p>Rol: {{ f['rol'] }}</p>
        <p><a href="/factura?archivo=factura_{{ f['id'] }}.txt">Ver factura</a></p>""",
        f=fila,
        tarjeta=tarjeta,
    )


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")[:100]
    # [FIX-11] Mismo problema que el login: con UNION SELECT saqué los usuarios y
    # sus hashes. Ahora el texto de búsqueda va como parámetro, no concatenado.
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ?", (f"%{q}%",)
    ).fetchall()
    # [FIX-10] La búsqueda se muestra con {{ q }}, así que si alguien manda
    # <script> se ve como texto y no se ejecuta (XSS reflejado).
    return pagina(
        """<form><input name="q" value="{{ q }}"><button>Buscar</button></form>
        <p>Resultados para: {{ q }}</p>
        <ul>{% for f in filas %}<li>{{ f['nombre'] }} - ${{ f['precio'] }}</li>{% endfor %}</ul>""",
        q=q,
        filas=filas,
    )


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        # Limito el largo del nombre y del comentario y no guardo comentarios vacíos.
        autor = (request.form.get("autor", "") or "anónimo").strip()[:50]
        texto = request.form.get("texto", "").strip()[:500]
        if texto:
            db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
            db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios").fetchall()
    # [FIX-10] XSS almacenado: ZAP dejó un alert(1) guardado que se ejecutaba a
    # cualquiera que entrara a esta página. Al mostrar los comentarios con {{ }}
    # el contenido se escapa y queda como texto inofensivo.
    return pagina(
        """<form method="post">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        Nombre: <input name="autor" maxlength="50"><br>
        Comentario: <textarea name="texto" maxlength="500"></textarea><br><button>Publicar</button></form>
        <ul>{% for f in filas %}<li><b>{{ f['autor'] }}</b>: {{ f['texto'] }}</li>{% endfor %}</ul>""",
        filas=filas,
    )


# Expresión regular para validar un nombre de host o una IP: solo letras, números,
# puntos y guiones. Así no pueden pasar caracteres como ; | & $ ` que usa la shell.
HOST_VALIDO = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$")


@app.route("/diagnostico")
@login_requerido
def diagnostico():
    host = request.args.get("host")
    if not host:
        return pagina('<form>Host a verificar: <input name="host"><button>Ping</button></form>')
    # [FIX-14] Inyección de comandos: con "127.0.0.1;id;cat /etc/passwd" pude
    # ejecutar comandos en el servidor, porque se usaba shell=True y se
    # concatenaba el host. Lo corregí con dos medidas:
    #   1) Valido el host con una lista blanca (regex de arriba).
    #   2) Llamo a ping con una lista de argumentos y SIN shell, entonces aunque
    #      llegara un ";" no se interpretaría como otro comando.
    # Además ahora hay que estar logueado para usar esta herramienta.
    if not HOST_VALIDO.match(host):
        evento_seguridad("inyeccion_comandos", host)
        return pagina("<p>Host inválido.</p>"), 400
    opcion = "-n" if os.name == "nt" else "-c"
    try:
        r = subprocess.run(  # nosec B603 B607 - argumentos fijos, sin shell y host validado
            ["ping", opcion, "1", host], capture_output=True, timeout=10, check=False
        )
        salida = r.stdout.decode(errors="ignore")
    except (FileNotFoundError, subprocess.TimeoutExpired):
        salida = "No fue posible ejecutar el diagnóstico."
    return pagina("<pre>{{ s }}</pre>", s=salida)


# Las facturas solo pueden llamarse "factura_<número>.txt".
FACTURA_VALIDA = re.compile(r"^factura_(\d+)\.txt$")


@app.route("/factura")
@login_requerido
def factura():
    archivo = request.args.get("archivo", "")
    # [FIX-15] Path Traversal: con ?archivo=../../app.py pude leer el código fuente
    # completo con todos los secretos. Ahora:
    #   1) El nombre tiene que calzar exacto con "factura_N.txt" (lista blanca).
    #   2) Solo puedes ver tu propia factura (también era un IDOR).
    #   3) Por si acaso, reviso que la ruta final quede dentro de la carpeta de facturas.
    m = FACTURA_VALIDA.match(archivo)
    if not m:
        evento_seguridad("path_traversal", archivo)
        return pagina("<p>Archivo inválido.</p>"), 400
    if int(m.group(1)) != session.get("id") and session.get("rol") != "admin":
        evento_seguridad("idor_factura", archivo)
        return pagina("<p>Acceso denegado</p>"), 403
    base = os.path.realpath(FACTURAS_DIR)
    ruta = os.path.realpath(os.path.join(base, archivo))
    if os.path.commonpath([base, ruta]) != base or not os.path.isfile(ruta):
        return pagina("<p>No existe.</p>"), 404
    with open(ruta, encoding="utf-8") as f:
        return pagina("<pre>{{ c }}</pre>", c=f.read())


# Valores que acepto en las preferencias; cualquier otra cosa se rechaza.
CLAVES_PREFS = {"tema": {"claro", "oscuro"}, "idioma": {"es", "en"}}


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    if request.method == "POST":
        datos = request.form.get("datos", "")
        # [FIX-16] Deserialización insegura: pickle.loads() puede ejecutar código
        # al cargar los datos, y en la prueba automática logré ejecutar un eval().
        # Lo cambié por JSON, que solo representa datos (diccionarios, textos,
        # números) y no puede ejecutar nada. Además valido claves y valores.
        try:
            prefs = json.loads(base64.b64decode(datos, validate=True).decode("utf-8"))
        except (binascii.Error, ValueError, UnicodeDecodeError):
            evento_seguridad("deserializacion_invalida", datos[:40])
            return pagina("<p>Formato de preferencias inválido.</p>"), 400
        if not isinstance(prefs, dict) or any(
            k not in CLAVES_PREFS or v not in CLAVES_PREFS[k] for k, v in prefs.items()
        ):
            evento_seguridad("deserializacion_invalida", str(prefs)[:40])
            return pagina("<p>Preferencias no permitidas.</p>"), 400
        return pagina("<p>Preferencias importadas: {{ p }}</p>", p=prefs)
    ejemplo = base64.b64encode(json.dumps({"tema": "oscuro", "idioma": "es"}).encode()).decode()
    return pagina(
        """<form method="post">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        Pega tus preferencias exportadas:<br>
        <textarea name="datos" cols="60">{{ e }}</textarea><br><button>Importar</button></form>""",
        e=ejemplo,
    )


def url_permitida(url):
    # [FIX-17] SSRF: el servidor descargaba cualquier URL que le pasaran, incluso
    # internas como 169.254.169.254 (metadatos de la nube) o la propia app.
    # Ahora solo acepto URLs que:
    #   - usen https
    #   - apunten a un dominio de la lista permitida
    #   - y que ese dominio NO resuelva a una IP privada o local
    p = urlparse(url)
    if p.scheme != "https" or not p.hostname or p.hostname.lower() not in HOSTS_VISTA_PREVIA:
        return False
    try:
        for info in socket.getaddrinfo(p.hostname, p.port or 443):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False
    except (socket.gaierror, ValueError):
        return False
    return True


@app.route("/vista-previa")
def vista_previa():
    url = request.args.get("url", "")
    if not url:
        return pagina('<form>URL de imagen del producto: <input name="url"><button>Ver</button></form>')
    if not url_permitida(url):
        evento_seguridad("ssrf", url)
        return pagina("<p>URL no permitida.</p>"), 400
    try:
        # allow_redirects=False para que no me redirijan a una IP interna después
        # de pasar la validación.
        r = requests.get(url, timeout=5, allow_redirects=False, stream=True)
        tipo = r.headers.get("Content-Type", "")
        r.close()
    except requests.RequestException:
        return pagina("<p>No se pudo obtener la imagen.</p>"), 502
    # Antes se mostraban 2000 caracteres de la respuesta remota; ahora solo el
    # código y el tipo de contenido, para no filtrar información.
    return pagina("<p>Código {{ c }} - Tipo {{ t }}</p>", c=r.status_code, t=tipo)


@app.route("/admin/usuarios")
@admin_requerido
def admin_usuarios():
    # [FIX-08] Protegido con @admin_requerido (ya no sirve ?rol=admin) y quité la
    # columna password: ni siquiera el admin necesita ver los hashes.
    filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios").fetchall()
    return pagina(
        "<h2>Usuarios</h2><ul>{% for f in filas %}<li>{{ f['id'] }} - {{ f['usuario'] }} - {{ f['email'] }} - {{ f['rol'] }}</li>{% endfor %}</ul>",
        filas=filas,
    )


@app.route("/api/pagos/config")
@admin_requerido
def config_pagos():
    # [FIX-01] Este endpoint devolvía la API key de producción a cualquiera.
    # Ahora requiere ser admin y solo informa SI la key está configurada,
    # nunca su valor.
    return {"ambiente": "produccion", "api_key_configurada": bool(API_KEY_PAGOS)}


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
@app.errorhandler(500)
def error_generico(e):
    # [FIX-03] Páginas de error genéricas: ya no se muestra el traceback con rutas
    # internas y código (ZAP lo marcó como "Application Error Disclosure").
    codigo = getattr(e, "code", 500) or 500
    return pagina("<p>Error {{ c }}</p>", c=codigo), codigo


if __name__ == "__main__":
    init_db()
    # [FIX-03] debug=False. Además el host se toma de una variable de entorno:
    # en mi PC escucha solo en 127.0.0.1 y en el contenedor Docker en 0.0.0.0
    # (eso lo define el Dockerfile con ENV HOST=0.0.0.0).
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")), debug=False)
