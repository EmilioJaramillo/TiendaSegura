"""
Pruebas automatizadas funcionales y de SEGURIDAD de TiendaSegura.
Sobre el código vulnerable deben FALLAR (evidencian la vulnerabilidad);
sobre el código corregido deben PASAR (evidencian la mitigación).
Cada prueba indica la vulnerabilidad (VULN-XX) y su CWE.
"""
import base64
import pickle
import re

import app as tienda


def _csrf(client, ruta):
    html = client.get(ruta).get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else ""


def _login(client, usuario, password):
    return client.post(
        "/login",
        data={"usuario": usuario, "password": password, "csrf_token": _csrf(client, "/login")},
    )


# ---------------- Funcionales ----------------
def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.get_json() == {"status": "ok"}


def test_login_valido(client):
    r = _login(client, "jperez", "123456")
    assert r.status_code == 302 and "/perfil/2" in r.headers["Location"]


def test_busqueda_funciona(client):
    assert "Zapatilla Running" in client.get("/buscar?q=Zapa").get_data(as_text=True)


# ---------------- Seguridad ----------------
def test_vuln01_sqli_login(client):
    """VULN-01 SQL Injection en login (CWE-89)"""
    r = _login(client, "admin' --", "x")
    assert r.status_code == 401


def test_vuln02_sqli_buscar(client):
    """VULN-02 SQL Injection UNION en búsqueda (CWE-89)"""
    r = client.get("/buscar?q=' UNION SELECT usuario, password FROM usuarios --")
    assert "admin" not in r.get_data(as_text=True).split("Resultados para")[1].split("</p>", 1)[1]


def test_vuln03_xss_reflejado(client):
    """VULN-03 XSS reflejado (CWE-79)"""
    r = client.get("/buscar?q=<script>alert(1)</script>")
    assert "<script>alert(1)</script>" not in r.get_data(as_text=True)


def test_vuln04_xss_almacenado(client):
    """VULN-04 XSS almacenado en comentarios (CWE-79)"""
    client.post("/comentarios", data={"autor": "x", "texto": "<img src=x onerror=alert(1)>",
                                      "csrf_token": _csrf(client, "/comentarios")})
    assert "<img src=x onerror=alert(1)>" not in client.get("/comentarios").get_data(as_text=True)


def test_vuln05_inyeccion_comandos(client):
    """VULN-05 OS Command Injection en /diagnostico (CWE-78)"""
    _login(client, "jperez", "123456")
    r = client.get("/diagnostico?host=127.0.0.1;echo PWNED_CMD")
    assert "PWNED_CMD" not in r.get_data(as_text=True) and r.status_code == 400


def test_vuln06_path_traversal(client):
    """VULN-06 Path Traversal en /factura (CWE-22)"""
    _login(client, "jperez", "123456")
    r = client.get("/factura?archivo=../../app.py")
    assert "import" not in r.get_data(as_text=True) and r.status_code in (400, 403, 404)


def test_vuln07_deserializacion_insegura(client):
    """VULN-07 Deserialización insegura con pickle -> RCE (CWE-502)"""
    class Payload:
        def __reduce__(self):
            return (eval, ("'RCE_' + 'EJECUTADO'",))
    datos = base64.b64encode(pickle.dumps(Payload())).decode()
    r = client.post("/preferencias", data={"datos": datos, "csrf_token": _csrf(client, "/preferencias")})
    assert "RCE_EJECUTADO" not in r.get_data(as_text=True)


def test_vuln08_ssrf(client):
    """VULN-08 Server-Side Request Forgery en /vista-previa (CWE-918)"""
    r = client.get("/vista-previa?url=http://127.0.0.1:1/api/pagos/config")
    assert r.status_code == 400


def test_vuln09_bypass_admin(client):
    """VULN-09 Control de acceso roto: ?rol=admin (CWE-639/285)"""
    r = client.get("/admin/usuarios?rol=admin")
    assert r.status_code == 403


def test_vuln10_api_key_expuesta(client):
    """VULN-10 Exposición de secretos / API key (CWE-200/798)"""
    r = client.get("/api/pagos/config")
    assert "sk_live" not in r.get_data(as_text=True)


def test_vuln11_idor_perfil(client):
    """VULN-11 IDOR: ver perfil ajeno con tarjeta (CWE-639)"""
    _login(client, "jperez", "123456")
    r = client.get("/perfil/1")
    assert r.status_code == 403 and "4111111111111111" not in r.get_data(as_text=True)


def test_vuln12_cookie_httponly(client):
    """VULN-12 Cookie de sesión sin HttpOnly (CWE-1004)"""
    r = _login(client, "jperez", "123456")
    cookies = r.headers.getlist("Set-Cookie")
    sesion = [c for c in cookies if c.startswith("session=")]
    assert sesion and "HttpOnly" in sesion[0]
    assert not any(c.startswith("recordar_usuario=") for c in cookies)


def test_vuln13_debug_desactivado(client):
    """VULN-13 Modo debug activo (CWE-489)"""
    assert tienda.app.config["DEBUG"] is False


def test_vuln14_hash_debil(client):
    """VULN-14 Contraseñas con MD5 sin sal (CWE-327/916)"""
    fila = tienda.sqlite3.connect(tienda.DB_PATH).execute(
        "SELECT password FROM usuarios WHERE usuario='jperez'").fetchone()
    assert fila[0] != "e10adc3949ba59abbe56e057f20f883e"


def test_vuln15_cabeceras_seguridad(client):
    """VULN-15 Falta de cabeceras de seguridad (CWE-693/1021)"""
    h = client.get("/").headers
    for cab in ("Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options"):
        assert cab in h


def test_vuln16_csrf(client):
    """VULN-16 Formularios sin token CSRF (CWE-352)"""
    r = client.post("/comentarios", data={"autor": "csrf", "texto": "sin token"})
    assert r.status_code == 400
