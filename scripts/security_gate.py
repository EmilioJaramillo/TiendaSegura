"""
Quality Gate de seguridad + registro de trazabilidad del pipeline.

Lee los reportes generados por Jenkins (Bandit, pip-audit, pytest, Trivy, ZAP),
escribe un resumen en reports/resumen_seguridad.md, agrega una línea al
registro de auditoría reports/trazabilidad.json y, si ENFORCE=true,
detiene el pipeline cuando hay hallazgos de severidad alta.

Uso:  python3 scripts/security_gate.py pre|post
"""
import json
import os
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

R = "reports"


def cargar_json(nombre):
    try:
        with open(os.path.join(R, nombre), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def bandit():
    d = cargar_json("bandit.json") or {"results": []}
    sev = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in d.get("results", []):
        sev[r["issue_severity"]] = sev.get(r["issue_severity"], 0) + 1
    return sev


def pip_audit():
    d = cargar_json("pip-audit.json") or {"dependencies": []}
    deps = d.get("dependencies", [])
    vulns = sum(len(x.get("vulns", [])) for x in deps)
    paquetes = sorted({x["name"] for x in deps if x.get("vulns")})
    return vulns, paquetes


def secretos():
    d = cargar_json("secretos.json") or {"results": {}}
    return sum(len(v) for v in d.get("results", {}).values())


def pruebas():
    try:
        raiz = ET.parse(os.path.join(R, "junit.xml")).getroot()
        s = raiz if raiz.tag == "testsuite" else raiz.find("testsuite")
        return int(s.get("tests", 0)), int(s.get("failures", 0)) + int(s.get("errors", 0))
    except (OSError, ET.ParseError, AttributeError):
        return 0, 0


def trivy():
    d = cargar_json("trivy.json") or {}
    sev = {"CRITICAL": 0, "HIGH": 0}
    for res in d.get("Results", []) or []:
        for v in res.get("Vulnerabilities", []) or []:
            if v.get("Severity") in sev:
                sev[v["Severity"]] += 1
    return sev


def zap():
    d = cargar_json("zap_report.json") or {}
    riesgo = {"Alto": 0, "Medio": 0, "Bajo": 0, "Info": 0}
    nombres = {"3": "Alto", "2": "Medio", "1": "Bajo", "0": "Info"}
    for sitio in d.get("site", []):
        for a in sitio.get("alerts", []):
            riesgo[nombres.get(str(a.get("riskcode")), "Info")] += 1
    return riesgo


def main():
    fase = sys.argv[1] if len(sys.argv) > 1 else "pre"
    enforce = os.environ.get("ENFORCE_SECURITY_GATE", "false").lower() == "true"
    os.makedirs(R, exist_ok=True)

    b = bandit()
    pv, pp = pip_audit()
    sec = secretos()
    tt, tf = pruebas()
    tv = trivy()
    zr = zap() if fase == "post" else None

    lineas = [
        f"# Resumen de seguridad - Build #{os.environ.get('BUILD_NUMBER', '-')} ({fase})",
        "",
        f"- Rama: {os.environ.get('BRANCH_NAME', os.environ.get('GIT_BRANCH', '-'))}",
        f"- Commit: {os.environ.get('GIT_COMMIT', '-')}",
        f"- Fecha (UTC): {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        "",
        "| Control | Herramienta | Resultado |",
        "|---|---|---|",
        f"| SAST | Bandit | Alta={b['HIGH']} Media={b['MEDIUM']} Baja={b['LOW']} |",
        f"| Secretos | detect-secrets | {sec} posibles secretos |",
        f"| SCA | pip-audit | {pv} vulnerabilidades en {len(pp)} paquetes {', '.join(pp)} |",
        f"| Pruebas | pytest | {tt - tf}/{tt} OK, {tf} fallidas |",
        f"| Imagen | Trivy | Critical={tv['CRITICAL']} High={tv['HIGH']} |",
    ]
    if zr is not None:
        lineas.append(
            f"| DAST | OWASP ZAP | Alto={zr['Alto']} Medio={zr['Medio']} Bajo={zr['Bajo']} Info={zr['Info']} |"
        )

    bloqueos = []
    if fase == "pre":
        if b["HIGH"] > 0:
            bloqueos.append(f"Bandit reporta {b['HIGH']} hallazgos de severidad ALTA")
        if pv > 0:
            bloqueos.append(f"pip-audit reporta {pv} CVE en dependencias")
        if tf > 0:
            bloqueos.append(f"{tf} pruebas de seguridad/funcionales fallidas")
    elif zr and zr["Alto"] > 0:
        bloqueos.append(f"OWASP ZAP reporta {zr['Alto']} alertas de riesgo ALTO")

    estado = "APROBADO" if not bloqueos else ("BLOQUEADO" if enforce else "ADVERTENCIA (gate no forzado)")
    lineas += ["", f"**Quality Gate ({fase}): {estado}**"] + [f"- {x}" for x in bloqueos]

    modo = "w" if fase == "pre" else "a"
    with open(os.path.join(R, "resumen_seguridad.md"), modo, encoding="utf-8") as f:
        f.write("\n".join(lineas) + "\n\n")
    print("\n".join(lineas))

    # Registro de trazabilidad (auditoría)
    registro = cargar_json("trazabilidad.json") or []
    registro.append({
        "fase": fase,
        "build": os.environ.get("BUILD_NUMBER"),
        "job": os.environ.get("JOB_NAME"),
        "rama": os.environ.get("BRANCH_NAME"),
        "commit": os.environ.get("GIT_COMMIT"),
        "imagen": os.environ.get("IMAGE"),
        "fecha_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "bandit": b, "pip_audit_vulns": pv, "secretos": sec,
        "pruebas": {"total": tt, "fallidas": tf}, "trivy": tv, "zap": zr,
        "gate": estado, "motivos": bloqueos,
    })
    with open(os.path.join(R, "trazabilidad.json"), "w", encoding="utf-8") as f:
        json.dump(registro, f, indent=2, ensure_ascii=False)

    if bloqueos and enforce:
        sys.exit(1)


if __name__ == "__main__":
    main()
