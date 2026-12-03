# Fase 2 · Adaptadores de reportes

Sentinel recibe reportes JSON de ZAP, Semgrep, Trivy y Gitleaks; no ejecuta esos analizadores. Los reportes se procesan en memoria en el servidor local y solo se conserva el resultado normalizado cuando el usuario guarda la evaluación. Cada importación tiene un `execution_id` distinto; importar dos veces no combina ni deduplica las ejecuciones.

## Producir reportes

Ejecuta cada herramienta únicamente en el repositorio propio o en el laboratorio autorizado. En CI, fija la versión exacta de cada herramienta y de sus reglas o base de datos. Versiones de referencia para esta guía (3 de diciembre de 2026): ZAP 2.17.1, Semgrep 1.188.0, Trivy 0.77.0 y Gitleaks 8.30.1. No uses `latest` en el pipeline.

### ZAP pasivo

1. Inicia ZAP Desktop 2.17.1 (o fija la versión aprobada por el equipo) y configura el contexto de la aplicación de laboratorio autorizada.
2. Navega normalmente por esa aplicación desde el navegador configurado en ZAP. El Passive Scanner analiza los mensajes observados sin modificarlos; no inicies Active Scan, Spider ni solicitudes contra otros objetivos.
3. Exporta el informe clásico JSON con el complemento de generación de informes y carga el archivo en **Importar informe ZAP**.

La importación conserva plugin ID, riesgo, confianza y CWE; procesa múltiples sitios, limita el resultado a 500 alertas y omite URLs, parámetros, cuerpos, cookies y evidencia de instancias. Un truncamiento queda marcado en la ejecución.

### Semgrep

Fija Semgrep 1.188.0 y versiona las reglas defensivas aprobadas en el repositorio. Genera JSON sobre el árbol propio, sin autofix. El ejemplo usa Docker con una carpeta local de reglas:

```sh
mkdir -p ../sentinel-reports
docker run --rm -v "$PWD:/src:ro" -v "$PWD/../sentinel-reports:/out" \
  semgrep/semgrep:1.188.0 scan --config /src/examples/semgrep-rules.yml \
  --json --output /out/semgrep.json /src
```

Carga `../sentinel-reports/semgrep.json` y escribe opcionalmente la versión y el SHA de la revisión analizada. Sentinel conserva regla, severidad, confianza, ruta relativa y posición. Descarta fragmentos de código y mensajes libres; si el informe incluye errores de análisis, la ejecución aparece como parcial.

### Trivy

Fija Trivy 0.77.0 y su política de actualización de la base de vulnerabilidades en CI. Analiza archivos del proyecto propio para dependencias:

```sh
mkdir -p ../sentinel-reports
docker run --rm -v "$PWD:/src:ro" -v "$PWD/../sentinel-reports:/out" \
  aquasec/trivy:0.77.0 fs --scanners vuln --format json \
  --output /out/trivy.json /src
```

Carga `../sentinel-reports/trivy.json`. Sentinel conserva CVE, paquete, tipo/ecosistema, versión instalada, versión corregida (o **Desconocida**) y fecha de la base cuando el reporte la incluye. Apariciones del mismo CVE en paquetes distintos se conservan por separado.

### Gitleaks

Fija Gitleaks 8.30.1 y escanea solo el repositorio propio. Genera el reporte con redacción habilitada y escribe fuera del árbol examinado:

```sh
mkdir -p ../sentinel-reports
docker run --rm -v "$PWD:/src:ro" -v "$PWD/../sentinel-reports:/out" \
  ghcr.io/gitleaks/gitleaks:v8.30.1 git /src --redact \
  --report-format json --report-path /out/gitleaks.json
```

Carga `../sentinel-reports/gitleaks.json` y completa la versión y revisión si no vienen en el informe. El adaptador solo acepta RuleID, ruta relativa, commit y líneas. No copia Secret, Match, Fingerprint, mensajes, valores de coincidencia ni campos adicionales a la respuesta, base de datos o exportaciones. Rota cualquier credencial que el escáner encuentre según el procedimiento de tu organización; no la pegues en Sentinel.

## Contrato de importación

Los cuatro adaptadores devuelven un resultado con versión de esquema, herramienta, versión/revisión cuando se conocen, fecha, `execution_id`, estado (`complete`, `empty`, `partial` o `truncated`), recuentos, diagnósticos acotados y hallazgos saneados. Se admiten hasta 10 MB por archivo y 500 resultados por ejecución. Los informes malformados se rechazan con HTTP 400; las listas vacías son válidas. Sentinel no procesa SARIF ni formatos propietarios en esta fase.

La interfaz muestra los hallazgos y permite seleccionar observaciones de dos o más herramientas y pulsar **Vincular observaciones seleccionadas**. El vínculo referencia sus IDs originales; no fusiona ni altera los datos de las herramientas. Las exportaciones JSON y HTML incluyen resultados y vínculos. En modo PostgreSQL, selecciona **Guardar evaluación** después de importar para hacer persistentes los resultados. El archivo original no se retiene.

El flujo de GitHub Actions en .github/workflows/evidencia.yml ejecuta Semgrep, Trivy y Gitleaks al recibir un push o una ejecución manual. Descarga los artefactos de la revisión e importa los JSON en Sentinel.

## Referencias oficiales

- [ZAP Passive Scanner](https://www.zaproxy.org/docs/desktop/addons/passive-scanner/)
- [Semgrep CLI y formato JSON](https://docs.semgrep.dev/cli-reference)
- [Trivy reporting](https://trivy.dev/latest/docs/configuration/reporting/)
- [Gitleaks](https://github.com/gitleaks/gitleaks)
- [Semgrep 1.188.0](https://github.com/semgrep/semgrep/releases/tag/v1.188.0)
- [Trivy 0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0)
- [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1)
- [ZAP 2.17.1](https://github.com/zaproxy/zaproxy/releases/tag/v2.17.1)
