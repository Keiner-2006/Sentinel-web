# Sentinel Web

Aplicación local para revisar cinco cabeceras de seguridad de una página HTTPS. Introduce una dirección y pulsa **Evaluar web**. El resultado incluye la página consultada, el método HTTP, el código de respuesta, la hora y una explicación por protección.

## Inicio rápido

Requiere Python 3.10 o superior. Desde la carpeta del proyecto, ejecuta:

```sh
python3 server.py
```

En Windows puedes usar `py server.py`. Abre [Sentinel Web en tu equipo](http://127.0.0.1:8765/), pega la URL y pulsa **Evaluar web** o **Enter**. Detén el servidor con Ctrl+C. La pantalla principal funciona con la biblioteca estándar de Python, sin configurar una base de datos.

## Qué significan los resultados

| Protección | Qué revisa Sentinel |
|---|---|
| HSTS | Presencia de Strict-Transport-Security y plazo max-age positivo reconocible. |
| Content Security Policy | Presencia de Content-Security-Policy en la respuesta. |
| Tipo de contenido | Presencia de X-Content-Type-Options y valor nosniff. |
| Política de referencia | Presencia de Referrer-Policy. |
| Permisos del navegador | Presencia de Permissions-Policy. |

**Por revisar** agrupa las cabeceras ausentes y los valores que requieren atención. Si las cinco aparecen como **No observada**, faltaron las cinco en esa respuesta. Para determinar el impacto hay que considerar el uso de la página y los valores predeterminados del navegador. El recuento por sí solo no confirma vulnerabilidades.

## Cómo se obtiene la evidencia

El servidor escucha en 127.0.0.1:8765. Hace una petición GET sin credenciales, verifica el certificado TLS y lee las cabeceras. Admite direcciones HTTPS que resuelvan a IPv4 pública en el puerto 443. Ante una redirección, usa la URL final del navegador. Si la consulta falla, la pantalla indica **Evaluación inconclusa**.

También puedes abrir index.html directamente. En ese modo, el navegador realiza una petición HEAD sujeta a CORS. Una cabecera que el navegador no puede leer figura como **Sin verificar**. Para obtener la revisión de valores de HSTS y nosniff, usa el servidor Python. Un alojamiento estático como GitHub Pages por sí solo no ejecuta la API Python.

## Organización del repositorio

- [index.html](index.html) contiene el formulario y los resultados de la vista principal.
- [public_web.py](public_web.py) obtiene la respuesta HTTPS y evalúa las cinco protecciones. [server.py](server.py) sirve la interfaz y la API local.
- El [laboratorio opcional](http://127.0.0.1:8765/laboratorio.html) conserva las pruebas educativas, la importación de informes, los controles y la exportación HTML y JSON. Para guardar evaluaciones allí, instala psycopg2-binary y configura DATABASE_URL con una base PostgreSQL local.
- La [guía de adaptadores](docs/FASE-2-ADAPTADORES.md) describe ZAP, Semgrep, Trivy y Gitleaks. El [flujo de GitHub Actions](.github/workflows/evidencia.yml) analiza el repositorio en cada push o bajo demanda. Pegar una URL en la portada solo inicia la revisión HTTPS.

## Pruebas

```sh
python3 -m unittest -v
```

Las pruebas de la API abren un puerto local temporal. La prueba de persistencia se omite si DATABASE_URL está ausente. Para ejecutarla, utiliza una base de pruebas y el controlador PostgreSQL opcional.
