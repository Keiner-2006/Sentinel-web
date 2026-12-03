# Sentinel Web · Plan de evolución por fases

## Punto de partida

El README describe un laboratorio local con Python 3.10+, sin instalación de paquetes. El código confirma dos modos de uso. Al abrir index.html se pueden revisar cabeceras, importar ZAP, registrar controles y descargar HTML y JSON. Al ejecutar server.py se añade POST /lab/run, que acepta una petición sin parámetros y devuelve cuatro comparaciones con datos ficticios. SQLite en memoria sirve al ejercicio SQL. Los otros ejercicios cubren segregación entre clientes, antigüedad GPS y manejo de errores.

El navegador conserva la evaluación en memoria. La función snapshot() reúne los datos y la plantilla HTML ya tiene estilos de impresión. El importador ZAP acepta el JSON clásico, con límites de 10 MB y 500 alertas. El campo de sistema o URL sirve como etiqueta. Las cinco pruebas de test_lab.py pasan y cubren run_lab(). Queda por cubrir el recorrido del navegador, los formatos importados, la persistencia y los informes.

**Decisión propuesta.** Mantener el modo portátil y añadir un modo de proyecto local con API Python y PostgreSQL. El README propone React/TypeScript como evolución posible. Una migración de interfaz puede decidirse después de integrar un módulo completo. El primer hito será guardar un informe ZAP, recuperar la evaluación tras reiniciar y exportarla con su procedencia.

## Fase 0 · Contrato compartido y compatibilidad

**Responsable A, dominio.** Entregar un esquema versionado, ejemplos sintéticos y una matriz que asigne cada campo de snapshot() al nuevo modelo. Incluir evaluación, activo, revisión del activo, ejecución, observación, hallazgo, evidencia mínima, control evaluado y decisión del revisor. Distinguir datos ficticios, observaciones importadas y verificaciones humanas. Registrar herramienta, versión cuando esté disponible, regla, severidad original, confianza y estado de ejecución. Un campo ausente debe poder expresarse como desconocido.

**Entrega a los demás agentes.** Publicar una evaluación de ejemplo con cabeceras, laboratorio, ZAP, notas y controles GPS. Definir un contrato de adaptador que devuelva observaciones normalizadas, recuentos y diagnósticos. Definir cómo se marcan entradas truncadas, parciales, inválidas y válidas sin hallazgos. Congelar nombres y tipos antes de repartir adaptadores.

**Aceptación.** Convertir una exportación v0.1 y conservar todos sus apartados. El ejemplo ficticio mantiene esa etiqueta después de convertirlo. Documentar la identidad de una ejecución y de un hallazgo por separado para poder seguir recurrencias.

## Fase 1 · Persistencia y primer recorrido completo

**Responsable B, datos y API.** Crear migraciones PostgreSQL, claves foráneas y restricciones por evaluación. Incorporar operaciones para crear y recuperar evaluaciones, importar resultados, revisar hallazgos y consultar su historial. Registrar autor, fecha y motivo de cada cambio. Aplicar una transacción por importación y una clave de idempotencia por evaluación e importación. Ejecuciones distintas conservan su historial aunque detecten el mismo hallazgo. [Transacciones en PostgreSQL](https://www.postgresql.org/docs/current/tutorial-transactions.html)

**Responsable C, interfaz e integración.** Mantener los flujos existentes. Añadir selección de evaluación, guardado explícito y vista de última importación. Usar el adaptador ZAP de la fase 2 como primera integración. C es propietario de index.html y coordina las conexiones con los módulos para evitar ediciones simultáneas.

**Aceptación.** Guardar, cerrar, reiniciar y recuperar la evaluación con sus notas. Repetir una petición concurrente sin duplicados. Forzar un fallo de importación sin dejar registros huérfanos. Comprobar aislamiento entre dos evaluaciones, restaurar una copia en una base vacía y ejecutar el laboratorio original con PostgreSQL desconectado.

## Fase 2 · Cuatro integraciones independientes

Puede comenzar tras la fase 0, en paralelo con la fase 1. Cada agente entrega su adaptador en un directorio propio, un archivo de ejemplo saneado, pruebas de formato y una guía corta para producir el informe. Semgrep, Trivy y Gitleaks se ejecutan en el CI del repositorio propio con versiones fijadas. Sentinel recibe los resultados. Los archivos originales se procesan de forma transitoria.

| Responsable | Trabajo | Prueba de aceptación específica |
|---|---|---|
| D · ZAP | Extraer el mapeo existente de site[].alerts. Documentar la captura de tráfico de navegación normal de una aplicación propia con el escáner pasivo. Conservar plugin ID, riesgo, confianza, CWE y procedencia. | Importar dos sitios, reproducir el ejemplo v0.1 y señalar el truncamiento al superar 500 alertas. Verificar que cookies, cuerpos y parámetros quedan fuera del resultado. [ZAP Passive Scanner](https://www.zaproxy.org/docs/desktop/addons/passive-scanner/) |
| E · Semgrep | Analizar código propio con reglas defensivas versionadas y exportar JSON. Mapear check_id, ruta relativa, posición y severidad. Registrar revisión del código y errores de análisis. | Un resultado sin fragmento de código se puede revisar. Un informe con errores de análisis indica cobertura parcial. [Campos JSON de Semgrep](https://docs.semgrep.dev/semgrep-appsec-platform/json-and-sarif) |
| F · Trivy | Analizar las dependencias de un proyecto con archivo de bloqueo. Importar identificador, paquete, ecosistema, versión instalada y corrección disponible. Registrar revisión y fecha de la base de vulnerabilidades cuando se conozca. | Un mismo CVE en dos paquetes conserva ambas apariciones. Una versión corregida ausente queda como desconocida. [Informes de Trivy](https://trivy.dev/latest/docs/configuration/reporting/) |
| G · Gitleaks | Revisar repositorios propios. Generar resultados redactados en origen. Importar solo campos permitidos como regla, ruta relativa, revisión y línea. Excluir Secret, Match y mensajes libres. | Usar un marcador ficticio y comprobar que su valor no aparece en la API, base, registros, IA ni exportaciones. Documentar cómo registrar la rotación y revalidación. [Gitleaks](https://github.com/gitleaks/gitleaks) |

**Aceptación común.** Para cada formato probar resultado válido, vacío, malformado, sobredimensionado y repetido. Aplicar los límites antes de persistir. Mostrar procedencia y permitir que el revisor vincule observaciones de varias herramientas a un hallazgo sin borrar sus diferencias.

**Implementación de esta entrega.** Los cuatro adaptadores están en `adapters/`; `POST /imports/{zap,semgrep,trivy,gitleaks}` procesa los JSON en memoria y devuelve observaciones versionadas, con IDs por ejecución y por observación. La interfaz muestra procedencia, marca resultados parciales/truncados y permite agrupar observaciones de herramientas distintas sin fusionarlas. Los resultados normalizados se incluyen en HTML/JSON y en el snapshot que se guarda explícitamente en PostgreSQL. Se añadieron ejemplos saneados, pruebas de formato y guía de generación con versiones fijadas en `docs/FASE-2-ADAPTADORES.md`.

**Límite operativo.** Sentinel no ejecuta ZAP, Semgrep, Trivy ni Gitleaks. La fase implementa adaptadores de entrada; generar los reportes sigue siendo trabajo de un pipeline externo del repositorio propio o de la navegación pasiva autorizada en ZAP. Esta carpeta no tiene un CI conectado ni credenciales para enviar artefactos desde uno.

## Fase 3 · Laboratorio y evaluación de controles

**Responsable H, formación.** Entregar un perfil opcional de Juice Shop con versión fijada, acceso por loopback, datos ficticios e instrucciones de inicio, parada y reinicio. Crear dos fichas de aprendizaje, una sobre consultas parametrizadas y otra sobre codificación de salida según contexto. Cada ficha identifica el control, la evidencia que debe observar el alumno, una corrección y una comprobación defensiva. Mantener las evidencias del laboratorio identificadas como formación en pantalla e informes. [OWASP Juice Shop](https://owasp.org/projects/juice-shop)

**Responsable I, metodología.** Fijar WSTG v4.2 y una edición publicada de ASVS 5.0.x con número exacto en el catálogo. Registrar por separado el escenario WSTG, el requisito ASVS y la familia Top 10. Empezar por consultas SQL, tratamiento de salida y segregación de clientes. Conservar controles propios de GPS con identificadores propios. Permitir varios vínculos por hallazgo y exigir una justificación para cada correspondencia. [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/) · [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)

**Aceptación.** Completar una ficha, asociar evidencia y registrar una revalidación. El catálogo distingue verificado, incumplido, pendiente y no aplicable con motivo. La ausencia de alertas deja el control pendiente. El informe identifica versión y subconjunto evaluado. H e I pueden trabajar tras la fase 0 e integrar sus entregas cuando esté disponible la API.

## Fase 4 · Interpretación asistida e informes

**Responsable J, IA y skills.** Implementar tres tareas acotadas sobre datos saneados: resumir una observación, proponer correspondencias con el catálogo y redactar remediación con criterios de revalidación. Cada skill declara entradas, salida estructurada, identificadores de evidencia y condiciones de abstención. Registrar versión del modelo y de la skill. Presentar la propuesta para que el revisor pueda editarla, aprobarla o descartarla. El módulo funciona bajo demanda, sin facultades de ejecutar herramientas ni modificar el estado de verificación.

**Aceptación IA.** Usar casos con evidencia insuficiente, controles inexistentes e instrucciones incrustadas en el informe importado. Rechazar referencias inexistentes y mantener disponibles revisión y exportación cuando falle el proveedor.

**Responsable K, informes.** Generar HTML, PDF y JSON desde una misma instantánea versionada. Reutilizar la plantilla HTML y sus estilos de impresión. Producir el PDF con un renderizador local sin acceso a recursos externos. Incluir alcance, revisiones analizadas, limitaciones, controles pendientes, decisiones, remediación y revalidación. Consumir únicamente propuestas IA aprobadas y marcar su procedencia.

**Aceptación de informes.** Comparar identificadores, recuentos y estados en los tres formatos. Abrir el PDF generado y revisar tildes, tablas multipágina y legibilidad. Probar notas con caracteres HTML y exportación sin hallazgos. K puede empezar con la instantánea de la fase 0. J necesita además el catálogo de I.

## Fase 5 · Integración y revisión final

**Responsable L, integración y QA.** Integrar por dependencias. Primero A, luego B+C+D para demostrar el primer recorrido. Incorporar E/F/G y H/I, después J/K. Preparar dos recorridos reproducibles en un entorno limpio. El portátil debe abrir el HTML y exportar ejemplos sin servicios. El persistente debe importar los cuatro formatos, relacionar evidencia con un control, guardar una decisión, reiniciar, revalidar y producir los tres informes. Adjuntar comandos, versiones, resultados y un paquete sintético de informes.

**Entrega de cada agente.** Una rama o cambio independiente por módulo, contrato consumido, archivos modificados, pruebas ejecutadas, muestra saneada, limitaciones conocidas y pasos para revertir el cambio. Los agentes resuelven las incidencias de sus módulos. A resuelve cambios de contrato y C centraliza cambios de pantalla.

**Mi intervención posterior será la revisión.** Comparar cada entrega con sus criterios, repetir los dos recorridos desde cero, comprobar las migraciones y contrastar una observación con los tres informes. Emitir dictamen por módulo con evidencia reproducible y devolver incidencias concretas al responsable. Cerrar la revisión cuando cada módulo cumpla su aceptación y los modos portátil y persistente superen sus recorridos completos.
