# ES Lens — Entitlement Server Log Intelligence

Analizador web de logs de **Entitlement Server** para eSIM y servicios de operador según
**GSMA TS.43** (ODSA), **RCS** (GSMA RCC.14 / RCC.07) y el **Apple Entitlement Server**.
Acceso protegido por usuario y contraseña.

> 🔒 Los logs se analizan en el navegador (Web Workers). Los ficheros locales permanecen en el
> navegador. Los logs SSH pasan por el servidor de ES Lens; puedes analizarlos sin copia local o
> elegir descargarlos a su caché. Los datos analizados ocupan memoria del navegador.

## Servidores SSH y tiempo real (como MobaXterm, pero con gráficas)

En **⌁ Servidores SSH** das de alta cada servidor del Entitlement Server: host, puerto, usuario,
jump host opcional y rutas de logs con comodines (`/var/log/es/es.log*`).

- Puedes mantener varios servidores conectados a la vez. **Conectar servidores disponibles**
  intenta abrirlos con las claves del sistema o contraseñas ya guardadas; los que necesiten
  contraseñas nuevas deben conectarse individualmente. **Analizar logs de todos los conectados**
  añade al análisis todos los ficheros sin comprimir que coinciden con sus rutas. Para analizar
  un subconjunto, selecciona los ficheros en cada servidor y pulsa **Analizar sin copia local**;
  las selecciones se acumulan en una misma sesión.
- **Autenticación**: configura por separado clave / agente SSH / `~/.ssh/config` o contraseña para el
  servidor final y para el bastión. Si ambos usan contraseña, se pedirán las dos al conectar.
  Se usan para abrir conexiones OpenSSH persistentes (ControlMaster, hasta 8 h); durante la conexión
  se utilizan ficheros temporales privados que se eliminan al terminar. En macOS puedes marcar
  **Guardar contraseñas en el llavero de macOS**: se guardan en el llavero del usuario del sistema que
  ejecuta el servidor, no en la configuración ni en el repositorio, y se reutilizan al reconectar.
  El botón **Olvidar contraseñas** las elimina del llavero. En Linux/WSL esta opción no está disponible.
  Las fuentes, conexiones y contraseñas guardadas son compartidas por los usuarios de esta instalación:
  no expongas ES Lens a usuarios que no deban acceder a los servidores SSH.
  Las claves y la configuración SSH son las de la máquina que ejecuta `server.py`.
- **⇆ Comparar con el servidor**: lista los ficheros remotos y te dice si tu copia está *Al día*,
  *Hay datos nuevos (+X MB)*, es *Nuevo* o *Nuevo (rotación)*.
- **▶ Analizar sin copia local**: lee los archivos a través de SSH, en streaming hacia el navegador,
  sin guardar una copia en `data/cache/`. Los datos sí se transfieren por la red y se mantienen en
  memoria para el análisis. Al abrir un evento se relee el fragmento remoto: si el fichero se ha
  truncado, movido fuera de las rutas configuradas o eliminado, su detalle puede no estar disponible.
  Las cachés creadas anteriormente no se eliminan automáticamente; usa **Vaciar caché local** si procede.
- **⇩ Descargar y analizar** (opcional): sólo se transfieren los **bytes nuevos** (`tail -c +offset`, comprimido
  por SSH) a una caché local (`data/cache/`) y el navegador analiza **sólo lo añadido**, sin perder
  peticiones que aún esperan su respuesta ni duplicar eventos.
- **⟳ Actualizar** (barra superior) o **actualización automática** cada 15 s / 30 s / 1 min / 5 min:
  gráficas, incidencias y contadores casi en tiempo real.
- **Ver log** abre el texto de un fichero remoto sin comprimir, en bloques de hasta 64 KiB, con
  botones para navegar y volver a los últimos datos. Los `.gz` se pueden analizar, pero no abrir
  en esta vista de texto.
- **Rotación de logs**: se identifica el fichero por inode; en modo caché el fichero renombrado
  conserva su copia. El nuevo `es.log` se añade si está activada la opción de añadir ficheros nuevos,
  y el rotado se cierra. Los `.gz` rotados no se añaden
  automáticamente (suelen ser copias de lo que ya tienes).

Requisitos: cliente OpenSSH en la máquina donde corre `server.py` (macOS/Linux; en Windows usar WSL).
Las rutas remotas se validan y se citan para evitar inyección de comandos; sólo se pueden leer
ficheros que coincidan con las rutas configuradas.

Para acceder mediante un bastión, indica en **Host**, **Puerto** y **Usuario del servidor final**
los datos de la máquina que contiene los logs; en **Jump host / bastión**, escribe
`usuario_salto@bastion:puerto` y elige su método de autenticación. El bastión debe permitir
el reenvío TCP al servidor final. Para contraseñas diferentes, selecciona **Contraseña** en ambos
desplegables y completa cada campo al conectar. Los desafíos interactivos adicionales (como MFA)
no están soportados.

## Incidencias, contadores y búsqueda por teléfono

- **Búsqueda por IMEI**: carga los ficheros que quieras comparar y escribe el IMEI completo en
  la búsqueda. En **Flujos** verás los servicios observados, el diagrama y los registros con su
  servidor y fichero; selecciona **Ver log** para abrir el original. El diagrama muestra como
  máximo 80 registros por flujo; el resto está en **Eventos**.
- La correlación utiliza los identificadores presentes en el log. Los registros de distintos
  servidores con el mismo identificador de petición/traza se asocian al IMEI cuando hay una
  única identidad para ese identificador y una marca de tiempo a menos de dos minutos; los IDs
  ambiguos no se atribuyen. También existen heurísticas de IMSI, teléfono e IP, por lo que hay
  que verificar el resultado con los logs originales y mantener sincronizados los relojes.
  Sin identificadores comunes no se puede reconstruir automáticamente el recorrido.
- Los filtros separan eSIM y RCS por Android y Apple cuando hay evidencia en los logs; si falta,
  muestran **sin determinar**. Un servicio observado no demuestra por sí solo que esté activo.
  El filtro **Transferencia · Android / Apple** incluye transferencias detectadas por operación
  o identificadores de origen/destino; no confirma que ambos extremos sean Android y Apple.

- **⚠ Incidencias**: gráfico apilado de todas las incidencias por tipo en el tiempo. Clic en una barra
  para ampliar ese periodo (y *Reducir zoom*), clic en un tipo para filtrar. La tabla muestra hora,
  **teléfono**, dispositivo, servicio, incidencia y **en qué punto falló** (Autenticación,
  Elegibilidad, Suscripción, Configuración…), con acceso directo al flujo completo.
- **∑ Contadores (grep)**: tus `grep` habituales como reglas con expresión regular, opcionalmente
  *agrupadas por* un grupo de captura (p.ej. `app=(ap\d{4})`). Cada regla tiene su serie temporal,
  totales y desglose; se recalculan al añadirlas y se actualizan en vivo. Exportables a CSV.
- **Búsqueda por teléfono (MSISDN)** en la barra de búsqueda, en cualquier formato
  (`+34 600 11 22 33`, `0034600112233`, `600112233`): muestra todos los flujos de ese dispositivo,
  el paso donde falló y la causa raíz.

## Volumen: muchos ficheros, GB de logs

- Los ficheros se **acumulan**: añade más en cualquier momento (botón, arrastrar o 🗂 *Ficheros
  cargados*, donde también puedes quitarlos o vaciar todo). Se ignoran duplicados (mismo nombre y tamaño).
- Lectura en **streaming** desde disco (nunca se carga el fichero entero en memoria), en **paralelo**
  (un worker por núcleo) y con soporte de **`.gz`**.
- Cada evento se guarda en forma **compacta**: sólo los campos de análisis y la posición del
  registro en el fichero. El log original se **relee del disco** al abrir un evento.
- Referencia medida (Chromium, 8 núcleos): **1,5 GB / 3,3 M eventos en ~37 s**, ~1,4 GB de RAM;
  búsquedas, filtros y vistas en 1–2 s. La RAM estimada se muestra en 🗂 y se avisa al superar ~2,5 GB
  (el límite práctico de un worker del navegador ronda los 4 GB).
- Los ficheros no persisten al recargar la página: hay que volver a añadirlos.

## Puesta en marcha

Requisitos: **Python ≥ 3.9**. No hay dependencias externas.

```bash
# 1. Crea tu usuario (pide un PIN de 4 cifras o una contraseña de al menos 12 caracteres)
python3 manage_users.py add <usuario>

# 2. Arranca el servidor
python3 server.py                      # http://127.0.0.1:8443/login
```

Opciones del servidor:

| Opción | Descripción |
|---|---|
| `--host 0.0.0.0` | Escuchar en todas las interfaces (por defecto sólo `127.0.0.1`) |
| `--port 8443` | Puerto |
| `--cert cert.pem --key key.pem` | HTTPS nativo (TLS ≥ 1.2); activa cookie `Secure` y HSTS |
| `--secure-cookies` | Forzar cookie `Secure` cuando hay un proxy HTTPS delante |

> Si expones la herramienta fuera de tu equipo, usa siempre HTTPS (`--cert/--key` o un proxy inverso).
> Un PIN de 4 cifras es fácil de adivinar: úsalo sólo en un entorno local o de confianza.
> Para acceso por red, utiliza una contraseña larga y protección adicional de acceso.

### Gestión de usuarios

```bash
python3 manage_users.py add <usuario>      # crear
python3 manage_users.py passwd <usuario>   # cambiar contraseña
python3 manage_users.py delete <usuario>   # eliminar (sus sesiones se invalidan al momento)
python3 manage_users.py list               # listar
```

Los usuarios se guardan en `data/users.json` (permisos `600`, excluido de git) con hash
**PBKDF2-SHA256, 600 000 iteraciones** y sal aleatoria. La ruta se puede cambiar con `ESLENS_USERS_FILE`.

## Funcionalidades

- **Dashboard**: KPIs (tasa de éxito, dispositivos, flujos, latencias p50/p95/p99, EAP-AKA), actividad
  temporal OK/error, reparto por servicio, códigos HTTP, histograma de latencia, **embudo eSIM**
  (Autenticación → Elegibilidad → Suscripción → Descarga de perfil), operaciones y top de problemas.
- **Flujos por dispositivo**: correlación por IMEI / IMSI (EAP_ID) / device-id Apple / IP, stepper de
  progreso, **causa raíz con acción recomendada** y **diagrama de secuencia** Dispositivo ⇄ ES ⇄ Core
  (HSS/UDM, BSS, SM-DP+).
- **Explorador de eventos** con filtros (servicio, resultado, severidad), búsqueda global (`/`) y
  detalle de cada intercambio: parámetros explicados según TS.43, árbol de `characteristic`,
  estados coloreados y log original.
- **Decodificador EAP-AKA / AKA'** byte a byte (RFC 4187 / RFC 5448): Challenge, Sync-Failure
  (AT_AUTS), Authentication-Reject, Notification, Client-Error…
- **Diagnóstico** con reglas sobre HTTP 400/403/511/5xx, EAP, EntitlementStatus, AddrStatus/TC_Status/ProvStatus,
  OperationResult, SubscriptionResult sin DownloadInfo, ServiceStatus, `vers` negativos, tokens de
  validez corta, latencias, tormentas de reintentos, challenges abandonados, resincronizaciones SQN y Apple status ≠ 6000.
- **Decodificador libre**: pega una URL, XML/JSON TS.43, un `eap-relay-packet` o un trozo de log.
- **Referencia** consultable de AppIDs, operaciones ODSA, parámetros, valores de estado, EAP y Apple ES.
- **Enmascarado de PII** (IMEI, IMSI, ICCID, EID, MSISDN, tokens) activable, también en exportaciones.
- **Exportación** a informe JSON + CSV de eventos.
- **Datos demo** realistas para explorar la herramienta sin logs reales.

## Formatos de log soportados

El parser es heurístico y tolerante; detecta automáticamente:

- Logs de aplicación en texto con timestamp ISO / syslog / CLF, con petición y respuesta en líneas
  separadas (se correlacionan por `rid=`/`request_id=`/`trace_id=` o por proximidad/IP) y cuerpos
  XML/JSON multilínea.
- Access logs **nginx / Apache** (combined).
- **JSON Lines** (ELK, Loki, Splunk…): campos tipo `@timestamp`, `method`, `url`, `status`,
  `latency_ms`, `request_body`, `response_body`, también anidados (`http.status_code`, `url.original`…).
- Volcados HTTP crudos (`GET /?… HTTP/1.1` + `HTTP/1.1 200 OK` + cabeceras + cuerpo).
- Cuerpos TS.43 en **XML** (`wap-provisioningdoc` / `characteristic`) y **JSON**, paquetes
  `eap-relay-packet` y mensajes **Apple ES** (`action-name`, `message-id`, `status`).

## Apple Entitlement Server

La especificación de Apple se distribuye a operadores bajo NDA. ES Lens reconoce su estructura
(JSON con `action-name`, `eap-aka`, `status` 6000 = éxito) y marca como error cualquier `status`
6xxx distinto de 6000. Para descripciones detalladas, añade los códigos de tu versión en
`APPLE.status` dentro de [app/js/spec.js](app/js/spec.js).

## Estructura

```
server.py           Servidor HTTP(S) con sesiones, CSP y rate-limit (stdlib)
ssh_sources.py      Servidores SSH: conexión, listado, sincronización incremental y caché
auth_store.py       Almacén de usuarios PBKDF2
manage_users.py     CLI de gestión de usuarios
public/             Pantalla de login (única parte accesible sin sesión)
app/                SPA protegida
  js/spec.js        Base de conocimiento TS.43 / RCS / EAP / Apple
  js/parser.js      Parser multi-formato + decodificador EAP
  js/analyzer.js    Motor de diagnóstico, flujos y estadísticas
  js/ingest.js      Lectura en streaming (texto/.gz) con offsets de byte
  js/parse-worker.js Worker de parseo (pool, uno por núcleo)
  js/worker.js      "Base de datos" en memoria: eventos compactos, flujos y consultas paginadas
  js/ui.js          Interfaz
tests/              Tests del servidor: python3 -m unittest discover -s tests -t .
```

## Seguridad

- Toda la app (`/app/*`) exige sesión; sin ella redirige a `/login` (y `/api/*` responde 401).
- Cookie de sesión aleatoria (256 bits), `HttpOnly`, `SameSite=Strict`, `Secure` con TLS;
  caducidad absoluta 8 h e inactividad 1 h. El logout invalida la sesión en el servidor.
- Rate-limit: 5 intentos fallidos por IP y por usuario en 15 min; tiempo de respuesta constante
  para usuarios inexistentes.
- Verificación de `Origin` en peticiones POST y protección contra path traversal.
- Cabeceras: CSP estricta (`script-src 'self'`), `X-Frame-Options: DENY`, `nosniff`,
  `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- Todo contenido procedente de logs se escapa antes de renderizarse.
