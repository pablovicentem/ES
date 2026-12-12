/* ES Lens — knowledge base: GSMA TS.43 (Service Entitlement Configuration),
 * GSMA RCC.14/RCC.07 (RCS), EAP-AKA (RFC 4187 / RFC 5448) and Apple Entitlement Server.
 * Apple's ES specification is distributed to carriers under NDA: the APPLE block is a
 * baseline that you can extend with the codes of your own version of the spec. */
(function (root) {
  'use strict';

  const APPS = {
    ap2001: { name: 'Legacy / genérico', family: 'other', color: '#8b93b8' },
    ap2002: { name: 'RCS', family: 'rcs', color: '#ff9f43', spec: 'GSMA RCC.14 / RCC.07' },
    ap2003: { name: 'VoLTE (Voice over Cellular)', family: 'voice', color: '#00d4ff', spec: 'TS.43 §3' },
    ap2004: { name: 'VoWiFi', family: 'voice', color: '#36e2b4', spec: 'TS.43 §3' },
    ap2005: { name: 'SMSoIP', family: 'voice', color: '#7dffb3', spec: 'TS.43 §3' },
    ap2006: { name: 'ODSA Companion (eSIM wearable)', family: 'esim', color: '#7c5cff', spec: 'TS.43 §6' },
    ap2009: { name: 'ODSA Primary (eSIM)', family: 'esim', color: '#b18cff', spec: 'TS.43 §6' },
    ap2010: { name: 'Data Plan Boost', family: 'other', color: '#ffd166', spec: 'TS.43 §9' },
    ap2011: { name: 'ODSA Server-Initiated', family: 'esim', color: '#d65cff', spec: 'TS.43 §6' },
    ap2012: { name: 'Direct Carrier Billing', family: 'other', color: '#ffb86b', spec: 'TS.43 §10' },
    ap2013: { name: 'Private User Identity', family: 'other', color: '#9ad0ff', spec: 'TS.43 §11' },
    ap2014: { name: 'Phone Number Information', family: 'other', color: '#5ce1ff', spec: 'TS.43 §12' },
    ap2015: { name: 'ODSA Cross-TS.43', family: 'esim', color: '#e07cff', spec: 'TS.43' },
    ap2016: { name: 'Satellite Entitlement', family: 'other', color: '#c0c6ff', spec: 'TS.43' },
    apple: { name: 'Apple Entitlement Server', family: 'apple', color: '#f5f5f7', spec: 'Apple ES (carrier)' }
  };

  const FAMILIES = {
    esim: { name: 'eSIM / ODSA', color: '#7c5cff' },
    voice: { name: 'VoLTE · VoWiFi · SMSoIP', color: '#00d4ff' },
    rcs: { name: 'RCS', color: '#ff9f43' },
    apple: { name: 'Apple ES', color: '#f5f5f7' },
    esim_android: { name: 'eSIM · Android', color: '#7c5cff' },
    esim_apple: { name: 'eSIM · Apple', color: '#b18cff' },
    esim_unknown: { name: 'eSIM · plataforma sin determinar', color: '#8b80ae' },
    rcs_android: { name: 'RCS · Android', color: '#ff9f43' },
    rcs_apple: { name: 'RCS · Apple', color: '#ffd166' },
    rcs_unknown: { name: 'RCS · plataforma sin determinar', color: '#aa885e' },
    transfer: { name: 'Transferencia · Android / Apple', color: '#00d4ff' },
    other: { name: 'Otros', color: '#8b93b8' }
  };

  const ODSA_OPERATIONS = {
    CheckEligibility: 'Comprueba si el dispositivo/usuario puede activar el servicio eSIM.',
    ManageSubscription: 'Alta, baja, cambio o transferencia de la suscripción eSIM; puede devolver DownloadInfo (SM-DP+).',
    ManageService: 'Activa / desactiva el servicio sobre una suscripción existente (p.ej. número compartido).',
    AcquireConfiguration: 'Obtiene la configuración de servicios/perfiles asociados (incl. companion).',
    AcquireTemporaryToken: 'Obtiene un token temporal para operaciones posteriores (p.ej. web-sheet).',
    GetPhoneNumber: 'Devuelve el MSISDN asociado a la identidad.',
    AcquirePlan: 'Obtiene los planes disponibles para el dispositivo.',
    VerifyPhoneNumber: 'Verificación del número (flujos de transferencia).',
    ManageServerInitiatedRequest: 'Gestión de peticiones iniciadas por el servidor (ap2011).'
  };

  const OPERATION_TYPE = {
    0: 'SUBSCRIBE', 1: 'UNSUBSCRIBE', 2: 'CHANGE SUBSCRIPTION', 3: 'TRANSFER SUBSCRIPTION',
    4: 'UPDATE SUBSCRIPTION', 10: 'ACTIVATE SERVICE', 11: 'DEACTIVATE SERVICE'
  };

  // Request parameters (query string / JSON body)
  const REQUEST_PARAMS = {
    terminal_id: 'Identificador del terminal (IMEI). Clave principal de correlación.',
    terminal_vendor: 'Fabricante del terminal (≤4 chars recomendado).',
    terminal_model: 'Modelo del terminal.',
    terminal_sw_version: 'Versión de software del terminal.',
    app: 'Application ID(s) solicitados (apXXXX). Puede repetirse.',
    vers: 'Versión de configuración en el cliente. 0 = sin configuración / forzar reconfiguración.',
    entitlement_version: 'Versión de TS.43 soportada por el cliente (p.ej. 2.0, 9.0, 11.0).',
    token: 'Token de autenticación obtenido previamente (fast re-auth).',
    temporary_token: 'Token temporal (AcquireTemporaryToken).',
    EAP_ID: 'Identidad EAP-AKA (NAI): 0<IMSI>@nai.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org',
    IMSI: 'IMSI del suscriptor.',
    MSISDN: 'Número del suscriptor.',
    GID1: 'Group Identifier Level 1 de la SIM.',
    GID2: 'Group Identifier Level 2 de la SIM.',
    app_name: 'Nombre de la app cliente que solicita la configuración.',
    app_version: 'Versión de la app cliente.',
    notif_action: 'Acción de notificación push solicitada (0 = ninguna).',
    notif_token: 'Token push (FCM/APNs) para notificaciones del ES.',
    operation: 'Operación ODSA (CheckEligibility, ManageSubscription…).',
    operation_type: 'Subtipo de operación ODSA (0 subscribe, 1 unsubscribe, 10 activate…).',
    operation_targets: 'Lista de operaciones objetivo (AcquireTemporaryToken).',
    companion_terminal_id: 'IMEI del dispositivo companion (reloj, tablet…).',
    companion_terminal_vendor: 'Fabricante del companion.',
    companion_terminal_model: 'Modelo del companion.',
    companion_terminal_sw_version: 'SW del companion.',
    companion_terminal_friendly_name: 'Nombre amigable del companion.',
    companion_terminal_service: 'Servicio solicitado para el companion (SharedNumber, DiffNumber).',
    companion_terminal_iccid: 'ICCID del perfil del companion.',
    companion_terminal_eid: 'EID del eUICC del companion.',
    terminal_iccid: 'ICCID del perfil del terminal.',
    terminal_eid: 'EID del eUICC del terminal.',
    target_terminal_id: 'IMEI del terminal destino (transferencia).',
    target_terminal_iccid: 'ICCID destino.',
    target_terminal_eid: 'EID destino.',
    old_terminal_id: 'IMEI del terminal origen (transferencia).',
    old_terminal_iccid: 'ICCID del terminal origen.',
    boost_type: 'Tipo de boost (Data Plan Boost).',
    rat_type: 'Tipo de acceso radio.'
  };

  const STATUS_MAPS = {
    EntitlementStatus: { 0: ['DISABLED', 'warn'], 1: ['ENABLED', 'ok'], 2: ['INCOMPATIBLE', 'err'], 3: ['PROVISIONING', 'info'] },
    CompanionAppEligibility: { 0: ['DISABLED', 'warn'], 1: ['ENABLED', 'ok'], 2: ['INCOMPATIBLE', 'err'] },
    PrimaryAppEligibility: { 0: ['DISABLED', 'warn'], 1: ['ENABLED', 'ok'], 2: ['INCOMPATIBLE', 'err'] },
    ServiceStatus: { 1: ['ACTIVATED', 'ok'], 2: ['ACTIVATING', 'info'], 3: ['DEACTIVATED', 'warn'], 4: ['DEACTIVATED_NO_REUSE', 'err'] },
    SubscriptionResult: {
      1: ['CONTINUE_TO_WEBSITE', 'info'], 2: ['DOWNLOAD_PROFILE', 'ok'], 3: ['DONE', 'ok'], 4: ['DELAYED_DOWNLOAD', 'warn'],
      5: ['DISMISS', 'warn'], 6: ['DELETE_PROFILE_IN_USE', 'warn'], 7: ['REDOWNLOAD_UNAVAILABLE_PROFILE', 'warn'], 8: ['REQUIRES_USER_INPUT', 'info']
    },
    OperationResult: {
      1: ['SUCCESS', 'ok'], 100: ['ERROR_GENERAL', 'err'], 101: ['ERROR_INVALID_OPERATION', 'err'],
      102: ['ERROR_INVALID_PARAMETER', 'err'], 103: ['WARNING_NOT_SUPPORTED_OPERATION', 'warn']
    },
    AddrStatus: { 0: ['NOT_REQUIRED', 'ok'], 1: ['AVAILABLE', 'ok'], 2: ['NOT_AVAILABLE', 'err'], 3: ['IN_PROGRESS', 'info'] },
    TC_Status: { 0: ['NOT_REQUIRED', 'ok'], 1: ['AVAILABLE', 'ok'], 2: ['NOT_AVAILABLE', 'err'], 3: ['IN_PROGRESS', 'info'] },
    ProvStatus: { 0: ['NOT_REQUIRED', 'ok'], 1: ['AVAILABLE', 'ok'], 2: ['NOT_AVAILABLE', 'err'], 3: ['IN_PROGRESS', 'info'] }
  };

  const RESPONSE_PARAMS = {
    version: 'Versión de configuración devuelta (VERS). 0 = reset, negativos = deshabilitado.',
    validity: 'Validez (segundos) de la configuración o del token.',
    token: 'Token para re-autenticación rápida.',
    AppID: 'Aplicación a la que aplica el bloque APPLICATION.',
    EntitlementStatus: 'Estado de entitlement del servicio.',
    ServiceFlow_URL: 'URL del web-sheet del operador (alta de dirección de emergencia, T&C…).',
    ServiceFlow_UserData: 'Datos POST para el web-sheet.',
    MessageForIncompatible: 'Mensaje a mostrar al usuario cuando es INCOMPATIBLE.',
    NetworkVoiceIRATCapablity: 'Capacidad IRAT de voz de la red (VoLTE).',
    OperationResult: 'Resultado de la operación ODSA.',
    CompanionAppEligibility: 'Elegibilidad del companion.',
    PrimaryAppEligibility: 'Elegibilidad del primario.',
    ServiceStatus: 'Estado del servicio ODSA.',
    SubscriptionResult: 'Resultado de ManageSubscription.',
    SubscriptionServiceURL: 'URL del portal de suscripción (web-sheet).',
    SubscriptionServiceUserData: 'Datos POST para el portal de suscripción.',
    ProfileIccid: 'ICCID del perfil eSIM a descargar.',
    ProfileSmdpAddress: 'Dirección del SM-DP+ para la descarga.',
    ProfileActivationCode: 'Activation Code LPA (LPA:1$smdp$matchingId).',
    NotEnabledURL: 'URL a mostrar cuando el servicio no está habilitado.',
    TemporaryToken: 'Token temporal.',
    TemporaryTokenExpiry: 'Caducidad del token temporal.',
    MSISDN: 'Número asociado.'
  };

  const VERS_MEANING = {
    '0': ['Reset: el cliente debe borrar la configuración y volver a pedirla', 'warn'],
    '-1': ['Configuración deshabilitada permanentemente para este cliente', 'err'],
    '-2': ['Deshabilitado temporalmente / dormant (RCC.14)', 'warn'],
    '-3': ['Reset y nueva petición de configuración (RCC.14)', 'warn']
  };

  const HTTP = {
    200: ['OK', 'ok'], 302: ['Redirección', 'info'],
    400: ['Bad Request — parámetros obligatorios ausentes o inválidos', 'err'],
    401: ['Unauthorized', 'err'],
    403: ['Forbidden — token inválido/caducado o suscriptor no autorizado', 'err'],
    404: ['Not Found', 'err'], 408: ['Request Timeout', 'err'],
    429: ['Too Many Requests — throttling', 'warn'],
    500: ['Internal Server Error', 'err'], 502: ['Bad Gateway (HSS/backend)', 'err'],
    503: ['Service Unavailable — reintentar respetando Retry-After', 'err'], 504: ['Gateway Timeout (HSS/backend)', 'err'],
    511: ['Network Authentication Required — token inválido, reiniciar EAP-AKA', 'err']
  };

  // EAP (RFC 3748) + EAP-AKA (RFC 4187) / EAP-AKA' (RFC 5448)
  const EAP = {
    codes: { 1: 'Request', 2: 'Response', 3: 'Success', 4: 'Failure' },
    types: { 1: 'Identity', 18: 'EAP-SIM', 23: 'EAP-AKA', 50: "EAP-AKA'" },
    subtypes: {
      1: 'AKA-Challenge', 2: 'AKA-Authentication-Reject', 4: 'AKA-Synchronization-Failure', 5: 'AKA-Identity',
      12: 'Notification', 13: 'Re-authentication', 14: 'Client-Error'
    },
    attributes: {
      1: 'AT_RAND', 2: 'AT_AUTN', 3: 'AT_RES', 4: 'AT_AUTS', 6: 'AT_PADDING', 7: 'AT_NONCE_MT',
      10: 'AT_PERMANENT_ID_REQ', 11: 'AT_MAC', 12: 'AT_NOTIFICATION', 13: 'AT_ANY_ID_REQ', 14: 'AT_IDENTITY',
      15: 'AT_VERSION_LIST', 16: 'AT_SELECTED_VERSION', 17: 'AT_FULLAUTH_ID_REQ', 19: 'AT_COUNTER',
      20: 'AT_COUNTER_TOO_SMALL', 21: 'AT_NONCE_S', 22: 'AT_CLIENT_ERROR_CODE', 23: 'AT_KDF_INPUT', 24: 'AT_KDF',
      129: 'AT_IV', 130: 'AT_ENCR_DATA', 132: 'AT_NEXT_PSEUDONYM', 133: 'AT_NEXT_REAUTH_ID', 134: 'AT_CHECKCODE',
      135: 'AT_RESULT_IND', 136: 'AT_BIDDING'
    },
    notifications: { 0: 'General failure after authentication', 1026: 'User has been temporarily denied access', 1031: 'User has not subscribed to the requested service', 16384: 'General failure', 32768: 'Success' }
  };

  // Apple Entitlement Server (JSON, "action-name" based). Baseline — extend as needed.
  const APPLE = {
    actions: {
      getAuthentication: 'Autenticación EAP-AKA del dispositivo Apple contra el ES.',
      getPhoneNumber: 'Obtención del MSISDN asociado a la SIM.',
      getEntitlement: 'Consulta de entitlement/estado de servicio.',
      getPlanStatus: 'Estado del plan / suscripción (eSIM, Watch).',
      getPlanMetadata: 'Metadatos del plan para mostrar al usuario.',
      manageSubscription: 'Alta/gestión de suscripción eSIM.',
      checkEligibility: 'Elegibilidad del dispositivo (p.ej. Apple Watch cellular / transferencia eSIM).',
      transferPlan: 'Transferencia de plan eSIM entre dispositivos (eSIM Quick Transfer).',
      getDeviceConfig: 'Configuración del dispositivo.'
    },
    status: { 6000: ['Success', 'ok'] },
    statusRange: (s) => (+s === 6000 ? 'ok' : (+s >= 6000 && +s < 7000 ? 'err' : null))
  };

  const SENSITIVE = ['IMSI', 'MSISDN', 'terminal_id', 'companion_terminal_id', 'terminal_eid', 'companion_terminal_eid',
    'terminal_iccid', 'companion_terminal_iccid', 'EAP_ID', 'token', 'notif_token', 'ProfileIccid', 'ProfileActivationCode',
    'target_terminal_id', 'target_terminal_eid', 'old_terminal_id', 'device-id', 'imei', 'imsi', 'msisdn', 'eid', 'iccid', 'TemporaryToken', 'temporary_token'];

  root.ESSpec = {
    APPS, FAMILIES, ODSA_OPERATIONS, OPERATION_TYPE, REQUEST_PARAMS, RESPONSE_PARAMS, STATUS_MAPS,
    VERS_MEANING, HTTP, EAP, APPLE, SENSITIVE,
    app: (id) => APPS[id] || { name: id || 'Desconocida', family: 'other', color: '#8b93b8' }
  };
})(typeof self !== 'undefined' ? self : this);
