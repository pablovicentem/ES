(function () {
  function check(condition, message) { if (!condition) throw new Error(message); }
  function build(records) {
    const defs = [], events = [];
    for (const [fi, text] of records.entries()) {
      for (const ev of ESParser.parse(text, `server-${fi}`).events) {
        ESAnalyzer.analyzeEvent(ev);
        const c = ESAnalyzer.compact(ev, (f) => { defs.push(f); return defs.length - 1; });
        c.fi = fi;
        events.push(c);
      }
    }
    events.sort((a, b) => (a.ts || 0) - (b.ts || 0));
    events.forEach((e, i) => { e.id = i; });
    const result = ESAnalyzer.analyzeCompact(events, defs);
    return { events, flows: result.flows };
  }
  const json = (obj) => JSON.stringify(obj);
  const imei = '123456789012345';
  const traced = build([
    json({ timestamp: '2026-01-01T10:00:02Z', method: 'GET', url: `/?app=ap2002&terminal_id=${imei}&vers=1`, request_id: 'trace-1', user_agent: 'Android 14', status: 200 }),
    json({ timestamp: '2026-01-01T10:00:01Z', request_id: 'trace-1', message: 'Procesando petición' }),
    json({ timestamp: '2026-01-01T10:00:03Z', request_id: 'trace-1', status: 200 })
  ]);
  check(traced.events.length === 3 && traced.flows.length === 1, 'Traza entre servidores no correlacionada');
  check(traced.flows[0].groups.includes('rcs_android'), 'RCS Android no detectado');
  check(traced.events.every((e) => e.dev === `imei:${imei}`), 'No se propagó el IMEI por el identificador de traza');
  check(!traced.flows[0].findings.some((f) => f.code === 'FLOW-RETRY-STORM'), 'Los registros internos no son reintentos HTTP');

  const conflict = build([
    json({ timestamp: '2026-01-01T10:00:01Z', imei, request_id: 'reused', status: 200 }),
    json({ timestamp: '2026-01-01T10:00:02Z', imei: '999999999999999', request_id: 'reused', status: 200 }),
    json({ timestamp: '2026-01-01T10:00:03Z', request_id: 'reused', status: 200 })
  ]);
  check(conflict.events[2].dev.startsWith('unknown:'), 'Una traza ambigua no debe asociarse a un IMEI');
  const distant = build([
    json({ timestamp: '2026-01-01T10:00:00Z', imei, request_id: 'distant', status: 200 }),
    json({ timestamp: '2026-01-01T10:03:00Z', request_id: 'distant', status: 200 })
  ]);
  check(distant.events[1].dev.startsWith('unknown:'), 'Una traza lejana no debe asociarse a un IMEI');
  const unknown = build([
    json({ timestamp: '2026-01-01T10:00:00Z', status: 200 }),
    json({ timestamp: '2026-01-01T10:00:01Z', status: 200 })
  ]);
  check(unknown.flows.length === 2, 'Eventos sin identidad no deben unirse');
  const sharedIp = build([
    json({ timestamp: '2026-01-01T10:00:00Z', client_ip: '10.0.0.1', imei, status: 200 }),
    json({ timestamp: '2026-01-01T10:00:01Z', client_ip: '10.0.0.1', status: 200 })
  ]);
  check(sharedIp.flows.length === 2, 'Una IP compartida entre servidores no identifica por sí sola al cliente');
  const plain = build([
    '2026-01-01T10:00:00Z IMEI=123456789012345 request_id=text-1',
    '2026-01-01T10:00:01Z request_id=text-1 procesando'
  ]);
  check(plain.events.length === 2 && plain.flows.length === 1, 'No se correlacionaron los registros de texto');

  const services = build([
    json({ timestamp: '2026-01-01T10:00:00Z', url: '/?app=ap2006&terminal_id=100000000000001&vers=1', user_agent: 'Android 14', status: 200 }),
    json({ timestamp: '2026-01-01T10:00:01Z', url: '/?app=ap2006&terminal_id=100000000000002&vers=1', user_agent: 'iPhone', status: 200 }),
    json({ timestamp: '2026-01-01T10:00:02Z', url: '/?app=ap2002&terminal_id=100000000000003&vers=1', user_agent: 'iPhone', status: 200 }),
    json({ timestamp: '2026-01-01T10:00:03Z', url: '/?app=ap2002&terminal_id=100000000000004&vers=1', status: 200 }),
    json({ timestamp: '2026-01-01T10:00:04Z', url: '/?app=ap2006&terminal_id=100000000000005&operation=ManageSubscription&operation_type=3&target_terminal_id=100000000000006', status: 200 })
  ]);
  for (const group of ['esim_android', 'esim_apple', 'rcs_apple', 'rcs_unknown', 'transfer']) {
    check(services.flows.some((f) => f.groups.includes(group)), `Falta categoría ${group}`);
  }
  check(services.events[4].xid.includes('100000000000006'), 'Falta el IMEI destino de transferencia');
})();
