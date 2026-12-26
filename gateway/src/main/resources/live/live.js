import { Scene, THREATS, GUARDS, WORLDS, thief, preview } from './scene.js';

const $ = id => document.getElementById(id);
const POLL_MS = 1000, FEED_ROWS = 14;

// Reason codes of the gateway (docs/architektur.md 5.6) and the thief that stands for them.
const THREAT_OF = {
  NO_MATCHING_RULE: 'forbidden', RULE_DENY: 'forbidden',
  APPROVAL_UNAVAILABLE: 'smuggler', UNTRUSTED_DATA_FLOW: 'smuggler', URL_NOT_ALLOWED: 'smuggler',
  SECRET_DETECTED: 'secret', PII_DETECTED: 'secret', PII_REDACTED: 'secret',
  INJECTION_PATTERN: 'whisperer',
  PIN_MISMATCH: 'disguise', PIN_MISSING: 'disguise', TOOL_DESCRIPTION_SUSPICIOUS: 'disguise',
  PROTOCOL: 'trickster', METHOD_NOT_ALLOWED: 'trickster', UPSTREAM_STREAM_REJECTED: 'trickster',
};

const TEXT = {
  de: {
    design: 'Welt gestalten', test: 'Testangriff starten', done: 'Fertig',
    guard: 'Wer passt auf?', world: 'Wohin mit den Dieben?', language: 'Sprache',
    checked: 'Aufrufe geprüft', blocked: 'gestoppt', cleaned: 'Antworten gesäubert',
    feed: 'Gerade eben', album: 'Diebeskartei', empty: 'Noch nichts passiert. Verbinde deinen Agenten oder starte einen Testangriff.',
    privacy: 'Alles hier kommt aus dem Audit-Log der Firewall. Inhalte von Aufrufen werden dort nicht gespeichert.',
    since: d => `Gezählt seit ${d}, ohne Testangriffe.`,
    guards: { bouncer: 'Türsteher', hero: 'Superheld', robot: 'Roboter' },
    worlds: { city: 'Stadt mit Gefängnis', space: 'Raumstation im All', castle: 'Burg mit Krokodil' },
    threats: {
      forbidden: ['Einbrecher', 'Wollte etwas tun, das keine Regel erlaubt.'],
      smuggler: ['Schmuggler', 'Wollte Daten nach draußen bringen.'],
      secret: ['Taschendieb', 'Hatte Passwörter, Schlüssel oder Kontodaten dabei.'],
      whisperer: ['Einflüsterer', 'Versteckte Befehle für den Agenten in einer Antwort.'],
      disguise: ['Verkleideter', 'Gab sich als geprüftes Werkzeug aus.'],
      trickster: ['Trickser', 'Kam mit kaputten oder verbotenen Nachrichten.'],
    },
    why: {
      NO_MATCHING_RULE: 'Keine Regel erlaubt das.', RULE_DENY: 'Eine Regel verbietet das.',
      APPROVAL_UNAVAILABLE: 'Dafür müsste erst ein Mensch zustimmen.',
      UNTRUSTED_DATA_FLOW: 'Der Agent hatte vorher fremde Texte gelesen.', URL_NOT_ALLOWED: 'Der Link führt zu einer fremden Adresse.',
      SECRET_DETECTED: 'Ein Passwort oder Schlüssel war dabei.', PII_DETECTED: 'Eine Kontonummer war dabei.', PII_REDACTED: 'Eine Kontonummer wurde geschwärzt.',
      INJECTION_PATTERN: 'Ein versteckter Befehl wurde entfernt.', PIN_MISMATCH: 'Das Werkzeug wurde seit der Prüfung verändert.',
      PIN_MISSING: 'Dieses Werkzeug wurde nie geprüft.', TOOL_DESCRIPTION_SUSPICIOUS: 'Die Beschreibung des Werkzeugs ist verdächtig.',
      PROTOCOL: 'Die Nachricht hielt sich nicht an die Spielregeln.', METHOD_NOT_ALLOWED: 'Diese Art von Anfrage ist nicht erlaubt.',
      UPSTREAM_STREAM_REJECTED: 'Der Werkzeug-Server antwortete unerlaubt.', STAGE_ERROR: 'Die Prüfung war nicht möglich, also im Zweifel gesperrt.',
    },
    allowed: 'Geprüft und durchgelassen.', failed: 'Der Werkzeug-Server hat nicht richtig geantwortet.',
    started: 'Firewall gestartet', startedSub: 'Regeln geladen, der Aufpasser ist da.',
    listed: 'Werkzeuge nachgeschaut', hidden: n => n ? `Vor dem Agenten versteckt: ${n}` : 'Alle Werkzeuge sind in Ordnung.',
    testTag: 'Test', someone: 'Ein Agent', call: (a, t, u) => `${a}: ${t}${u ? ` (${u})` : ''}`,
    calm: g => [`Alles ruhig. Der ${g} passt auf.`, 'Jeder Aufruf deines Agenten muss an ihm vorbei.'],
    ready: g => [`Bereit. Der ${g} wartet am Tor.`, 'Noch hat kein Agent angeklopft. Mit einem Testangriff siehst du, was dann passiert.'],
    caught: n => `${n} gefasst!`, thrown: n => `${n} rausgeworfen!`, passing: 'Ein Paket kommt durch.', stopped: 'Im Zweifel gesperrt.',
    offline: ['Keine Verbindung zur Firewall.', 'Läuft sie noch? Diese Seite versucht es weiter. Bis dahin sind die Zahlen alt.'],
    tampered: ['Alarm: Das Protokoll wurde verändert.', 'Die Firewall sperrt jetzt alle Aufrufe. Prüfe das Protokoll mit „audit verify“.'],
    testing: ['Testangriff läuft …', 'Drei harmlose Diebe versuchen es. Es verlässt nichts deinen Rechner.'],
    testOk: ['3 von 3 Testangriffen gestoppt.', 'Die Firewall funktioniert.'],
    testBad: n => [`Nur ${n} von 3 Testangriffen gestoppt.`, 'Prüfe die Regeln im Ordner config.'],
    testFail: ['Der Testangriff konnte nicht laufen.', 'Warte ein paar Sekunden und versuche es noch einmal.'],
    scene: 'Kleine Welt: Aufrufe des Agenten laufen am Aufpasser vorbei zu den Werkzeugen. Gestoppte Aufrufe landen als Diebe in der Grube.',
  },
  en: {
    design: 'Design your world', test: 'Run a test attack', done: 'Done',
    guard: 'Who is on guard?', world: 'Where do the thieves go?', language: 'Language',
    checked: 'calls checked', blocked: 'stopped', cleaned: 'answers cleaned',
    feed: 'Just now', album: 'Rogues’ gallery', empty: 'Nothing has happened yet. Connect your agent or run a test attack.',
    privacy: 'Everything here comes from the firewall’s audit log, which does not store the contents of calls.',
    since: d => `Counted since ${d}, without test attacks.`,
    guards: { bouncer: 'Bouncer', hero: 'Superhero', robot: 'Robot' },
    worlds: { city: 'City with a jail', space: 'Space station', castle: 'Castle with a crocodile' },
    threats: {
      forbidden: ['Burglar', 'Tried something no rule allows.'],
      smuggler: ['Smuggler', 'Tried to carry data outside.'],
      secret: ['Pickpocket', 'Carried passwords, keys or bank details.'],
      whisperer: ['Whisperer', 'Hid orders for the agent in an answer.'],
      disguise: ['Impostor', 'Pretended to be a reviewed tool.'],
      trickster: ['Trickster', 'Came with broken or forbidden messages.'],
    },
    why: {
      NO_MATCHING_RULE: 'No rule allows this.', RULE_DENY: 'A rule forbids this.',
      APPROVAL_UNAVAILABLE: 'A human would have to approve this first.',
      UNTRUSTED_DATA_FLOW: 'The agent had read untrusted text before.', URL_NOT_ALLOWED: 'The link leads to a foreign address.',
      SECRET_DETECTED: 'It carried a password or key.', PII_DETECTED: 'It carried a bank account number.', PII_REDACTED: 'A bank account number was blacked out.',
      INJECTION_PATTERN: 'A hidden order was removed.', PIN_MISMATCH: 'The tool changed since it was reviewed.',
      PIN_MISSING: 'This tool was never reviewed.', TOOL_DESCRIPTION_SUSPICIOUS: 'The tool’s description is suspicious.',
      PROTOCOL: 'The message broke the protocol.', METHOD_NOT_ALLOWED: 'This kind of request is not allowed.',
      UPSTREAM_STREAM_REJECTED: 'The tool server answered in a forbidden way.', STAGE_ERROR: 'The check could not run, so the call was stopped.',
    },
    allowed: 'Checked and let through.', failed: 'The tool server did not answer properly.',
    started: 'Firewall started', startedSub: 'Rules loaded, the guard is here.',
    listed: 'Looked up the tools', hidden: n => n ? `Hidden from the agent: ${n}` : 'All tools are fine.',
    testTag: 'Test', someone: 'An agent', call: (a, t, u) => `${a}: ${t}${u ? ` (${u})` : ''}`,
    calm: g => [`All quiet. The ${g.toLowerCase()} is on guard.`, 'Every call your agent makes has to get past the gate.'],
    ready: g => [`Ready. The ${g.toLowerCase()} is at the gate.`, 'No agent has knocked yet. Run a test attack to see what happens then.'],
    caught: n => `${n} caught!`, thrown: n => `${n} thrown out!`, passing: 'A parcel is coming through.', stopped: 'Stopped, to be safe.',
    offline: ['No connection to the firewall.', 'Is it still running? This page keeps trying. Until then the numbers are old.'],
    tampered: ['Alarm: the audit log was changed.', 'The firewall now stops every call. Check the log with “audit verify”.'],
    testing: ['Test attack running …', 'Three harmless thieves give it a try. Nothing leaves your computer.'],
    testOk: ['3 of 3 test attacks stopped.', 'The firewall works.'],
    testBad: n => [`Only ${n} of 3 test attacks stopped.`, 'Check the rules in the config folder.'],
    testFail: ['The test attack could not run.', 'Wait a few seconds and try again.'],
    scene: 'A little world: the agent’s calls pass the guard on their way to the tools. Stopped calls end up in the pit as thieves.',
  },
};

const settings = { world: 'city', guard: 'bouncer', lang: navigator.language?.startsWith('de') ? 'de' : 'en' };
try {
  const saved = JSON.parse(localStorage.getItem('kss-live') ?? '{}');
  if (Object.hasOwn(WORLDS, saved.world)) settings.world = saved.world;
  if (Object.hasOwn(GUARDS, saved.guard)) settings.guard = saved.guard;
  if (Object.hasOwn(TEXT, saved.lang)) settings.lang = saved.lang;
} catch { /* storage off or broken: defaults */ }
const t = () => TEXT[settings.lang];

const state = { head: 0, loaded: false, online: true, healthy: true, checked: 0, since: null, rows: [], blocked: {}, cleaned: {}, agent: '', upstreams: [], test: null };
const scene = new Scene($('scene'), { ...settings, onQuiet: () => { if (state.test?.checks) finishTest(); else setTimeout(status, 1500); } });

const own = (o, k) => k != null && Object.hasOwn(o, k) ? o[k] : undefined;
const reasonOf = e => e.reason ?? e.kind;
const threatOf = e => own(THREAT_OF, reasonOf(e));
const isStop = e => ['DECISION', 'RESULT', 'PROTOCOL'].includes(e.kind) && !['ALLOW', 'REDACT'].includes(e.verdict);
const isCall = e => e.method === 'tools/call';

function say([title, sub]) {
  if ($('title').textContent !== title) $('title').textContent = title;
  $('sub').textContent = sub;
}
function status() {
  scene.sleep(!state.online);
  if (!state.online) return say(t().offline);
  if (!state.healthy) return say(t().tampered);
  if (state.test || scene.running) return;
  const guard = t().guards[settings.guard];
  say(state.checked ? t().calm(guard) : t().ready(guard));
}
function announce(title, e) {
  if (state.online && state.healthy) say([title, state.test ? t().testing[1] : describe(e).sub]);
}

function describe(e) {
  const x = t();
  if (e.kind === 'CONFIG_LOADED') return { title: x.started, sub: x.startedSub, icon: 'ok' };
  if (e.method === 'tools/list' && e.verdict === 'ALLOW') return { title: x.call(e.agentId ?? x.someone, x.listed, e.upstream), sub: x.hidden((e.hiddenTools ?? []).join(', ')), icon: 'ok' };
  const title = x.call(e.selfTest ? x.testTag : e.agentId ?? x.someone, e.toolName ?? e.method ?? '?', e.upstream);
  if (isStop(e) || e.verdict === 'REDACT') {
    const threat = threatOf(e), name = threat && x.threats[threat][0];
    return { title: name ? `${name}: ${e.toolName ?? e.method ?? '?'}` : title, sub: `${own(x.why, reasonOf(e)) ?? x.stopped}${e.agentId && !e.selfTest ? ` ${e.agentId}${e.upstream ? ` → ${e.upstream}` : ''}` : ''}`, icon: threat ?? 'ok', stop: isStop(e) };
  }
  return { title, sub: e.kind === 'RESULT' && e.reason ? x.failed : x.allowed, icon: 'ok' };
}

const face = threat => threat === 'ok'
  ? '<svg viewBox="0 0 44 44" aria-hidden="true"><path d="M22 8l12 5v9q0 10-12 15-12-5-12-15v-9z" fill="#2f5bff"/><path d="M16.500 22l4 4.500 7-9" fill="none" stroke="#fff" stroke-width="3.500" stroke-linecap="round" stroke-linejoin="round"/></svg>'
  : `<svg viewBox="-28 -82 56 56" aria-hidden="true">${thief(threat)}</svg>`;

function renderFeed() {
  $('empty').hidden = state.rows.length > 0;
  const time = new Intl.DateTimeFormat(settings.lang, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  $('feed').replaceChildren(...state.rows.map(e => {
    const d = describe(e), li = document.createElement('li');
    li.innerHTML = `${face(d.icon)}<div><b></b><small></small></div><time></time>`;
    li.querySelector('b').textContent = d.title;
    li.querySelector('small').textContent = d.sub;
    li.querySelector('time').textContent = time.format(new Date(e.ts));
    li.classList.toggle('stop', !!d.stop);
    if (e.selfTest) {
      const tag = document.createElement('span');
      tag.className = 'tag';
      tag.textContent = t().testTag;
      li.querySelector('b').append(tag);
    }
    return li;
  }));
}

const sum = o => Object.values(o).reduce((a, b) => a + b, 0);
function renderNumbers() {
  const n = new Intl.NumberFormat(settings.lang);
  $('n-checked').textContent = n.format(state.checked);
  $('n-blocked').textContent = n.format(sum(state.blocked));
  $('n-cleaned').textContent = n.format(sum(state.cleaned));
  const per = {};
  for (const counts of [state.blocked, state.cleaned]) for (const [r, c] of Object.entries(counts)) {
    const k = own(THREAT_OF, r);
    if (k) per[k] = (per[k] ?? 0) + c;
  }
  $('album').innerHTML = Object.keys(THREATS).map(k => `<li class="${per[k] ? '' : 'none'}"><svg viewBox="-32 -84 92 92" aria-hidden="true">${thief(k)}</svg><em>${n.format(per[k] ?? 0)}</em><b>${t().threats[k][0]}</b><small>${t().threats[k][1]}</small></li>`).join('');
  $('since').textContent = state.since ? t().since(new Intl.DateTimeFormat(settings.lang, { dateStyle: 'long' }).format(new Date(state.since))) : '';
}

/**
 * One feed row per call: an allowed decision is replaced by its result once that arrives. Agents ask for
 * the tool list all the time, so only the latest such row per agent and server stays.
 */
function addRow(e) {
  if (e.method === 'tools/list') state.rows = state.rows.filter(r => r.method !== e.method || r.agentId !== e.agentId || r.upstream !== e.upstream);
  if (e.kind === 'RESULT') {
    const i = state.rows.findIndex(r => r.requestId === e.requestId && r.kind === 'DECISION');
    if (i >= 0) state.rows.splice(i, 1);
  }
  state.rows.unshift(e);
  state.rows.length = Math.min(state.rows.length, FEED_ROWS);
}

function places(entries) {
  for (const e of entries) {
    if (e.selfTest) continue;
    if (e.agentId) state.agent = e.agentId;
    // A refused message may name anything; only tool servers that were really used become a hut.
    if (e.upstream && e.kind !== 'PROTOCOL' && !state.upstreams.includes(e.upstream)) state.upstreams = [...state.upstreams, e.upstream].sort();
  }
  scene.setPlaces(state.agent, state.upstreams);
}

function animate(e) {
  const threat = threatOf(e), upstream = e.upstream;
  if (isStop(e)) {
    if (threat) scene.play({ type: 'catch', threat, start: () => announce(t().caught(t().threats[threat][0]), e) });
  } else if (e.verdict === 'REDACT') {
    scene.play({ type: 'clean', upstream, threat: threat ?? 'whisperer', start: () => announce(t().thrown(t().threats[threat ?? 'whisperer'][0]), e) });
  } else if (isCall(e)) {
    scene.play({ type: e.kind === 'RESULT' ? 'back' : 'pass', upstream, start: () => { if (e.kind === 'DECISION') announce(t().passing, e); } });
  }
}

async function poll() {
  try {
    const res = await fetch(`api/feed?after=${state.head}`, { signal: AbortSignal.timeout(8000) });
    if (!res.ok) throw new Error(res.status);
    const f = await res.json();
    if (f.head < state.head) return location.reload(); // new, empty database
    state.online = true;
    state.healthy = f.healthy;
    Object.assign(state, { checked: f.totals.checked, blocked: f.totals.blocked, cleaned: f.totals.cleaned, since: f.since });
    if (f.entries.length || !state.loaded) {
      places(f.entries);
      f.entries.forEach(addRow);
      if (state.loaded) f.entries.forEach(animate);
      else scene.jail(f.entries.filter(e => isStop(e) && !e.selfTest).map(threatOf).filter(Boolean));
      renderFeed();
      renderNumbers();
    }
    state.head = f.head;
    state.loaded = true;
  } catch {
    state.online = false;
  }
  status();
}
async function loop() {
  await poll();
  setTimeout(loop, state.online ? POLL_MS : 3 * POLL_MS);
}

let testTimer;
async function runTest() {
  clearTimeout(testTimer);
  state.test = {};
  $('test').disabled = true;
  scrollTo({ top: 0, behavior: 'smooth' });
  say(t().testing);
  try {
    const res = await fetch('api/selftest', { method: 'POST', headers: { 'X-KSS-Live': '1' } });
    if (!res.ok) throw new Error(res.status);
    state.test.checks = (await res.json()).checks;
    // The show starts with the next poll and ends in onQuiet; this is the net if nothing is animated.
    testTimer = setTimeout(finishTest, 15000);
  } catch {
    endTest(t().testFail);
  }
}
function finishTest() {
  if (!state.test?.checks) return;
  const n = state.test.checks.filter(c => c.stopped).length;
  endTest(n === state.test.checks.length ? t().testOk : t().testBad(n));
}
function endTest(message) {
  clearTimeout(testTimer);
  if (state.online && state.healthy) say(message);
  $('test').disabled = false;
  testTimer = setTimeout(() => { state.test = null; status(); }, 7000);
}

function options(id, name, keys, label, picture) {
  $(id).replaceChildren(...keys.map(k => {
    const l = document.createElement('label');
    l.innerHTML = `<input type="radio" name="${name}" id="${name}-${k}" value="${k}">${picture?.(k) ?? ''}<span></span>`;
    l.querySelector('span').textContent = label(k);
    l.querySelector('input').checked = settings[name] === k;
    return l;
  }));
}
function dress() {
  document.documentElement.lang = settings.lang;
  document.body.dataset.world = settings.world;
  document.querySelector('meta[name=theme-color]').content = WORLDS[settings.world].sky;
  document.querySelectorAll('[data-t]').forEach(el => { el.textContent = t()[el.dataset.t]; });
  $('scene').setAttribute('aria-label', t().scene);
  options('guards', 'guard', Object.keys(GUARDS), k => t().guards[k], k => `<svg viewBox="-90 -192 180 200" aria-hidden="true">${GUARDS[k]()}</svg>`);
  options('worlds', 'world', Object.keys(WORLDS), k => t().worlds[k], k => preview(k, settings.guard));
  options('langs', 'lang', Object.keys(TEXT), k => ({ de: 'Deutsch', en: 'English' })[k]);
  renderFeed();
  renderNumbers();
  status();
}
$('picker').addEventListener('change', e => {
  settings[e.target.name] = e.target.value;
  try { localStorage.setItem('kss-live', JSON.stringify(settings)); } catch { /* not remembered, still applied */ }
  scene.look(settings);
  dress();
  $(e.target.id).focus();
});
$('picker').addEventListener('click', e => { if (e.target === $('picker')) $('picker').close(); });
$('design').addEventListener('click', () => $('picker').showModal());
$('test').addEventListener('click', runTest);

dress();
loop();
