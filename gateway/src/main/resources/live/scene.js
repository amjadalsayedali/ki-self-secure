// The little world: a guard at the gate, parcels (tool calls) passing through, thieves (blocked calls)
// ending up in the pit. Plain SVG drawn to the element's own width, no library.
// All markup in here is static; names that come from agents or tool servers are set with textContent only.

const NS = 'http://www.w3.org/2000/svg';
const H = 460, FLOOR = 262;
const INK = '#141a3a';

export const THREATS = {
  forbidden: { shirt: '#ff4d6d', gear: '<path d="M20-34 36-58q3-6 9-3" fill="none" stroke="#c9d1e6" stroke-width="5" stroke-linecap="round"/>' },
  smuggler: { shirt: '#ffb020', gear: '<path d="M16-20q-4-22 14-26 20 2 18 20-2 14-18 14-12 0-14-8z" fill="#b98352"/><path d="M26-46l4-8 5 1 3 8z" fill="#8f5f38"/><rect x="24" y="-34" width="17" height="12" rx="2" fill="#fff"/><path d="M24-33l8.500 6.500L41-33" fill="none" stroke="#8f5f38" stroke-width="1.800"/>' },
  secret: { shirt: '#19b5a5', gear: '<circle cx="30" cy="-46" r="8" fill="none" stroke="#ffd23f" stroke-width="5"/><path d="M30-38v20m0-3h8m-8-7h6" stroke="#ffd23f" stroke-width="5" fill="none"/>' },
  whisperer: { shirt: '#8a5cf6', gear: '<path d="M17-38l22-11v26L17-32z" fill="#fff"/><path d="M45-46q6 10 0 20M52-51q9 15 0 30" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round"/>' },
  disguise: { shirt: '#3f9bff', gear: '' },
  trickster: { shirt: '#ff7a33', gear: '<path d="M20-24l8-4-8-5 8-5-8-5 8-5" fill="none" stroke="#c9d1e6" stroke-width="4" stroke-linejoin="round"/><circle cx="25" cy="-54" r="8" fill="#ff4d6d"/>' },
};

export function thief(kind) {
  const t = THREATS[kind] ?? THREATS.forbidden;
  const hat = kind === 'disguise'
    ? '<path d="M-22-60h44M-14-61v-13q14-6 28 0v13z" fill="#20264d" stroke="#20264d" stroke-width="5" stroke-linecap="round"/><path d="M-10-41q5-6 10-1 5-5 10 1-5 4-10 1-5 3-10-1z" fill="#3a2418"/>'
    : '<path d="M-17-56q0-20 17-20t17 20z" fill="#20264d"/><path d="M-19-56h38" stroke="#343c70" stroke-width="6" stroke-linecap="round"/>';
  return `<g class="legs"><path class="leg a" d="M-7-14v11h-5" /><path class="leg b" d="M7-14v11h5"/></g>
    <path d="M-17-14q-3-28 17-28t17 28q-17 6-34 0z" fill="#fff"/>
    <path d="M-15.500-31q15 5 31 0M-17.500-22q17 6 35 0" stroke="${t.shirt}" stroke-width="5.500" fill="none"/>
    <path d="M-16-30q-9 6-6 14M16-30q7 2 9 1" stroke="${t.shirt}" stroke-width="7" stroke-linecap="round" fill="none"/>
    <circle cx="0" cy="-51" r="17" fill="#f6c19c"/>
    <path d="M-17-55q17-6 34 0v7q-8 7-17 1-9 6-17-1z" fill="${INK}"/>
    <ellipse cx="-7" cy="-51" rx="4.500" ry="4" fill="#fff"/><ellipse cx="7" cy="-51" rx="4.500" ry="4" fill="#fff"/>
    <circle cx="-6" cy="-51" r="2" fill="${INK}"/><circle cx="8" cy="-51" r="2" fill="${INK}"/>
    ${kind === 'disguise' ? '' : '<path class="mouth" d="M-5-40q5-3 10 0" stroke="#7a3b2a" stroke-width="2.500" fill="none" stroke-linecap="round"/>'}
    ${hat}${t.gear}`;
}

const badge = (x, y, s, fill, mark) => `<g transform="translate(${x} ${y}) scale(${s})"><path d="M0-14 12-9V2Q11 11 0 16-11 11-12 2V-9z" fill="${fill}"/><path d="M-5 0l4 5 7-9" fill="none" stroke="${mark}" stroke-width="3.500" stroke-linecap="round" stroke-linejoin="round"/></g>`;
const eyes = (y, dx, r, c) => `<g class="eyes" transform="translate(0 ${y})"><g class="lid"><circle cx="${-dx}" r="${r}" fill="${c}"/><circle cx="${dx}" r="${r}" fill="${c}"/></g></g>`;

// Feet at 0,0, about 130 high. ".arm" is the hand that says stop; it turns around its own origin.
export const GUARDS = {
  bouncer: () => `
    <path d="M-20-40v38M20-40v38" stroke="#1b2147" stroke-width="22"/><path d="M-32-2h22M10-2h22" stroke="#0c1029" stroke-width="9" stroke-linecap="round"/>
    <path d="M-46-86q4-18 26-20h40q22 2 26 20l-8 50h-76z" fill="#262d5e"/><path d="M0-106h20q22 2 26 20l-8 50H0z" fill="#1b2147"/>
    <path d="M-13-106 0-70l13-36z" fill="#fff"/><path d="M-4-103h8l3 24-7 10-7-10z" fill="#ff4d6d"/>
    <path d="M38-90q14 20 2 42" stroke="#1b2147" stroke-width="18" stroke-linecap="round" fill="none"/><circle cx="37" cy="-46" r="9" fill="#c98a63"/>
    ${badge(25, -76, .75, '#ffd23f', INK)}
    <path d="M-14-112h28v10q-14 9-28 0z" fill="#b57850"/>
    <path d="M-24-132q0-26 24-26t24 26q0 28-24 28t-24-28z" fill="#c98a63"/><path d="M0-158q24 0 24 26 0 28-24 28 14-6 14-28t-14-26z" fill="#b57850"/>
    <path d="M-23-138h46v5q-2 11-12 11-8 0-11-9-3 9-11 9-10 0-12-11z" fill="#0c1029"/><path d="M-17-134l6 7" stroke="#6f7cc4" stroke-width="3" stroke-linecap="round"/>
    <path class="mouth" d="M-8-114h16" stroke="#7a3b2a" stroke-width="3.500" stroke-linecap="round"/>
    <path d="M24-132q8 8 2 24" stroke="#fff" stroke-width="2.500" fill="none"/>
    <g transform="translate(-38 -90)"><g class="arm"><path d="M0 0q-14 20-2 40" stroke="#262d5e" stroke-width="18" stroke-linecap="round" fill="none"/><circle cx="-1" cy="44" r="10" fill="#c98a63"/></g></g>`,
  hero: () => `
    <path class="cape" d="M-24-100h48q34 50 22 92-22-10-46 0-24-10-46 0-12-42 22-92z" fill="#ff4d6d"/><path d="M0-100h24q34 50 22 92-22-10-46 0z" fill="#d92f55"/>
    <path d="M-13-44v40M13-44v40" stroke="#1f6bff" stroke-width="18"/><path d="M-13-18v14h-9M13-18v14h9" stroke="#ffd23f" stroke-width="18" stroke-linejoin="round" fill="none"/>
    <path d="M-38-92q6-14 22-14h32q16 0 22 14l-14 44h-48z" fill="#2f86ff"/><path d="M0-106h16q16 0 22 14l-14 44H0z" fill="#1f6bff"/>
    <path d="M-25-50h50v9h-50z" fill="#ffd23f"/>${badge(0, -80, 1.150, '#fff', '#1f6bff')}
    <path d="M34-90q18 14 0 34l-10 6" stroke="#1f6bff" stroke-width="14" stroke-linecap="round" stroke-linejoin="round" fill="none"/>
    <path d="M-11-112h22v9q-11 8-22 0z" fill="#e0a47c"/><circle cx="0" cy="-130" r="23" fill="#f6c19c"/>
    <path d="M-23-136q23-9 46 0v8q-11 10-23 2-12 8-23-2z" fill="#d92f55"/>${eyes(-131, 9, 4.500, '#fff')}
    <path class="mouth" d="M-8-117q8 7 16 0" stroke="#7a3b2a" stroke-width="3" fill="none" stroke-linecap="round"/>
    <path d="M-24-134q-3-26 24-26 16-8 24 4 5 10 0 22-10-14-24-14-14 0-24 14z" fill="#3a2418"/>
    <g transform="translate(-32 -92)"><g class="arm"><path d="M0 0q-12 18-3 36" stroke="#2f86ff" stroke-width="14" stroke-linecap="round" fill="none"/><circle cx="-2" cy="40" r="10" fill="#ffd23f"/></g></g>`,
  robot: () => `
    <path d="M-16-40v32M16-40v32" stroke="#8d9ac4" stroke-width="12"/><path d="M-34 0q0-14 18-14T2 0zM-2 0q0-14 18-14T34 0z" fill="#ff7a33"/>
    <rect x="-40" y="-102" width="80" height="66" rx="18" fill="#fff"/><path d="M0-102h22q18 0 18 18v30q0 18-18 18H0z" fill="#dfe5f7"/>
    ${badge(0, -70, 1.300, '#ff7a33', '#fff')}
    <path d="M40-84q18 8 10 34" stroke="#8d9ac4" stroke-width="12" stroke-linecap="round" fill="none"/><circle cx="49" cy="-46" r="10" fill="#ff7a33"/>
    <path d="M-10-110h20v10h-20z" fill="#8d9ac4"/><path d="M0-158v-14" stroke="#8d9ac4" stroke-width="5"/><circle class="lamp" cx="0" cy="-176" r="7" fill="#ffd23f"/>
    <rect x="-36" y="-160" width="72" height="52" rx="20" fill="#fff"/><path d="M0-160h16q20 0 20 20v12q0 20-20 20H0z" fill="#dfe5f7"/>
    <rect x="-27" y="-150" width="54" height="30" rx="14" fill="${INK}"/>${eyes(-135, 11, 5.500, '#5ff0ff')}
    <g transform="translate(-40 -86)"><g class="arm"><path d="M0 0q-14 16-5 36" stroke="#8d9ac4" stroke-width="12" stroke-linecap="round" fill="none"/><circle cx="-4" cy="40" r="11" fill="#ff7a33"/></g></g>`,
};

const times = (n, f) => Array.from({ length: Math.max(0, Math.ceil(n)) }, (_, i) => f(i)).join('');
const wob = (i, a) => ((i * 7919 + 13) % 97) / 97 * a; // fixed pseudo-random, so redraws look the same

// back: behind everyone, pit: behind the prisoners, front: in front of them.
export const WORLDS = {
  city: {
    sky: '#2f5bff', ink: '#ffffff', wrap: '', rest: 446,
    back: W => `<circle cx="${W * .8}" cy="44" r="30" fill="#ffd23f"/>
      ${times(W / 84, i => `<rect x="${i * 84 - 10}" y="${150 - wob(i, 96)}" width="70" height="200" fill="#5479ff"/>`)}
      ${times(W / 104, i => { const y = 192 - wob(i + 5, 66); return `<rect x="${i * 104 + 18}" y="${y}" width="78" height="200" fill="#2448d8"/>${times(3, r => times(3, c => (i + r * 2 + c) % 3 ? `<rect x="${i * 104 + 30 + c * 20}" y="${y + 12 + r * 20}" width="11" height="11" rx="2" fill="${(i + r + c) % 4 ? '#3c63f5' : '#ffd23f'}"/>` : ''))}`; })}
      <rect y="${FLOOR}" width="${W}" height="200" fill="#141a4a"/><rect y="${FLOOR}" width="${W}" height="16" fill="#ffffff"/><rect y="${FLOOR + 12}" width="${W}" height="6" fill="#b9c6f5"/>`,
    pit: (x, w) => `<rect x="${x}" y="296" width="${w}" height="152" rx="8" fill="#ffb8c4"/><path d="M${x} 440h${w}v0q0 8-8 8h${16 - w}q-8 0-8-8z" fill="#d9768a"/>
      ${times(5, r => times(w / 46, c => (c + r) % 3 === 0 && c * 46 + 40 < w ? `<rect x="${x + c * 46 + 8 + (r % 2) * 14}" y="${306 + r * 26}" width="26" height="9" rx="3" fill="#f59aab"/>` : ''))}
      <g transform="translate(${x + w - 76} 312)"><rect width="50" height="38" rx="6" fill="#2f5bff"/><circle cx="36" cy="12" r="6" fill="#ffd23f"/><path d="M12 0v38M25 0v38M38 0v38" stroke="${INK}" stroke-width="4"/></g>`,
    front: (x, w) => `${times(w / 36 - .5, i => `<path d="M${x + 18 + i * 36} 296v152" stroke="#2a3270" stroke-width="7"/><path d="M${x + 16.5 + i * 36} 298v148" stroke="#5d69b8" stroke-width="2"/>`)}
      <rect x="${x - 6}" y="290" width="${w + 12}" height="12" rx="6" fill="#2a3270"/><rect x="${x - 6}" y="442" width="${w + 12}" height="12" rx="6" fill="#2a3270"/>
      <g transform="translate(${x + w / 2} 372)"><rect x="-17" y="-2" width="34" height="28" rx="6" fill="#ffd23f"/><path d="M-10-2v-9q0-10 10-10t10 10v9" fill="none" stroke="#c9d1e6" stroke-width="6"/><circle cy="10" r="4.500" fill="${INK}"/><path d="M0 10v8" stroke="${INK}" stroke-width="4"/></g>`,
  },
  space: {
    sky: '#07414d', ink: '#ffffff', wrap: 'bubble', rest: 424,
    back: W => `${times(W / 17, i => `<circle cx="${(i * 131) % W}" cy="${8 + wob(i, 236)}" r="${1 + wob(i + 3, 1.800)}" fill="#cdf5f0"/>`)}
      <circle cx="${W * .74}" cy="104" r="62" fill="#ff6b57"/><path d="M${W * .74} 42a62 62 0 0 1 0 124 88 88 0 0 0 0-124z" fill="#d94a45"/><ellipse cx="${W * .74}" cy="106" rx="104" ry="17" fill="none" stroke="#ffd9a8" stroke-width="7" transform="rotate(-14 ${W * .74} 106)"/><path d="M${W * .74 - 62} 104a62 62 0 0 1 124 0z" fill="#ff6b57" transform="rotate(-14 ${W * .74} 106)"/>
      <circle cx="${W * .22}" cy="70" r="17" fill="#ffd9a8"/><circle cx="${W * .22 + 5}" cy="66" r="4" fill="#e6b57c"/>
      <rect y="${FLOOR}" width="${W}" height="26" fill="#e9f3f2"/><rect y="${FLOOR + 18}" width="${W}" height="14" fill="#a9c6c6"/>
      ${times(W / 64, i => `<rect x="${i * 64 + 14}" y="${FLOOR + 6}" width="30" height="6" rx="3" fill="${i % 3 ? '#b8d3d2' : '#ff6b57'}"/>`)}
      <rect y="${FLOOR + 32}" width="${W}" height="170" fill="#03262e"/>`,
    pit: (x, w) => `${times(w / 15, i => `<circle cx="${x + (i * 97) % w}" cy="${304 + wob(i + 2, 146)}" r="${1 + wob(i, 1.700)}" fill="#8fd8d2"/>`)}
      <path d="M${x + w * .08} 446q${w * .42}-40 ${w * .84} 0" fill="none" stroke="#0f5a66" stroke-width="10" stroke-linecap="round"/><path d="M${x + w * .2} 458q${w * .3}-26 ${w * .6} 0" fill="none" stroke="#1a7a86" stroke-width="7" stroke-linecap="round"/>`,
    front: () => '',
  },
  castle: {
    sky: '#ffa978', ink: '#3b0f27', wrap: 'ring', rest: 432,
    back: W => `<circle cx="${W * .3}" cy="96" r="46" fill="#ffe3a3"/>
      <path d="M0 200q${W * .16}-90 ${W * .34}-20t${W * .36}-24 ${W * .3} 10V300H0z" fill="#f47f63"/><path d="M0 236q${W * .2}-56 ${W * .44}-8t${W * .56}-20V300H0z" fill="#d9555a"/>
      <g transform="translate(${W * .54} 0)" fill="#8f2f55"><path d="M0 130h34v140H0zM150 104h38v166h-38zM30 164h124v110H30z"/><path d="M-6 130 17 84l23 46zM144 104l25-54 25 54z" fill="#5c1a3f"/><path d="M34 164v-12h14v12h14v-12h14v12h14v-12h14v12h14v-12h14v12h14v-12h8v12z"/><path d="M169 50V30l20 7-20 8" fill="#ffe3a3"/><path d="M12 150h10v18H12zM163 128h12v20h-12z" fill="#ffd98a"/></g>
      <rect y="${FLOOR}" width="${W}" height="200" fill="#5c1a3f"/>${times(W / 34, i => `<rect x="${i * 34}" y="${FLOOR}" width="32" height="17" rx="3" fill="${i % 2 ? '#c98352' : '#b8733f'}"/>`)}<rect y="${FLOOR + 17}" width="${W}" height="6" fill="#7c4526"/>`,
    pit: (x, w) => `<rect x="${x}" y="290" width="${w}" height="180" fill="#7a2a4e"/>${times(4, r => times(w / 60, c => c * 60 + 60 < w ? `<rect x="${x + c * 60 + 8 + (r % 2) * 20}" y="${298 + r * 24}" width="34" height="13" rx="4" fill="#8f3a5f"/>` : ''))}<rect x="${x}" y="392" width="${w}" height="80" fill="#1593a6"/>`,
    front: (x, w) => `<g class="croc"><g transform="translate(${x + w * .82} 412)"><path d="M-64 8q4-20 34-16l28-6q30-6 48 22z" fill="#2f8f4e"/><circle cx="-6" cy="-14" r="8" fill="#2f8f4e"/><circle cx="-7" cy="-15" r="5" fill="#fff"/><circle cx="-9" cy="-15" r="2.500" fill="${INK}"/><path d="M-60 6l6 7 6-7 6 7 6-7 6 7 6-7" fill="#fff"/></g></g>
      <path class="wave" d="M${x} 424${times(Math.round(w / 40), () => { const q = w / Math.round(w / 40) / 4; return `q${q}-9 ${2 * q} 0t${2 * q} 0`; })}V470H${x}z" fill="#27b8c9"/>`,
  },
};

const agentArt = `<ellipse cx="0" cy="0" rx="26" ry="5" fill="#000" opacity=".18"/><g class="float"><path d="M-14-26h28l-5 16H-9z" fill="#c9d1e6"/><rect x="-34" y="-82" width="68" height="56" rx="16" fill="#fff"/><path d="M0-82h18q16 0 16 16v24q0 16-16 16H0z" fill="#e3e9fb"/><rect x="-26" y="-74" width="52" height="40" rx="11" fill="${INK}"/>${eyes(-56, 10, 4.500, '#ffd23f')}<path d="M-7-46q7 6 14 0" fill="none" stroke="#ffd23f" stroke-width="3" stroke-linecap="round"/></g>`;

function hut(name) { // a tool server; mail and crm get their own sign, everything else a plug
  const sign = /mail|smtp/i.test(name) ? '<rect x="-15" y="-11" width="30" height="21" rx="4" fill="#fff"/><path d="M-14-9 0 3l14-12" fill="none" stroke="#ff4d6d" stroke-width="3"/>'
    : /crm|kunde|customer/i.test(name) ? '<circle cx="0" cy="-6" r="7" fill="#fff"/><path d="M-13 12q1-14 13-14t13 14z" fill="#fff"/>'
      : '<path d="M-6-14v8M6-14v8M-11-6h22v5q0 9-11 9T-11-1zM0 8v7" stroke="#fff" stroke-width="4" fill="#fff"/>';
  return `<path d="M-42-84h84V0h-84z" fill="#fff"/><path d="M10-84h32V0H10z" fill="#e3e9fb"/><path d="M-50-84h100l-8-22h-84z" fill="#ff4d6d"/><path d="M-26-106-31-84h20l2-22zM10-106l2 22h20l-5-22z" fill="#fff"/><g transform="translate(0 -57)"><rect x="-24" y="-20" width="48" height="38" rx="9" fill="#2f5bff"/>${sign}</g><path class="slot" d="M-20-20h40" stroke="${INK}" stroke-width="7" stroke-linecap="round"/>`;
}
const parcelArt = `<rect x="-17" y="-30" width="34" height="28" rx="5" fill="#e0a368"/><path d="M0-30h12q5 0 5 5v18q0 5-5 5H0z" fill="#c98a50"/><path d="M-4-30h8v28h-8z" fill="#ffe3a3"/>`;

export class Scene {
  constructor(svg, { world, guard, onQuiet }) {
    this.svg = svg;
    this.world = world;
    this.guardKind = guard;
    this.onQuiet = onQuiet ?? (() => {});
    this.names = [];
    this.agent = '';
    this.prisoners = []; // newest last
    this.queue = [];
    this.running = false;
    this.asleep = false;
    this.calm = matchMedia('(prefers-reduced-motion: reduce)');
    new ResizeObserver(() => { if (Math.abs(this.svg.clientWidth - (this.drawn ?? 0)) > 2) this.draw(); }).observe(svg);
    this.draw();
  }

  look({ world, guard }) { this.world = world; this.guardKind = guard; this.draw(); }

  setPlaces(agent, upstreams) {
    const names = upstreams.slice(0, 3);
    if (agent === this.agent && names.join('\n') === this.names.join('\n')) return;
    this.agent = agent;
    this.names = names;
    this.draw();
  }

  sleep(on) { this.asleep = on; this.svg.classList.toggle('asleep', on); }

  draw() {
    const { clientWidth: cw, clientHeight: ch } = this.svg;
    if (!cw || !ch) return;
    this.drawn = cw;
    const W = this.W = Math.round(cw * H / ch), w = WORLDS[this.world];
    this.svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    const n = Math.max(1, this.names.length);
    this.ax = Math.max(48, W * .13);
    this.gx = W < 620 ? W * .43 : W * .46;
    const from = this.gx + (W < 620 ? 62 : 150), slot = Math.min(150, (W - from) / n), s = Math.min(1, slot / 112);
    this.hx = Array.from({ length: n }, (_, i) => W < 620 ? from + slot * (i + .5) : W - 40 - slot * (n - i - .5));
    this.pit = { x: W < 620 ? 14 : W * .09, w: W < 620 ? W - 28 : W * .82 };
    this.svg.innerHTML = `<g>${w.back(W)}</g><g>${w.pit(this.pit.x, this.pit.w)}</g><g id="cell"></g><g>${w.front(this.pit.x, this.pit.w)}</g>
      <g id="hatch" transform="translate(${this.gx - 92} ${FLOOR})"><g class="door"><rect x="-34" y="0" width="68" height="9" rx="4" fill="#ffd23f"/><path d="M-22 0l-7 9M-6 0l-7 9M10 0L3 9M26 0l-7 9" stroke="${INK}" stroke-width="5"/></g></g>
      <g id="huts">${this.hx.map((x, i) => `<g transform="translate(${x} ${FLOOR}) scale(${s})">${hut(this.names[i] ?? '')}</g>`).join('')}</g>
      <g transform="translate(${this.ax} ${FLOOR})">${agentArt}</g>
      <g transform="translate(${this.gx} ${FLOOR})"><ellipse rx="48" ry="6" fill="#000" opacity=".2"/><g class="guard">${GUARDS[this.guardKind]()}</g></g>
      <g id="actors"></g><g id="labels"></g>`;
    this.cell = this.svg.querySelector('#cell');
    this.actors = this.svg.querySelector('#actors');
    this.arm = this.svg.querySelector('.guard .arm');
    this.guard = this.svg.querySelector('.guard');
    this.door = this.svg.querySelector('#hatch .door');
    const labels = this.svg.querySelector('#labels');
    const label = (x, y, text, max) => {
      const t = document.createElementNS(NS, 'text');
      t.setAttribute('x', x); t.setAttribute('y', y); t.setAttribute('fill', w.ink); t.setAttribute('class', 'place');
      t.setAttribute('stroke', w.sky);
      t.textContent = text.length > max ? text.slice(0, max - 1) + '…' : text;
      labels.append(t);
    };
    if (this.agent) label(this.ax, FLOOR - 96, this.agent, W < 620 ? 11 : 20);
    this.names.forEach((name, i) => label(this.hx[i], FLOOR - 106 * s - 10, name, Math.max(5, Math.floor(slot / 11))));
    this.fillCell();
  }

  get capacity() { return Math.max(3, Math.min(12, Math.floor((this.pit.w - 40) / 74))); }

  cellSpot(i) {
    const step = (this.pit.w - 60) / this.capacity;
    return [this.pit.x + 30 + step * (i + .5), WORLDS[this.world].rest - (WORLDS[this.world].wrap === 'bubble' ? (i * 37) % 46 : 0)];
  }

  dressed(kind) {
    const wrap = WORLDS[this.world].wrap;
    return (wrap === 'bubble' ? '<circle cy="-38" r="45" fill="#7fe3dc" opacity=".22"/>' : '') + `<g class="body">${thief(kind)}</g>`
      + (wrap === 'bubble' ? '<circle cy="-38" r="45" fill="none" stroke="#b9fff8" stroke-width="3"/><path d="M-30-58q6-14 18-17" stroke="#fff" stroke-width="5" fill="none" stroke-linecap="round"/>' : '')
      + (wrap === 'ring' ? '<path d="M-30-14q30 14 60 0" fill="none" stroke="#fff" stroke-width="13" stroke-linecap="round"/><path d="M-18-9.500l8 2M8-7.500l10-2.500" stroke="#ff4d6d" stroke-width="13"/>' : '');
  }

  fillCell() {
    this.prisoners = this.prisoners.slice(-this.capacity);
    this.cell.replaceChildren(...this.prisoners.map((p, i) => {
      const [x, y] = this.cellSpot(i);
      const g = this.group(this.dressed(p), 'prisoner');
      g.style.animationDelay = `${-i * .7}s`;
      const at = document.createElementNS(NS, 'g');
      at.setAttribute('transform', `translate(${x} ${y})`);
      at.append(g);
      return at;
    }));
  }

  group(html, cls = '') {
    const g = document.createElementNS(NS, 'g');
    g.setAttribute('class', cls);
    g.innerHTML = html;
    return g;
  }

  /** Puts earlier catches straight into the pit, without a show. */
  jail(kinds) { this.prisoners.push(...kinds); this.fillCell(); }

  /** act: {type: 'pass'|'back'|'catch'|'clean', upstream, threat, start} ; start() runs when the act begins. */
  play(act) {
    this.queue.push(act);
    // A burst must not make the show lag behind reality: plain parcels are dropped first.
    while (this.queue.length > 10) {
      const i = this.queue.findIndex(a => a.type === 'pass' || a.type === 'back');
      const [skipped] = this.queue.splice(Math.max(0, i), 1);
      if (skipped.type === 'catch') this.jail([skipped.threat]);
    }
    if (!this.running) this.run();
  }

  async run() {
    this.running = true;
    while (this.queue.length) {
      const act = this.queue.shift();
      this.pace = document.hidden || this.calm.matches ? 0 : this.queue.length > 4 ? .5 : 1;
      act.start?.();
      try { await this[act.type](act); } catch { this.actors.replaceChildren(); }
      if (act.type === 'catch') this.jail([act.threat]);
    }
    this.running = false;
    this.onQuiet();
  }

  async tween(el, frames, ms, easing = 'ease-in-out') {
    const css = frames.map(([x, y, r = 0, s = 1]) => ({ transform: `translate(${x}px,${y}px) rotate(${r}deg) scale(${s})` }));
    el.style.transform = css.at(-1).transform;
    if (this.pace) await el.animate(css, { duration: ms * this.pace, easing }).finished;
  }
  wait(ms) { return new Promise(r => setTimeout(r, ms * this.pace)); }
  actor(html, x, cls) {
    const g = this.group(html, cls);
    g.style.transform = `translate(${x}px,${FLOOR}px)`;
    this.actors.append(g);
    return g;
  }
  hutX(name) { return this.hx[Math.max(0, this.names.indexOf(name))]; }
  raise(deg, ms) { return this.pace ? this.arm.animate([{ transform: 'rotate(0)' }, { transform: `rotate(${deg}deg)`, offset: .25 }, { transform: `rotate(${deg}deg)`, offset: .75 }, { transform: 'rotate(0)' }], { duration: ms * this.pace, easing: 'ease-out' }) : null; }

  async pass({ upstream }) {
    const p = this.actor(parcelArt, this.ax), stop = this.gx - 66, to = this.hutX(upstream);
    await this.tween(p, [[this.ax + 30, FLOOR], [stop, FLOOR]], 600);
    this.raise(35, 420);
    await this.wait(200);
    p.insertAdjacentHTML('beforeend', '<g transform="translate(12 -30)"><circle r="10" fill="#fff"/><path d="M-4 0l3 4 6-7" fill="none" stroke="#1f6bff" stroke-width="3.500" stroke-linecap="round" stroke-linejoin="round"/></g>');
    await this.tween(p, [[stop, FLOOR], [(stop + to) / 2, FLOOR - 62], [to, FLOOR - 16, 0, .6]], 720);
    p.remove();
  }

  async back({ upstream }) {
    const from = this.hutX(upstream), p = this.actor(parcelArt, from);
    await this.tween(p, [[from, FLOOR - 16, 0, .6], [(from + this.ax) / 2, FLOOR - 190], [this.ax + 30, FLOOR - 8, 0, .8]], 900);
    p.remove();
  }

  async catch({ threat }) {
    const t = this.actor(`<g class="body walk">${thief(threat)}</g>`, this.ax), trap = this.gx - 92;
    await this.tween(t, [[this.ax + 26, FLOOR], [trap, FLOOR]], 1000, 'linear');
    t.firstElementChild.classList.remove('walk');
    this.raise(112, 1500);
    const bang = this.group('<path d="M0-26 7-9 25-12 13 2 23 17 5 12-3 28-9 11-27 12-15-1-25-16-8-11z" fill="#ffd23f"/><path d="M0-12V2M0 8v1" stroke="#141a3a" stroke-width="5" stroke-linecap="round"/>');
    bang.setAttribute('transform', 'translate(0 -100)');
    t.append(bang);
    await this.wait(650);
    if (this.pace) this.door.animate([{ transform: 'rotate(0)' }, { transform: 'translate(-34px,0) rotate(82deg)', offset: .2 }, { transform: 'translate(-34px,0) rotate(82deg)', offset: .8 }, { transform: 'rotate(0)' }], { duration: 900 * this.pace });
    bang.remove();
    // Falls behind the bars or the water, so move it into the pit's layer first.
    this.cell.append(t);
    if (this.prisoners.length >= this.capacity) this.cell.firstElementChild?.remove();
    const [x, y] = this.cellSpot(Math.min(this.prisoners.length, this.capacity - 1));
    await this.tween(t, [[trap, FLOOR], [trap, FLOOR - 26, -8], [trap, y, 200], [(trap + x) / 2, y - 34, 300], [x, y, 360]], 1050, 'ease-in');
    t.remove();
  }

  async clean({ upstream, threat }) {
    const from = this.hutX(upstream), stop = this.gx + 66, p = this.actor(parcelArt, from);
    await this.tween(p, [[from, FLOOR - 16, 0, .6], [stop, FLOOR]], 700);
    const t = this.actor(`<g class="body">${thief(threat)}</g>`, stop);
    await this.tween(t, [[stop, FLOOR - 10, 0, .2], [stop, FLOOR - 34]], 260, 'ease-out');
    await this.wait(450);
    if (this.pace) this.guard.animate([{ transform: 'rotate(0)' }, { transform: 'rotate(-9deg)' }, { transform: 'rotate(7deg)' }, { transform: 'rotate(0)' }], { duration: 520 * this.pace });
    await this.wait(180);
    // Thrown out of the system: up and away.
    await this.tween(t, [[stop, FLOOR - 34], [stop + (this.W - stop) * .5, 60, 380, .8], [this.W + 60, -70, 800, .45]], 900, 'ease-out');
    t.remove();
    await this.tween(p, [[stop, FLOOR], [this.gx, FLOOR - 205], [this.ax + 30, FLOOR - 8, 0, .8]], 700);
    p.remove();
  }
}

/** Small still picture of a world, with its pit and one thief in it, for the picker. */
export function preview(world, guard) {
  const w = WORLDS[world], W = 640;
  const wrap = w.wrap === 'bubble' ? '<circle cy="-38" r="45" fill="#7fe3dc" opacity=".3"/>' : '';
  return `<svg viewBox="0 98 ${W} 362" preserveAspectRatio="xMidYMid slice" aria-hidden="true"><rect width="${W}" height="${H}" fill="${w.sky}"/>${w.back(W)}${w.pit(24, W - 48)}<g transform="translate(170 ${w.rest})">${wrap}${thief('smuggler')}</g>${w.front(24, W - 48)}<g transform="translate(290 ${FLOOR})">${GUARDS[guard]()}</g></svg>`;
}
