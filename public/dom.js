// A very small virtual DOM. Text always goes in as text, never as markup,
// because names on screen come from other devices and cannot be trusted.
const SVG = 'http://www.w3.org/2000/svg';

export function h(tag, props, ...kids) {
  return { tag, props: props ?? {}, kids: kids.flat(9).filter((k) => k != null && k !== false && k !== true).map((k) => (typeof k === 'object' ? k : { text: String(k) })) };
}

function set(el, k, v, old) {
  if (k === 'key' || k === 'ref') return;
  if (k.startsWith('on')) { const t = k.slice(2).toLowerCase(); if (old) el.removeEventListener(t, old); if (v) el.addEventListener(t, v); }
  else if (k === 'style' && typeof v === 'object') { for (const p in old && typeof old === 'object' ? old : {}) if (!(p in v)) el.style.removeProperty(p); for (const p in v) el.style.setProperty(p, v[p]); }
  else if (k === 'value' || k === 'checked' || k === 'scrollTop') { if (v !== undefined && el[k] !== v) el[k] = v; }
  else if (v == null || v === false) el.removeAttribute(k);
  else el.setAttribute(k, v === true ? '' : v);
}

function mount(v, svg) {
  if ('text' in v) return (v.el = document.createTextNode(v.text));
  svg ||= v.tag === 'svg';
  const el = (v.el = svg ? document.createElementNS(SVG, v.tag) : document.createElement(v.tag));
  for (const k of v.kids) el.append(mount(k, svg));
  for (const k in v.props) set(el, k, v.props[k]);
  v.props.ref?.(el);
  return el;
}

const same = (a, b) => a && a.tag === b.tag && a.props?.key === b.props?.key;

function patch(old, v) {
  const el = (v.el = old.el);
  if ('text' in v) { if (old.text !== v.text) el.data = v.text; return; }
  for (const k in old.props) if (!(k in v.props)) set(el, k, null, old.props[k]);
  for (const k in v.props) if (v.props[k] !== old.props[k] || k === 'value' || k === 'checked') set(el, k, v.props[k], old.props[k]);
  const svg = el.namespaceURI === SVG, byKey = new Map(), loose = [];
  for (const k of old.kids) k.props?.key !== undefined ? byKey.set(k.props.key, k) : loose.push(k);
  let li = 0, at = el.firstChild;
  for (const k of v.kids) {
    const key = k.props?.key;
    let o = key !== undefined ? byKey.get(key) : loose[li];
    if (same(o, k) || (o && 'text' in o && 'text' in k)) { key !== undefined ? byKey.delete(key) : li++; patch(o, k); }
    else { if (key === undefined && o) { li++; if (at === o.el) at = at.nextSibling; o.el.remove(); } mount(k, svg); }
    if (k.el === at) at = at.nextSibling; else el.insertBefore(k.el, at);
  }
  for (const o of byKey.values()) o.el.remove();
  for (; li < loose.length; li++) loose[li].el.remove();
}

export function render(root, v) {
  if (root._v && same(root._v, v)) patch(root._v, v); else root.replaceChildren(mount(v));
  root._v = v;
}
