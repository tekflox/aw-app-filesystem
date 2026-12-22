'use strict';
// Relative base so the page works at the app subdomain root or under /api/apps/filesystem/.
const BASE = location.pathname.endsWith('/') ? location.pathname : location.pathname.replace(/[^/]*$/, '');
const $ = (id) => document.getElementById(id);
let STATE = { definitions: [], supported: false, reason: '' };
let polling = null;

function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') n.className = v; else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) n.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) n.append(c instanceof Node ? c : document.createTextNode(String(c ?? '')));
  return n;
}
async function api(method, path, body) {
  const r = await fetch(BASE + path, { method, credentials: 'include',
    headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
  let data = {}; try { data = await r.json(); } catch (e) { /* non-JSON */ }
  if (!r.ok) { const e = new Error(data.message || ('HTTP ' + r.status)); e.info = data; throw e; }
  return data;
}
function errBox(info) {
  if (!info) return '';
  return el('div', { class: 'err' }, info.message || 'Failed', info.hint ? el('div', { class: 'hint' }, info.hint) : '');
}

async function load() {
  try { STATE = await api('GET', 'api/state'); } catch (e) { STATE = { definitions: [], supported: false, reason: e.message }; }
  render();
  const busy = STATE.definitions.some((d) => d.state === 'connecting' || d.state === 'unmounting');
  if (busy && !polling) polling = setInterval(load, 2000); else if (!busy && polling) { clearInterval(polling); polling = null; }
}

function render() {
  const b = $('banner'); b.replaceChildren();
  if (!STATE.supported) b.append(el('div', { class: 'banner' }, el('b', {}, 'Unsupported: '), STATE.reason || 'unknown',
    el('div', { class: 'hint' }, 'Definitions can be edited and tested, not mounted. The operator applies the host `fuse` grant (aw-remote-host bootstrap-workspace --host-power=fuse) in a safe window.')));
  if (STATE.vault === false) b.append(el('div', { class: 'banner' }, 'No vault key: the workspace has not issued this app a vault key, so nothing can be tested or mounted.'));
  const list = $('list'); list.replaceChildren();
  if (!STATE.definitions.length) list.append(el('div', { class: 'hint' }, 'No remote folders yet.'));
  for (const d of STATE.definitions) list.append(card(d));
}

function target(d) {
  if (d.protocol === 's3') return (d.endpoint || 'AWS S3') + ' / ' + d.remote_root;
  return d.username + '@' + d.host + ':' + d.port + (d.remote_root ? ' ' + d.remote_root : '');
}
function card(d) {
  const mounted = d.state === 'mounted', busy = d.state === 'connecting' || d.state === 'unmounting';
  const note = d.state === 'connecting' ? (d.awaiting_approval ? 'Waiting for your approval of the vault secret on Telegram.' : d.step || 'Working...') : '';
  return el('div', { class: 'card' },
    el('div', { class: 'row' }, el('b', {}, d.name), el('span', { class: 'pill ' + d.state }, d.state), el('span', { class: 'pill' }, d.protocol.toUpperCase()),
      el('span', { class: 'grow hint' }, target(d))),
    mounted ? el('div', {}, 'Read-only at ', el('code', {}, d.mount_path)) : '',
    note ? el('div', { class: 'hint' }, note) : '', errBox(d.error),
    el('div', { class: 'row', style: 'margin-top:8px' },
      el('button', { disabled: busy || mounted, onclick: () => runJob(d, 'test') }, 'Test'),
      mounted ? el('button', { disabled: busy, onclick: () => unmount(d) }, 'Unmount')
        : el('button', { class: 'primary', disabled: busy || !STATE.supported, onclick: () => beginMount(d) }, 'Mount read-only'),
      el('button', { disabled: busy || mounted || d.entry_present, onclick: () => editor(d) }, 'Edit'),
      el('button', { class: 'danger', disabled: busy, onclick: () => remove(d) }, 'Remove')));
}

function show(sheet) { const o = $('overlay'); o.replaceChildren(); if (sheet) o.append(el('div', { class: 'overlay' }, el('div', { class: 'sheet' }, sheet))); }
const close = () => show(null);

async function pollJob(id, onStep) {
  for (;;) {
    const j = await api('GET', 'api/jobs/' + id);
    if (onStep) onStep(j);
    if (j.status !== 'running') return j;
    await new Promise((r) => setTimeout(r, 1500));
  }
}
async function runJob(d, kind, body) {
  const out = el('div', {}); const sheet = [el('h3', {}, (kind === 'test' ? 'Testing ' : 'Mounting ') + d.name), out, el('div', { class: 'row' }, el('button', { id: 'jclose', onclick: () => { close(); load(); } }, 'Close'))];
  show(sheet);
  try {
    const j0 = await api('POST', 'api/definitions/' + d.name + '/' + kind, body);
    const j = await pollJob(j0.id, (j) => out.replaceChildren(el('div', {}, j.step || '...'),
      j.request_id ? el('div', { class: 'hint' }, 'Approval request ' + j.request_id + ' is live; it is resumed, not re-asked, if you close this.') : ''));
    out.replaceChildren();
    if (j.status === 'done') {
      out.append(el('div', {}, kind === 'test' ? 'Connected. Listing of the remote root:' : 'Mounted read-only at ' + (j.result && j.result.mountpoint)));
      if (kind === 'test') out.append(el('ul', {}, (j.result.entries.length ? j.result.entries : ['(empty)']).map((e) => el('li', {}, e))));
    } else out.append(errBox(j.error));
  } catch (e) { out.replaceChildren(errBox(e.info || { message: e.message })); }
  load();
}

async function audience() {
  try {
    const r = await fetch('/api/apps/-/remote-folders/audience', { credentials: 'include' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return await r.json();
  } catch (e) { return { error: e.message }; }
}
async function beginMount(d) {
  const a = await audience();
  if (a.error || !a.apps) return show([el('h3', {}, 'Cannot show who would see this folder'),
    el('div', { class: 'err' }, 'The subscriber list could not be loaded (' + (a.error || 'unexpected answer') + '). Mounting is blocked until the disclosure can be shown.'),
    el('div', { class: 'row' }, el('button', { onclick: close }, 'Close'))]);
  const apps = a.apps.filter((x) => x.active).map((x) => x.app);
  const inactive = a.apps.filter((x) => !x.active);
  const ack = el('input', { type: 'checkbox', id: 'aud' }); const go = el('button', { class: 'primary', disabled: true, onclick: () => { close(); runJob(d, 'mount', { confirm_audience: true, audience: { apps, agents: true } }); } }, 'Share and mount');
  ack.addEventListener('change', () => { go.disabled = !ack.checked; });
  show([el('h3', {}, 'Share ' + d.name + ' read-only?'),
    el('div', {}, 'Once mounted, this folder is readable at ', el('code', {}, '/workspace-remote/' + d.name), ' by ', el('b', {}, 'all of the following'), '. There is no per-consumer selection.'),
    el('ul', {}, apps.length ? apps.map((x) => el('li', {}, 'App: ' + x)) : el('li', { class: 'hint' }, 'No subscribing apps are active'),
      el('li', {}, 'Every agent with workspace access (including agents started later)')),
    inactive.length ? el('div', { class: 'hint' }, 'Declared but not active: ' + inactive.map((x) => x.app + ' (' + x.reason + ')').join(', ')) : '',
    el('div', { class: 'warn' }, 'They can read every file the credential can read. Mounting is read-only; nothing is written back.'),
    el('label', { class: 'check' }, ack, 'I understand and want to share this folder with all of the above.'),
    el('div', { class: 'row' }, go, el('button', { onclick: close }, 'Cancel'))]);
}
async function unmount(d) { try { await api('POST', 'api/definitions/' + d.name + '/unmount'); } catch (e) { show([errBox(e.info), el('button', { onclick: close }, 'Close')]); } load(); }
function remove(d) {
  show([el('h3', {}, 'Remove ' + d.name + '?'), el('div', {}, 'Unmounts it if mounted and deletes this definition. The vault secret and the remote data are not touched.'),
    el('div', { class: 'row' }, el('button', { class: 'danger', onclick: async () => { try { await api('DELETE', 'api/definitions/' + d.name); close(); } catch (e) { show([errBox(e.info), el('button', { onclick: close }, 'Close')]); } load(); } }, 'Remove'), el('button', { onclick: close }, 'Cancel'))]);
}

const FIELDS = {
  sftp: ['host', 'port', 'username', 'auth', 'remote_root', 'secret'], ftp: ['host', 'port', 'username', 'tls', 'remote_root', 'secret'],
  s3: ['endpoint', 'region', 'remote_root', 'secret'], smb: ['host', 'port', 'username', 'domain', 'remote_root', 'secret'],
};
const LABELS = { host: 'Host', port: 'Port', username: 'User', auth: 'Authentication', tls: 'Encryption', remote_root: 'Remote root', secret: 'Vault secret name', endpoint: 'Endpoint (blank = AWS)', region: 'Region', domain: 'Domain (optional)' };
const HELP = {
  remote_root: { sftp: 'Directory on the server, e.g. /srv/data', ftp: 'Directory on the server, e.g. /pub', s3: 'bucket or bucket/prefix', smb: 'share or share/subfolder' },
  secret: { sftp: 'Vault secret holding the password, or a PEM private key (unencrypted).', ftp: 'Vault secret holding the password.', s3: 'Vault secret holding JSON {"access_key_id": "...", "secret_access_key": "..."}.', smb: 'Vault secret holding the password.' },
};
function editor(d0) {
  const d = d0 || { protocol: 'sftp', auth: 'password', tls: 'explicit' }; const editing = !!d0;
  const form = el('div', {}); const state = { host_key: d.host_key || null };
  const inp = {};
  const mk = (f, proto) => {
    let i;
    if (f === 'auth') i = el('select', {}, ['password', 'key'].map((o) => el('option', { value: o, selected: d.auth === o }, o === 'key' ? 'SSH private key' : 'Password')));
    else if (f === 'tls') i = el('select', {}, [['explicit', 'FTPS explicit (default)'], ['implicit', 'FTPS implicit'], ['none', 'None (plain FTP, cleartext)']].map(([v, t]) => el('option', { value: v, selected: d.tls === v }, t)));
    else i = el('input', { value: d[f] ?? '', placeholder: f === 'port' ? 'default' : '' });
    inp[f] = i; const help = (HELP[f] || {})[proto];
    return [el('label', {}, LABELS[f] || f), i, help ? el('div', { class: 'hint' }, help) : ''];
  };
  const extra = el('div', {}); let proto = d.protocol;
  const protoSel = el('select', { disabled: editing }, ['sftp', 'ftp', 's3', 'smb'].map((p) => el('option', { value: p, selected: p === d.protocol }, { sftp: 'SFTP (SSH)', ftp: 'FTP / FTPS', s3: 'S3 / S3-compatible', smb: 'SMB 2/3 (Windows share)' }[p])));
  const name = el('input', { value: d.name || '', disabled: editing, placeholder: 'a-z 0-9 - _' });
  const flags = {};
  const err = el('div', {});
  function build() {
    proto = protoSel.value; extra.replaceChildren(); for (const k of Object.keys(inp)) delete inp[k];
    for (const f of FIELDS[proto]) extra.append(...mk(f, proto));
    if (proto === 'sftp') {
      const fp = el('div', { class: 'hint' }, state.host_key ? 'Pinned: ' + state.host_key.type + ' ' + state.host_key.fingerprint : 'No host key pinned yet.');
      const fetchBtn = el('button', { onclick: async () => { try { const h = await api('POST', 'api/sftp/hostkey', { host: inp.host.value.trim(), port: Number(inp.port.value) || 22 }); state.host_key = h; fp.replaceChildren('Server offers ' + h.type + ' ' + h.fingerprint + '. Saving pins this key; a different key later refuses to mount.'); err.replaceChildren(); } catch (e) { err.replaceChildren(errBox(e.info || { message: e.message })); } } }, 'Fetch host key');
      extra.append(el('label', {}, 'SSH host key'), fp, fetchBtn);
    }
    if (proto === 'ftp') {
      flags.cleartext = el('input', { type: 'checkbox', checked: !!d.cleartext_ack });
      const w = el('div', { class: 'warn' }, 'Plain FTP sends the password and every file in cleartext.', el('label', { class: 'check' }, flags.cleartext, 'I understand and accept a cleartext connection.'));
      const sync = () => { w.style.display = inp.tls.value === 'none' ? '' : 'none'; }; inp.tls.addEventListener('change', sync); sync(); extra.append(w);
    }
    if (proto === 's3') {
      flags.cleartext = el('input', { type: 'checkbox', checked: !!d.cleartext_ack });
      const w = el('div', { class: 'warn' }, 'A plain http:// endpoint sends the keys and every file in cleartext.', el('label', { class: 'check' }, flags.cleartext, 'I understand and accept a cleartext connection.'));
      const sync = () => { w.style.display = /^http:/i.test(inp.endpoint.value.trim()) ? '' : 'none'; }; inp.endpoint.addEventListener('input', sync); sync(); extra.append(w);
    }
    if (proto === 'smb') {
      flags.smb = el('input', { type: 'checkbox', checked: !!d.smb_identity_ack });
      extra.append(el('div', { class: 'warn' }, el('b', {}, 'Server identity is not verified. '), 'Password SMB cannot prove who the server is, so the password (including when you press Test) could be sent to an impostor on the network.',
        el('label', { class: 'check' }, flags.smb, 'I understand that the SMB server identity is not verified.')));
    }
    extra.append(el('label', {}, 'Custom CA certificate (optional, PEM)'), (inp.ca_pem = el('textarea', { rows: 3, placeholder: '-----BEGIN CERTIFICATE-----' }, d.ca_pem || '')));
  }
  protoSel.addEventListener('change', build); build();
  const save = el('button', { class: 'primary', onclick: async () => {
    const body = { name: name.value.trim(), protocol: proto, host_key: state.host_key };
    for (const [k, i] of Object.entries(inp)) body[k] = i.value;
    if (flags.cleartext) body.cleartext_ack = flags.cleartext.checked; if (flags.smb) body.smb_identity_ack = flags.smb.checked;
    try { await api(editing ? 'PUT' : 'POST', 'api/definitions' + (editing ? '/' + d.name : ''), body); close(); load(); } catch (e) { err.replaceChildren(errBox(e.info || { message: e.message })); }
  } }, 'Save');
  show([el('h3', {}, editing ? 'Edit ' + d.name : 'Add remote folder'), el('label', {}, 'Name'), name, el('label', {}, 'Protocol'), protoSel, extra,
    el('div', { class: 'hint' }, 'Credentials are never entered here. They stay in the workspace vault and each test or mount asks for an approval.'), err, el('div', { class: 'row', style: 'margin-top:10px' }, save, el('button', { onclick: close }, 'Cancel'))]);
}
$('add').addEventListener('click', () => editor(null));
$('refresh').addEventListener('click', load);
load();
