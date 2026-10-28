const API = '';

export async function apiFetch(path, {method = 'GET', body} = {}) {
  const opts = {method};
  if (body) {
    opts.headers = {'Content-Type': 'application/json'};
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(`${API}${path}`, opts);
  } catch (err) {
    throw new Error(`NETWORK_ERROR: ${err.message}`);
  }
  if (!res.ok) {
    let detail = '';
    try { const d = await res.json(); detail = d.error || ''; } catch {}
    throw new Error(`HTTP ${res.status}${detail ? ': ' + detail : ''}`);
  }
  const text = await res.text();
  return text ? JSON.parse(text) : null;
}

export async function postCommand(type, payload, onTerminal) {
  const res = await apiFetch('/api/commands', {method: 'POST', body: {type, payload}});
  const cmdId = res.id;
  await pollCommand(cmdId, onTerminal);
  return cmdId;
}

async function pollCommand(cmdId, onTerminal) {
  try {
    const cmd = await apiFetch(`/api/commands/${cmdId}`);
    if (cmd.status === 'pending' || cmd.status === 'running') {
      setTimeout(() => pollCommand(cmdId, onTerminal), 1000);
      return;
    }
    showCommandResult(cmd);
    if (onTerminal) onTerminal(cmd);
  } catch (err) {
    toast('danger', 'Command check failed', err.message);
    if (onTerminal) onTerminal(null);
  }
}

function showCommandResult(cmd) {
  const ok = cmd && cmd.status === 'done';
  const msg = cmd && cmd.result_message ? cmd.result_message : 'No result returned';
  toast(ok ? 'success' : 'danger',
    `Command #${cmd.id} ${cmd.status || 'failed'}`,
    msg,
    ok ? 7000 : 12000);
  setTimeout(pollOnce, 1000);
}
