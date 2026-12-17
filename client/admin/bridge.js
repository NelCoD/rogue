// Runs in the bundled document only. The native host owns the SSH session.
const host = window.chrome.webview;
const pending = new Map();
let sequence = 0;
function send(op, value) {
  return new Promise((resolve, reject) => {
    const id = ++sequence;
    pending.set(id, {resolve,reject});
    host.postMessage({id,op,value});
  });
}
host.addEventListener('message', e => {
  const {id, value, error} = e.data;
  const entry = pending.get(id);
  if (!entry) return;
  pending.delete(id);
  if (error) entry.reject(Error(error));
  else entry.resolve(value);
});
$('login').hidden = true;
$('auth').onsubmit = null;
request = async q => {
  const v = await send('manage',q);
  if (v.error) throw Error(v.error);
  return v;
};
$('leave').onclick = () => host.postMessage({op:'exit'});
function shareNotice(message = '') {
  $('shareNotice').textContent = message;
  $('shareNotice').hidden = !message;
}
$('copy').onclick = async () => {
  shareNotice();
  try { await send('copy',null); $('copy').textContent='Скопировано'; }
  catch (err) {
    $('copy').textContent='Повторить копирование';
    $('link').select();
    shareNotice(err.message);
  }
};
$('download').onclick = async e => {
  e.preventDefault();
  shareNotice();
  try { await send('save',null); }
  catch (err) { shareNotice(err.message); }
};
$('share').addEventListener('close', () => {
  shareNotice();
  host.postMessage({op:'clear'});
});
document.querySelector('header strong').textContent='betty admin';
$('notice').textContent = 'Загружаем пользователей…';
act({Op:'list'});
