// Behaviour check for S2-F13 in a simulated browser (jsdom).
const {JSDOM} = require('jsdom');
const fs = require('fs');
const html = fs.readFileSync(process.argv[2], 'utf8').replace(/<script src=[^>]*><\/script>/g, '');
let active = 'e1';
const history = {e1: [{role:'user',content:'earlier question'},{role:'assistant',content:'earlier answer'}], e2: []};
function fakeFetch(url, opts={}) {
  const u = String(url); let body;
  if (u.endsWith('/engagements')) body = [{id:'e1',client_name:'A',name:'One',status:'active'},{id:'e2',client_name:'B',name:'Two',status:'active'}];
  else if (u.includes('/engagements/active/local')) body = {id: active};
  else if (u.includes('/chat/history/')) body = {turns: history[decodeURIComponent(u.split('/').pop())] || []};
  else if (u.includes('/api/command')) {
    const t = JSON.parse(opts.body).text;
    if (t.startsWith('/use')) { active = 'e2'; body = {text: 'Switched to **B — Two**.'}; }
    else body = {text: '## SMS triage: High risk: likely smishing'};
  } else body = {};
  return Promise.resolve({ok:true, status:200, json:()=>Promise.resolve(body), text:()=>Promise.resolve(JSON.stringify(body))});
}
const dom = new JSDOM(html, {runScripts:'dangerously', url:'http://127.0.0.1:8757/ui/', beforeParse(w){ w.fetch = fakeFetch; w.EventSource = function(){}; }});
const w = dom.window;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const text = () => w.document.getElementById('chat-inner').textContent;
(async () => {
  await sleep(500);
  const send = w.eval('send');
  w.document.getElementById('input').value = '/triage Royal Mail: pay £1.45 at royalmail-redeliver.info';
  await send(); await sleep(200);
  const t1 = text();
  console.log('triage reply kept:', t1.includes('SMS triage'), '| earlier history kept:', t1.includes('earlier answer'));
  w.document.getElementById('input').value = '/use e2';
  await send(); await sleep(200);
  const t2 = text();
  console.log('after /use: reply shown:', t2.includes('Switched to'), '| old engagement chat cleared:', !t2.includes('earlier answer'));
  process.exit(0);
})().catch(e => { console.error('ERR', e); process.exit(1); });
