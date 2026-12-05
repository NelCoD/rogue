// Isolated Node.js HTTPS control with verified keep-alive reuse.
const https = require('https');
const fs = require('fs');
const readline = require('readline');

async function main() {
  const [phase, prefix, load, specJson] = process.argv.slice(2);
  const spec = JSON.parse(specJson);
  const small = Buffer.from('Local control resource.\n');
  const big = Buffer.from('Local control resource.\n'.repeat(1024 * 32));
  const expected = spec.path === '/large' ? big : small;
  const agent = new https.Agent({keepAlive: true, maxSockets: 1, ca: fs.readFileSync('/work/ca.crt'),
    servername: 'localhost', rejectUnauthorized: true, ALPNProtocols: ['http/1.1']});
  const input = readline.createInterface({input: process.stdin, crlfDelay: Infinity});
  const lines = input[Symbol.asyncIterator]();
  const command = async word => { const next = await lines.next(); if (next.done || next.value !== word) throw new Error('missing ' + word + ' signal'); };
  let socket = null, reused = false, negotiated = null;
  const get = (path, body) => new Promise((resolve, reject) => {
    const request = https.request({host: prefix + '.141.3', port: 1081, path, method: 'GET',
      servername: 'localhost', agent}, response => {
      const chunks = []; let length = 0;
      response.on('data', chunk => { length += chunk.length; if (length > 800000) request.destroy(new Error('body too large')); else chunks.push(chunk); });
      response.on('end', () => {
        if (response.statusCode !== 200 || !Buffer.concat(chunks).equals(body)) return reject(new Error('response mismatch'));
        resolve(body.length);
      });
      response.on('error', reject);
    });
    request.on('socket', current => {
      if (socket !== null) reused = current === socket && request.reusedSocket === true;
      socket = current;
      const inspect = () => { negotiated = {tls: current.getProtocol(), alpn: current.alpnProtocol || null}; };
      if (current.connecting) current.once('secureConnect', inspect); else inspect();
    });
    request.setTimeout(8000, () => request.destroy(new Error('request timeout')));
    request.on('error', reject); request.end();
  });
  try {
    let start = process.hrtime.bigint();
    if (phase === 'warm') {
      await get('/short', small);
      console.log(JSON.stringify({event:'prewarm_ready'}));
      await command('begin');
      start = process.hrtime.bigint();
    }
    let bytes = 0, same = phase === 'warm';
    for (let i = 0; i < spec.requests; i++) {
      if (i && spec.pause_seconds) await new Promise(resolve => setTimeout(resolve, spec.pause_seconds * 1000));
      bytes += await get(spec.path, expected);
      if (phase === 'warm') same = same && reused;
    }
    const end = process.hrtime.bigint();
    if (!negotiated || negotiated.alpn !== 'http/1.1') throw new Error('unexpected ALPN');
    console.log(JSON.stringify({event:'workload_complete',outcome:'success',group:'node_https1',phase,load,verified_bytes:bytes,
      start_ns:start.toString(),end_ns:end.toString(),prewarm_verified:phase==='warm',
      connection_reused:phase==='warm' && same,negotiated,
      runtime:{node:process.version,openssl:process.versions.openssl}}));
    await command('release');
  } finally { input.close(); agent.destroy(); }
}
main().catch(error => { console.error(error.stack || String(error)); process.exitCode = 1; });
