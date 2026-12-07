"""Attach an unprivileged Chromium and a closed DNS/STUN origin to the private fixture."""
import base64
from copy import deepcopy
import hashlib
import json
import subprocess
import time

from browser_probe import V6_CLIENT, V6_ROUTER
from run import cmd
from workload import LEFT, RESOURCE, UDP

SCRIPT = '/work/tun_compare/browser_probe.py'


def pin(path):
    public = subprocess.check_output(['openssl','x509','-in',str(path),'-noout','-pubkey'],timeout=10)
    der = subprocess.check_output(['openssl','pkey','-pubin','-outform','DER'],input=public,timeout=10)
    return base64.b64encode(hashlib.sha256(der).digest()).decode()


def attach(doc, mode, images, root, deploy):
    control = mode in ('direct','nat')
    nodes = doc['services']
    front = doc['networks']['front']
    front['enable_ipv6'] = True
    front['ipam']['config'].append({'subnet':'fd42:246:1::/64'})
    for role, address in (('client',V6_CLIENT),('router',V6_ROUTER)):
        nodes[role]['networks']['front']['ipv6_address'] = address
    for role, ns, args in (('checks','resource' if mode!='direct' else 'router',['serve',mode]),
                           ('canary','router',['ipv6','router'])):
        service = deepcopy(nodes['router'])
        del service['networks'], service['sysctls']
        service.update(network_mode='service:'+ns, command=[SCRIPT,*args],cap_add=[])
        if role=='checks':
            service['cap_add'] = ['NET_BIND_SERVICE']
        nodes[role] = service
    if mode=='vless_tls':
        # The shared Xray fixture restricts UDP to port 12000. Allow only our
        # lab DNS at the same /32, in both routing and the outbound ACL.
        path = root/'exit.json'
        server = json.loads(path.read_bytes())
        for rules in (server['routing']['rules'],server['outbounds'][1]['settings']['finalRules']):
            rule, = [r for r in rules if r.get('network')=='udp' and r.get('port')==str(UDP)]
            if rule['ip']!=[RESOURCE+'/32']:
                raise ValueError('unexpected Xray destination')
            rule['port'] = '53,'+str(UDP)
        path.write_text(json.dumps(server))
    resolv = root/'resolv.conf'
    resolv.write_bytes(('nameserver '+(LEFT if control else RESOURCE)+'\noptions timeout:2 attempts:2\n').encode())
    nodes['browser'] = dict(image=images['browser'],pull_policy='never',network_mode='service:client',
        entrypoint=['/usr/bin/chromium'],read_only=True,user='65534:65534',cap_drop=['ALL'],
        security_opt=['no-new-privileges:true'],pids_limit=180,mem_limit='768m',
        volumes=[str(resolv)+':/etc/resolv.conf:ro'],tmpfs=['/tmp:rw,nosuid,nodev,size=160m,mode=1777'],
        environment={'HOME':'/tmp','TZ':'Europe/Moscow'},
        command=['--headless','--no-sandbox','--disable-gpu','--no-first-run','--no-default-browser-check',
            '--disable-background-networking','--disable-component-update','--disable-sync','--no-proxy-server',
            '--disable-dev-shm-usage','--user-data-dir=/tmp/blank','--disable-features=DnsOverHttps',
            '--ignore-certificate-errors-spki-list='+pin(deploy/'runtime/server.crt'),
            'https://rogue-site.test:'+('4433' if control else '11000')+'/'])


def measure(mode,up,execute,logs,ids,events):
    up('checks','canary')
    for _ in range(25):
        if 'dns and stun ready' in logs('checks') and 'ipv6 ready' in logs('canary'):
            break
        time.sleep(.15)
    else:
        raise ValueError('fixtures missing')
    def test_v6():
        return json.loads(execute('client','python3',SCRIPT,'ipv6','client',user=True))
    ipv6 = test_v6()
    up('browser')
    deadline = time.monotonic()+28
    while time.monotonic()<deadline:
        results = [x for x in events() if x['kind']=='browser']
        if results:
            break
        time.sleep(.4)
    if len(results)!=1:
        raise ValueError('no unique browser response: '+logs('checks')[-450:]+' '+logs('browser')[-400:])
    checks = [json.loads(line) for line in logs('checks').splitlines() if line.startswith('{')]
    version = execute('browser','/usr/bin/chromium','--version')
    cmd(['docker','stop','-t','1',ids['browser']])
    # Verify that the canary notices a block and recovers. This rule only
    # affects a single lab ULA and port in the disposable client namespace.
    execute('client','nft','add','table','ip6','canary')
    try:
        execute('client','nft','add','chain','ip6','canary','input',
                '{ type filter hook input priority filter; policy accept; }')
        execute('client','nft','add','rule','ip6','canary','input','ip6','saddr',V6_ROUTER,
                'udp','sport','12222','drop')
        blocked = test_v6()
    finally:
        execute('client','nft','delete','table','ip6','canary')
    return dict(version=version,canary=ipv6,filtered=blocked,restored=test_v6(),checks=checks,**results[0])
