"""Create a new isolated lab PKI, or validate an existing one without overwriting it."""
import os, shutil, ssl, subprocess, tempfile
from pathlib import Path

root=Path(os.environ.get('LAB_SECRETS_DIR','secrets'))
files=['ca/ca.key','ca/ca.crt']+[f'{d}/{n}.{ext}' for n,d in [('client','client'),('server','server'),('https','https')] for ext in ('key','crt')]+[f'{d}/ca.crt' for d in ('client','server','https')]
def run(*args):
    return subprocess.run(['openssl',*map(str,args)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0

def validate(path):
    if any(not (path/f).is_file() for f in files): raise ValueError('набор сертификатов неполон')
    try: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(path/'ca/ca.crt',path/'ca/ca.key')
    except (ssl.SSLError,OSError): raise ValueError('сертификат CA не соответствует ключу')
    for name,directory,purpose in [('server','server','sslserver'),('https','https','sslserver'),('client','client','sslclient')]:
        cert=path/directory/(name+'.crt'); key=path/directory/(name+'.key')
        if not run('x509','-in',cert,'-checkend','0','-noout') or not run('verify','-purpose',purpose,'-CAfile',path/'ca/ca.crt',cert): raise ValueError('сертификат истёк или не прошёл проверку CA/назначения')
        if name!='client' and not run('verify','-verify_hostname','localhost','-CAfile',path/'ca/ca.crt',cert): raise ValueError('сертификат не подходит для localhost')
        if (path/directory/'ca.crt').read_bytes()!=(path/'ca/ca.crt').read_bytes(): raise ValueError('копия CA не совпадает')
        try: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(cert,key)
        except (ssl.SSLError,OSError): raise ValueError('сертификат не соответствует ключу')
    if not run('x509','-in',path/'ca/ca.crt','-checkend','0','-noout'): raise ValueError('сертификат CA истёк')

def create(path):
    for d in ('ca','client','server','https'): (path/d).mkdir(mode=0o700)
    def required(*args):
        if not run(*args): raise ValueError('OpenSSL не смог создать сертификаты')
    required('req','-x509','-newkey','rsa:3072','-nodes','-keyout',path/'ca/ca.key','-out',path/'ca/ca.crt','-days','7','-subj','/CN=Local lab CA')
    for name,directory,usage in [('server','server','serverAuth'),('https','https','serverAuth'),('client','client','clientAuth')]:
        key=path/directory/(name+'.key'); crt=path/directory/(name+'.crt'); csr=path/directory/(name+'.csr'); ext=path/directory/(name+'.ext')
        ext.write_text('extendedKeyUsage='+usage+'\n'+('subjectAltName=DNS:localhost\n' if name!='client' else ''))
        required('req','-new','-newkey','rsa:2048','-nodes','-keyout',key,'-out',csr,'-subj','/CN='+('localhost' if name!='client' else 'lab-client'))
        required('x509','-req','-in',csr,'-CA',path/'ca/ca.crt','-CAkey',path/'ca/ca.key','-CAcreateserial','-out',crt,'-days','7','-extfile',ext)
        shutil.copyfile(path/'ca/ca.crt',path/directory/'ca.crt'); csr.unlink(); ext.unlink(); os.chmod(key,0o600)
    validate(path)

os.umask(0o077)
try:
    if root.exists(): validate(root)
    else:
        root.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='.lab-certs-',dir=root.parent) as tmp:
            staging=Path(tmp)/'secrets'; staging.mkdir(mode=0o700); create(staging); staging.rename(root)
    print('Тестовые сертификаты проверены.')
except (OSError,ValueError) as e:
    raise SystemExit(f'Ошибка тестовых сертификатов: {e}. Существующий набор не изменён; см. README для восстановления.')
