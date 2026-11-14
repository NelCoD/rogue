import contextlib, hashlib, os, socket, ssl, subprocess, tempfile, threading, unittest
from pathlib import Path

class CertificateTests(unittest.TestCase):
    def test_missing_expired_and_recovery(self):
        with tempfile.TemporaryDirectory(prefix='lab-certs-test-') as temp:
            temp=Path(temp); root=temp/'secrets'; env={**os.environ,'LAB_SECRETS_DIR':str(root)}
            def validate(): return subprocess.run(['python3','lab/certs.py'],env=env,capture_output=True,text=True)
            def openssl(*args): subprocess.run(['openssl',*map(str,args)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            self.assertEqual(validate().returncode,0)
            key=root/'client/client.key'; original=hashlib.sha256(key.read_bytes()).digest()
            missing=root/'https/https.crt'; saved=missing.read_bytes(); missing.unlink()
            r=validate(); self.assertNotEqual(r.returncode,0); self.assertIn('неполон',r.stderr)
            self.assertEqual(hashlib.sha256(key.read_bytes()).digest(),original); missing.write_bytes(saved)
            # The fixture's server key is signed by its temporary CA with past validity dates.
            csr=temp/'test.csr'; openssl('req','-new','-key',root/'https/https.key','-out',csr,'-subj','/CN=localhost')
            (temp/'index.txt').touch(); (temp/'serial').write_text('1000\n'); (temp/'issued').mkdir()
            config=temp/'ca.cnf'; config.write_text(f'''[ca]
default_ca = local
[local]
database = {temp}/index.txt
new_certs_dir = {temp}/issued
certificate = {root}/ca/ca.crt
private_key = {root}/ca/ca.key
serial = {temp}/serial
default_md = sha256
policy = policy
[policy]
commonName = supplied
''')
            openssl('ca','-batch','-notext','-config',config,'-startdate','20200101000000Z','-enddate','20200102000000Z','-in',csr,'-out',missing)
            # Verify that a real TLS client rejects the expired signed certificate.
            server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); server.load_cert_chain(missing,root/'https/https.key')
            client=ssl.create_default_context(cafile=str(root/'ca/ca.crt')); client.check_hostname=False
            # Match the Python 3.12 container's default verification flags.
            client.verify_flags &= ~ssl.VERIFY_X509_STRICT
            a,b=socket.socketpair(); a.settimeout(3); b.settimeout(3)
            def serve():
                with contextlib.suppress(OSError,ssl.SSLError):
                    with server.wrap_socket(a,server_side=True): pass
            thread=threading.Thread(target=serve); thread.start()
            try:
                with self.assertRaises(ssl.SSLCertVerificationError) as error: client.wrap_socket(b,server_hostname='localhost')
                self.assertEqual(error.exception.verify_code,10)
            finally:
                a.close(); b.close(); thread.join(timeout=4)
            expired=missing.read_bytes(); r=validate(); self.assertNotEqual(r.returncode,0); self.assertIn('истёк',r.stderr)
            self.assertEqual(missing.read_bytes(),expired); self.assertEqual(hashlib.sha256(key.read_bytes()).digest(),original)
            missing.write_bytes(saved); self.assertEqual(validate().returncode,0)
            env['LAB_SECRETS_DIR']=str(temp/'replacement'); self.assertEqual(validate().returncode,0)

if __name__=='__main__': unittest.main()
