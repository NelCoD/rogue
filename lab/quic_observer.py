"""Bounded passive QUIC Initial observer for isolated laboratory datagrams.

Only v1/v2 client Initial packets and one packet's CRYPTO stream are examined.
This is not an endpoint, a complete QUIC parser, a TSPU replica or a VPN detector.
"""
import ctypes
import ctypes.util
import hashlib
import hmac

MAX_DATAGRAM = 65535
MAX_CRYPTO = 65536
MAX_FRAMES = 256
MAX_ACK_RANGES = 128
VERSIONS = {
    0x00000001: ('v1', bytes.fromhex('38762cf7f55934b34d179ae6a4c80cadccbb7f0a'), 'quic', 0),
    0x6b3343cf: ('v2', bytes.fromhex('0dede3def700a6db819381be6e269dcbf9bd2ed9'), 'quicv2', 1),
}


class ParseError(ValueError): pass
class CryptoUnavailable(RuntimeError): pass
class AuthenticationError(ValueError): pass
class UnsupportedFrame(ValueError): pass


def _hkdf_expand(secret, info, length):
    result=b''; block=b''
    for index in range(1, (length+31)//32+1):
        block=hmac.new(secret,block+info+bytes([index]),hashlib.sha256).digest()
        result+=block
    return result[:length]


def _expand_label(secret, label, length):
    label=b'tls13 '+label.encode('ascii')
    info=length.to_bytes(2,'big')+bytes([len(label)])+label+b'\x00'
    return _hkdf_expand(secret,info,length)


def initial_keys(dcid, version):
    _,salt,prefix,_=VERSIONS[version]
    initial=hmac.new(salt,dcid,hashlib.sha256).digest()
    client=_expand_label(initial,'client in',32)
    return (_expand_label(client,prefix+' key',16),
            _expand_label(client,prefix+' iv',12),
            _expand_label(client,prefix+' hp',16))


class NativeCrypto:
    """Use OpenSSL EVP, not a Python implementation of AES/GCM."""
    def __init__(self):
        candidates=[ctypes.util.find_library('crypto'),'libcrypto.so.3','libcrypto.so.1.1','libcrypto.dylib']
        lib=None
        for name in candidates:
            if name:
                try: lib=ctypes.CDLL(name); break
                except OSError: pass
        if lib is None: raise CryptoUnavailable('OpenSSL libcrypto unavailable')
        try:
            def bind(name,restype,*argtypes):
                fn=getattr(lib,name); fn.restype=restype; fn.argtypes=list(argtypes); return fn
            vp=ctypes.c_void_p; ip=ctypes.POINTER(ctypes.c_int); ci=ctypes.c_int
            self.new=bind('EVP_CIPHER_CTX_new',vp)
            self.free=bind('EVP_CIPHER_CTX_free',None,vp)
            self.ecb=bind('EVP_aes_128_ecb',vp)
            self.gcm=bind('EVP_aes_128_gcm',vp)
            self.enc_init=bind('EVP_EncryptInit_ex',ci,vp,vp,vp,vp,vp)
            self.enc_update=bind('EVP_EncryptUpdate',ci,vp,vp,ip,vp,ci)
            self.enc_final=bind('EVP_EncryptFinal_ex',ci,vp,vp,ip)
            self.dec_init=bind('EVP_DecryptInit_ex',ci,vp,vp,vp,vp,vp)
            self.dec_update=bind('EVP_DecryptUpdate',ci,vp,vp,ip,vp,ci)
            self.dec_final=bind('EVP_DecryptFinal_ex',ci,vp,vp,ip)
            self.ctrl=bind('EVP_CIPHER_CTX_ctrl',ci,vp,ci,ci,vp)
            self.padding=bind('EVP_CIPHER_CTX_set_padding',ci,vp,ci)
        except AttributeError as exc: raise CryptoUnavailable('required OpenSSL EVP symbols unavailable') from exc

    @staticmethod
    def _check(value):
        if value!=1: raise CryptoUnavailable('OpenSSL EVP operation failed')

    def header_mask(self,key,sample):
        if len(key)!=16 or len(sample)!=16: raise ValueError('invalid AES header protection inputs')
        ctx=self.new()
        if not ctx: raise CryptoUnavailable('OpenSSL context allocation failed')
        try:
            out=ctypes.create_string_buffer(32); written=ctypes.c_int(); final=ctypes.c_int()
            self._check(self.enc_init(ctx,self.ecb(),None,key,None))
            self._check(self.padding(ctx,0))
            self._check(self.enc_update(ctx,out,ctypes.byref(written),sample,len(sample)))
            self._check(self.enc_final(ctx,ctypes.byref(out,written.value),ctypes.byref(final)))
            return out.raw[:written.value+final.value][:5]
        finally: self.free(ctx)

    def decrypt(self,key,nonce,aad,ciphertext):
        if len(key)!=16 or len(nonce)!=12 or len(ciphertext)<16: raise ValueError('invalid AEAD inputs')
        ctx=self.new()
        if not ctx: raise CryptoUnavailable('OpenSSL context allocation failed')
        try:
            body,tag=ciphertext[:-16],ciphertext[-16:]
            out=ctypes.create_string_buffer(len(body)+16); written=ctypes.c_int(); final=ctypes.c_int()
            self._check(self.dec_init(ctx,self.gcm(),None,None,None))
            self._check(self.ctrl(ctx,0x9,len(nonce),None))  # EVP_CTRL_AEAD_SET_IVLEN
            self._check(self.dec_init(ctx,None,None,key,nonce))
            self._check(self.dec_update(ctx,None,ctypes.byref(written),aad,len(aad)))
            self._check(self.dec_update(ctx,out,ctypes.byref(written),body,len(body)))
            tag_buffer=ctypes.create_string_buffer(tag)
            self._check(self.ctrl(ctx,0x11,16,tag_buffer))  # EVP_CTRL_AEAD_SET_TAG
            if self.dec_final(ctx,ctypes.byref(out,written.value),ctypes.byref(final))!=1:
                raise AuthenticationError('Initial AEAD authentication failed')
            return out.raw[:written.value+final.value]
        finally: self.free(ctx)


def varint(data,pos):
    if pos>=len(data): raise ParseError('truncated variable integer')
    size=1 << (data[pos]>>6)
    if pos+size>len(data): raise ParseError('truncated variable integer')
    return int.from_bytes(data[pos:pos+size],'big') & ((1 << (8*size-2))-1),pos+size


def _handshake_from_frames(payload):
    pos=0; frames=0; buf=bytearray(MAX_CRYPTO); present=bytearray(MAX_CRYPTO); max_end=0
    while pos<len(payload):
        if payload[pos]==0:
            while pos<len(payload) and payload[pos]==0: pos+=1
            continue
        frames+=1
        if frames>MAX_FRAMES: raise ParseError('too many frames')
        kind,pos=varint(payload,pos)
        if kind==1: continue  # PING
        if kind in (2,3):
            _,pos=varint(payload,pos); _,pos=varint(payload,pos)
            ranges,pos=varint(payload,pos); _,pos=varint(payload,pos)
            if ranges>MAX_ACK_RANGES: raise ParseError('too many ACK ranges')
            for _ in range(ranges): _,pos=varint(payload,pos); _,pos=varint(payload,pos)
            if kind==3:
                for _ in range(3): _,pos=varint(payload,pos)
            continue
        if kind!=6: raise UnsupportedFrame('unsupported frame')
        offset,pos=varint(payload,pos); length,pos=varint(payload,pos)
        if offset+length>MAX_CRYPTO or pos+length>len(payload): raise ParseError('invalid CRYPTO frame')
        chunk=payload[pos:pos+length]; pos+=length
        for i,value in enumerate(chunk,offset):
            if present[i] and buf[i]!=value: raise ParseError('conflicting CRYPTO overlap')
            buf[i]=value; present[i]=1
        max_end=max(max_end,offset+length)
    if max_end<4 or not all(present[:4]): raise ParseError('incomplete CRYPTO')
    if buf[0]!=1: raise ParseError('not a ClientHello')
    total=4+int.from_bytes(buf[1:4],'big')
    if total>MAX_CRYPTO or max_end<total or not all(present[:total]): raise ParseError('incomplete ClientHello')
    return bytes(buf[:total])


def _valid_name(name):
    if not name or len(name)>253: return False
    return all(0<len(x)<=63 and x[0]!='-' and x[-1]!='-' and
               all(c in 'abcdefghijklmnopqrstuvwxyz0123456789-' for c in x)
               for x in name.split('.'))


def _hello_metadata(hello):
    if len(hello)<4 or hello[0]!=1 or int.from_bytes(hello[1:4],'big')!=len(hello)-4:
        raise ParseError('invalid ClientHello')
    body=hello[4:]; pos=0
    def take(n):
        nonlocal pos
        if n<0 or pos+n>len(body): raise ParseError('truncated ClientHello')
        val=body[pos:pos+n]; pos+=n; return val
    def num(n): return int.from_bytes(take(n),'big')
    take(34); take(num(1)); suites=num(2)
    if suites<2 or suites%2: raise ParseError('invalid cipher suites')
    take(suites); count=num(1)
    if not count: raise ParseError('invalid compression methods')
    take(count)
    name=None; ech=False; seen=set()
    if pos<len(body):
        ext_length=num(2)
        if pos+ext_length!=len(body): raise ParseError('invalid extensions length')
        while pos<len(body):
            kind=num(2); size=num(2); ext=take(size)
            if kind in seen: raise ParseError('duplicate extension')
            seen.add(kind)
            if kind==0:
                if len(ext)<6 or int.from_bytes(ext[:2],'big')!=len(ext)-2: raise ParseError('invalid SNI list')
                p=2; kinds=set()
                while p<len(ext):
                    if p+3>len(ext): raise ParseError('truncated SNI')
                    typ=ext[p]; n=int.from_bytes(ext[p+1:p+3],'big'); p+=3
                    if not n or p+n>len(ext) or typ in kinds: raise ParseError('invalid SNI name')
                    kinds.add(typ)
                    if typ==0:
                        try: name=ext[p:p+n].decode('ascii').lower()
                        except UnicodeError as exc: raise ParseError('invalid SNI encoding') from exc
                        if not _valid_name(name): raise ParseError('invalid SNI')
                    p+=n
            elif kind==0xfe0d: ech=True
    return name,ech


def inspect_datagram(data, blocked_names=(), crypto=None):
    """Inspect one UDP datagram. Raw SNI is never included in returned metadata.

    ``unknown`` and ``unsupported`` are not negative detection results. Client
    Initial keys are public; successful AEAD authentication is not peer identity.
    """
    result={'status':'unknown','reason':None,'version':None,'sni_present':None,
            'sni_match':None,'ech_extension':None,'datagram_bytes':None}
    if not isinstance(data,bytes): raise TypeError('datagram must be bytes')
    result['datagram_bytes']=len(data)
    if not isinstance(blocked_names,(tuple,list)) or len(blocked_names)>100 or any(not isinstance(x,str) or not _valid_name(x.lower()) for x in blocked_names):
        raise ValueError('invalid blocked names')
    try:
        if len(data)>MAX_DATAGRAM or len(data)<7 or data[0]&0xc0!=0xc0: raise ParseError('not a supported long header')
        version=int.from_bytes(data[1:5],'big')
        if version not in VERSIONS:
            result.update(status='unsupported',reason='unsupported QUIC version'); return result
        name,_,_,initial_type=VERSIONS[version]; result['version']=name
        if (data[0]>>4)&3!=initial_type:
            result.update(status='unsupported',reason='not an Initial packet'); return result
        pos=5; dcid_len=data[pos]; pos+=1
        if dcid_len>20 or pos+dcid_len>=len(data): raise ParseError('invalid destination connection ID')
        dcid=data[pos:pos+dcid_len]; pos+=dcid_len
        scid_len=data[pos]; pos+=1
        if scid_len>20 or pos+scid_len>len(data): raise ParseError('invalid source connection ID')
        pos+=scid_len
        token_len,pos=varint(data,pos)
        if token_len>len(data)-pos: raise ParseError('invalid token length')
        pos+=token_len; packet_len,pos=varint(data,pos); pn_offset=pos
        packet_end=pn_offset+packet_len
        if packet_end>len(data) or pn_offset+4+16>packet_end: raise ParseError('truncated Initial')
        key,iv,hp=initial_keys(dcid,version)
        provider=crypto if crypto is not None else NativeCrypto()
        mask=provider.header_mask(hp,data[pn_offset+4:pn_offset+20])
        first=data[0]^(mask[0]&0x0f)
        if first&0x0c: raise ParseError('reserved header bits set')
        pn_len=(first&3)+1
        if packet_len<pn_len+16: raise ParseError('invalid protected length')
        number=bytes(data[pn_offset+i]^mask[i+1] for i in range(pn_len))
        header=bytes([first])+data[1:pn_offset]+number
        packet_number=int.from_bytes(number,'big')
        nonce=bytes(a^b for a,b in zip(iv,packet_number.to_bytes(len(iv),'big')))
        plaintext=provider.decrypt(key,nonce,header,data[pn_offset+pn_len:packet_end])
        hello=_handshake_from_frames(plaintext)
        sni,ech=_hello_metadata(hello)
        matched=None if sni is None or not blocked_names else any(sni==x.lower() or sni.endswith('.'+x.lower()) for x in blocked_names)
        result.update(status='parsed',reason=None,sni_present=sni is not None,sni_match=matched,ech_extension=ech)
    except CryptoUnavailable:
        result.update(status='unsupported',reason='OpenSSL EVP unavailable')
    except AuthenticationError:
        result.update(reason='Initial authentication failed or packet number unavailable')
    except UnsupportedFrame:
        result.update(status='unsupported',reason='unsupported QUIC frame')
    except ParseError as exc:
        result.update(reason=str(exc))
    return result


def main(argv=None):
    """Read a single local file or hex value; never opens network sockets."""
    import argparse
    import json
    import sys
    from pathlib import Path
    p=argparse.ArgumentParser(description=__doc__)
    source=p.add_mutually_exclusive_group(required=True)
    source.add_argument('--file',type=Path,help='local file with one raw UDP datagram')
    source.add_argument('--hex',help='one UDP datagram in hexadecimal')
    p.add_argument('--blocked-name',action='append',default=[],help='DNS name or suffix; repeat to add')
    args=p.parse_args(argv)
    try:
        if args.file:
            with args.file.open('rb') as f: data=f.read(MAX_DATAGRAM+1)
        else:
            if len(args.hex)>2*MAX_DATAGRAM: raise ValueError('hex input too long')
            data=bytes.fromhex(args.hex)
        result=inspect_datagram(data,args.blocked_name)
    except (OSError,ValueError) as exc:
        print('quic_observer: '+str(exc),file=sys.stderr); return 1
    print(json.dumps(result,ensure_ascii=False,sort_keys=True))
    return 0 if result['status']=='parsed' else 2


if __name__=='__main__':
    raise SystemExit(main())
