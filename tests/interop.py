"""Differential file-level tests, derived from the published Python reference.
All fixture secrets are disposable test data. Never use them for real encryption.
Python cryptography/OpenSSL is a test dependency, not a Rust runtime dependency.
"""
import ctypes as C
import ctypes.util
import hashlib
import hmac
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC

PROFILES = {1:"core-siv",2:"fortress-2",3:"absolute-521",4:"fortress-3",5:"core-stream",6:"absolute-255",7:"fortress-c",8:"fortress-siv",9:"fortress-c-siv"}
TAG = {1:16,2:128,3:66,4:144,5:16,6:32,7:272,8:80,9:208}
KEY = {1:32,2:256,4:320,5:32,7:320,8:288,9:288}
FIELDS = {3:(2**521-1,64,66),6:(2**255-19,31,32)}
def be(n,w): return n.to_bytes(w,"big")
def xor(a,b):
    if len(a)!=len(b): raise ValueError("length")
    return (int.from_bytes(a,"big")^int.from_bytes(b,"big")).to_bytes(len(a),"big")
class Param(C.Structure):
    _fields_=[("key",C.c_char_p),("data_type",C.c_uint),("data",C.c_void_p),("data_size",C.c_size_t),("return_size",C.c_size_t)]
lib=C.CDLL(ctypes.util.find_library("crypto"))
lib.EVP_Q_mac.argtypes=[C.c_void_p,C.c_char_p,C.c_char_p,C.c_char_p,C.POINTER(Param),C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)]
lib.EVP_Q_mac.restype=C.c_void_p
def kmac(k,x,n):
    sz=C.c_size_t(n); custom=C.create_string_buffer(b"SGG4"); out=C.create_string_buffer(n); got=C.c_size_t()
    params=(Param*3)(Param(b"size",2,C.addressof(sz),C.sizeof(sz),0),Param(b"custom",5,C.addressof(custom),4,0),Param())
    if not lib.EVP_Q_mac(None,b"KMAC256",None,None,params,k,len(k),x,len(x),out,n,C.byref(got)) or got.value!=n:
        raise RuntimeError("reference KMAC failed")
    return out.raw
def hm(k,x): return hmac.digest(k,x,"sha512")
def stream(s,k,r,j,m):
    b=len(m)
    x=b"".join(kmac(k[:64],b"\x01"+r+be(i,4),4096) for i in range(b//4096))
    y=b"".join(hm(k[64:128],b"\x01"+r+be(i,4)) for i in range(b//64))
    c=xor(xor(m,x),y)
    if s in (4,7):
        e=Cipher(algorithms.AES(k[256:288]),modes.CTR(be(j,8)+bytes(8))).encryptor()
        c=e.update(c)+e.finalize()
    return c
def tags(s,k,r,c):
    x=b"\x02"+r+c; t=kmac(k[128:192],x,64)+hm(k[192:256],x)
    if s in (4,7):
        a=CMAC(algorithms.AES(k[288:320])); a.update(x); t+=a.finalize()
    if s==7:
        commitment=b"SGG4/FORTRESS-C/commit/v1\0"+k+r
        t+=hashlib.sha512(commitment).digest()+hashlib.sha3_512(commitment).digest()
    return t
def absolute_tag(s,k,r,c):
    p,w,t=FIELDS[s]; b=len(c)
    a=int.from_bytes(k[b:b+t],"big"); z=int.from_bytes(k[b+t:],"big")
    if a>=p or z>=p: raise ValueError("field encoding")
    x=r+c; v=0
    for i in range(0,len(x),w):
        v=(v+int.from_bytes(x[i:i+w].ljust(w,b"\0"),"big"))*a%p
    return be((v+z)%p,t)
def synthetic(r,m,k):
    x=b"\x10"+r+m
    return xor(kmac(k[:64],x,64),hm(k[64:128],x))
def siv_stream(r,s,m,k):
    b=len(m)
    x=b"".join(kmac(k[128:192],b"\x11"+r+s+be(i,4),4096) for i in range(b//4096))
    y=b"".join(hm(k[192:256],b"\x12"+r+s+be(i,4)) for i in range(b//64))
    return xor(xor(m,x),y)
def siv_commitment(r,outer,k):
    x=b"SGG4/FORTRESS-C-SIV/commit/v1\0"+r+outer+k
    return hashlib.sha512(x).digest()+hashlib.sha3_512(x).digest()
def record(s,h,j,m,k):
    r=h+be(j,8); nonce=bytes(4)+be(j,8)
    if s in (8,9):
        v=synthetic(r,m,k)
        outer=AESGCMSIV(k[256:288]).encrypt(nonce,siv_stream(r,v,m,k)+v,r)
        return outer+siv_commitment(r,outer,k) if s==9 else outer
    if s in (1,5):
        return (AESGCMSIV if s==1 else ChaCha20Poly1305)(k).encrypt(nonce,m,r)
    if s in (2,4,7):
        c=stream(s,k,r,j,m); return c+tags(s,k,r,c)
    c=xor(m,k[:len(m)]); return c+absolute_tag(s,k,r,c)
def decrypt(s,h,j,rec,k):
    r=h+be(j,8); nonce=bytes(4)+be(j,8); c,t=rec[:-TAG[s]],rec[-TAG[s]:]
    if s in (8,9):
        outer=rec
        if s==9:
            outer,binding=rec[:-128],rec[-128:]
            if not hmac.compare_digest(siv_commitment(r,outer,k),binding): raise ValueError("commitment")
        inner=AESGCMSIV(k[256:288]).decrypt(nonce,outer,r)
        c,v=inner[:-64],inner[-64:]
        m=siv_stream(r,v,c,k)
        if not hmac.compare_digest(synthetic(r,m,k),v): raise ValueError("inner authentication")
        return m
    if s in (1,5):
        return (AESGCMSIV if s==1 else ChaCha20Poly1305)(k).decrypt(nonce,rec,r)
    expected=tags(s,k,r,c) if s in (2,4,7) else absolute_tag(s,k,r,c)
    if not hmac.compare_digest(t,expected): raise ValueError("authentication")
    return stream(s,k,r,j,c) if s in (2,4,7) else xor(c,k[:len(c)])
def parse_key(env):
    assert env[:8]==b"SGG4KEY1"
    h=env[8:72]
    magic,s,flags,b,n,ident,reserved=struct.unpack(">8sHHIQ32s8s",h)
    assert magic==b"SGGRASS4" and not flags and reserved==bytes(8)
    data=env[72:]
    if s in KEY:
        assert len(data)==KEY[s]; ks=[data]*(n+1)
    else:
        z=b+2*FIELDS[s][2]; assert len(data)==z*(n+1)
        ks=[data[i*z:(i+1)*z] for i in range(n+1)]
    return h,s,b,n,ks
def python_seal(env,msg):
    h,s,b,n,ks=parse_key(env)
    assert len(msg)<=b*n
    blocks=[be(len(msg),8).ljust(b,b"\0")]
    padded=msg.ljust(b*n,b"\0")
    blocks += [padded[i*b:(i+1)*b] for i in range(n)]
    return h+b"".join(record(s,h,j,m,ks[j]) for j,m in enumerate(blocks))
def python_open(env,obj):
    h,s,b,n,ks=parse_key(env); z=b+TAG[s]
    assert obj[:64]==h and len(obj)==64+z*(n+1)
    chunks=[decrypt(s,h,j,obj[64+j*z:64+(j+1)*z],ks[j]) for j in range(n+1)]
    size=int.from_bytes(chunks[0][:8],"big"); payload=b"".join(chunks[1:])
    assert size<=len(payload) and not any(chunks[0][8:]) and not any(payload[size:])
    return payload[:size]
def fixture_env(s,b,n,seed):
    h=struct.pack(">8sHHIQ32s8s",b"SGGRASS4",s,0,b,n,hashlib.sha256(seed).digest(),bytes(8))
    if s in KEY:
        body=hashlib.shake_256(b"public-test-key"+seed).digest(KEY[s])
    else:
        p,w,t=FIELDS[s]; body=b"".join(hashlib.shake_256(seed+be(j,8)).digest(b)+be(11+j,t)+be(99+j,t) for j in range(n+1))
    return b"SGG4KEY1"+h+body
def write_secret(path,data):
    with open(path,"xb") as f:
        os.chmod(path,0o600); f.write(data)
def run(binary,root,*args,ok=True):
    p=subprocess.run([binary,*map(str,args)],cwd=root,capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
def main():
    binary=str(Path(sys.argv[1]).resolve())
    count=0
    for s,profile in PROFILES.items():
        for b in (4096,65536,1048576):
            with tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp); n=2
                msg=hashlib.shake_256(b"interop-data"+be(s,1)+be(b,4)).digest(b+17)
                (root/"input").write_bytes(msg)
                # Rust -> Python, and compare the entire object with independently encrypted bytes.
                if s in KEY:
                    run(binary,root,"seal","input","rust.sgg","--suite",profile,"--key","rust.key","--block",b,"--blocks",n)
                else:
                    (root/"ledger").mkdir(mode=0o700)
                    run(binary,root,"prepare-absolute","--suite",profile,"--key","rust.key","--block",b,"--blocks",n,"--os-random-demo")
                    run(binary,root,"seal-prepared","input","rust.sgg","--key","rust.key","--registry","ledger")
                env=(root/"rust.key").read_bytes(); obj=(root/"rust.sgg").read_bytes()
                assert python_open(env,obj)==msg
                assert python_seal(env,msg)==obj
                # Python -> Rust; independently generated key envelope and object.
                seed=b"python-fixture"+be(s,1)+be(b,4)
                env=fixture_env(s,b,n,seed); obj=python_seal(env,msg)
                write_secret(root/"python.key",env); (root/"python.sgg").write_bytes(obj)
                run(binary,root,"verify","python.sgg","--key","python.key","--suite",profile)
                run(binary,root,"open","python.sgg","out","--key","python.key")
                assert (root/"out").read_bytes()==msg
                # Corrupt the final record: no partial publication.
                (root/"bad.sgg").write_bytes(obj[:-1]+bytes([obj[-1]^1]))
                run(binary,root,"open","bad.sgg","bad-out","--key","python.key",ok=False)
                assert not (root/"bad-out").exists()
                # Lab-only misuse of fixture keys to exercise authenticated but invalid encodings.
                h,_,_,_,ks=parse_key(env); z=b+TAG[s]
                bad_meta=record(s,h,0,be(b*n+1,8).ljust(b,b"\0"),ks[0])
                reserved=be(len(msg),8)+b"\x01"+bytes(b-9)
                bad_reserved=record(s,h,0,reserved,ks[0])
                invalid_padding=msg[b:].ljust(b,b"\0")[:-1]+b"\x01"
                bad_padding=record(s,h,n,invalid_padding,ks[n])
                malformed={
                    "oversize":h+bad_meta+obj[64+z:],
                    "reserved":h+bad_reserved+obj[64+z:],
                    "padding":obj[:-z]+bad_padding,
                    "reorder":obj[:64+z]+obj[64+2*z:]+obj[64+z:64+2*z],
                    "trailing":obj+b"\0",
                    "truncated":obj[:-1],
                }
                for name,invalid_obj in malformed.items():
                    (root/"invalid.sgg").write_bytes(invalid_obj)
                    run(binary,root,"open","invalid.sgg",name+"-out","--key","python.key",ok=False)
                    assert not (root/(name+"-out")).exists()
                write_secret(root/"trailing.key",env+b"\0")
                run(binary,root,"verify","python.sgg","--key","trailing.key",ok=False)
                changed=bytearray(env); changed[8+24]^=1
                write_secret(root/"mismatch.key",changed)
                run(binary,root,"verify","python.sgg","--key","mismatch.key",ok=False)
                if s==7:
                    # An attacker changing only a stream key retains all legacy MAC keys.
                    # The complete-key commitment must reject this modified envelope.
                    for offset in (0,64,128,192,256,288):
                        modified=bytearray(env); modified[72+offset]^=1
                        name=f"component-{offset}.key"
                        write_secret(root/name,modified)
                        run(binary,root,"verify","python.sgg","--key",name,ok=False)
                    for offset in (0,64,128,144,208):
                        modified=bytearray(obj); modified[64+b+offset]^=1
                        (root/"commit-bad.sgg").write_bytes(modified)
                        run(binary,root,"verify","commit-bad.sgg","--key","python.key",ok=False)
                if s in (8,9):
                    for offset in (0,64,128,192,256):
                        modified=bytearray(env); modified[72+offset]^=1
                        name=f"siv-component-{offset}.key"
                        write_secret(root/name,modified)
                        run(binary,root,"verify","python.sgg","--key",name,ok=False)
                    # Valid outer AEAD, invalid inner authentication.
                    r=h+be(n,8); nonce=bytes(4)+be(n,8)
                    outer=AESGCMSIV(ks[n][256:288])
                    original_outer=obj[-z:-128] if s==9 else obj[-z:]
                    inner=bytearray(outer.decrypt(nonce,original_outer,r)); inner[0]^=1
                    forged=outer.encrypt(nonce,inner,r)
                    if s==9:
                        forged+=siv_commitment(r,forged,ks[n])
                    (root/"bad-inner.sgg").write_bytes(obj[:-z]+forged)
                    run(binary,root,"open","bad-inner.sgg","bad-inner-out","--key","python.key",ok=False)
                    assert not (root/"bad-inner-out").exists()
                    # Reuse the same context and key ONLY in disposable lab fixtures.
                    m1=bytes(b); m2=b"\x01"+bytes(b-1)
                    a=record(s,h,n,m1,ks[n]); d=record(s,h,n,m2,ks[n])
                    assert a==record(s,h,n,m1,ks[n])
                    assert a!=d and xor(a[:b],d[:b])!=xor(m1,m2)
                if s==9:
                    # Independent commitment corruption, and corruption of the
                    # outer ciphertext with a recomputed valid commitment.
                    for offset in (b+80,b+144,b+207):
                        changed=bytearray(obj); changed[64+offset]^=1
                        (root/"bad-binding.sgg").write_bytes(changed)
                        run(binary,root,"verify","bad-binding.sgg","--key","python.key",ok=False)
                    r=h+be(n,8)
                    forged=bytearray(obj[-z:-128]); forged[0]^=1
                    (root/"bad-outer.sgg").write_bytes(obj[:-z]+forged+siv_commitment(r,forged,ks[n]))
                    run(binary,root,"open","bad-outer.sgg","bad-outer-out","--key","python.key",ok=False)
                    assert not (root/"bad-outer-out").exists()
                    # A record from a different valid revision with the same
                    # key and header still passes. Preserve this negative property.
                    alternate=python_seal(env,bytes(len(msg)))
                    mixed=obj[:-z]+alternate[-z:]
                    (root/"mixed.sgg").write_bytes(mixed)
                    run(binary,root,"open","mixed.sgg","mixed-out","--key","python.key")
                    assert (root/"mixed-out").read_bytes()==msg[:b]+bytes(len(msg)-b)
                count+=1
                print(f"{profile} {b}: bidirectional interop OK",flush=True)
    print(f"{count} bidirectional cases passed")
if __name__=="__main__": main()
