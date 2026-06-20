import hashlib
import os
import logging
import random
import secrets
from datetime import datetime

# Log Configs (configuraciones logs)
#------------------------------------------------------------------------------
os.makedirs("logs", exist_ok=True)

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s | %(levelname)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.FileHandler("logs/rsa_oaep_crypto.log"),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger("RSA_OAEP")


def log_event(title, data):
    logger.info(f"\n{'=' * 70}")
    logger.info(f"{title}")
    logger.info(f"Time: {datetime.now().isoformat(timespec='milliseconds')}")
    for k, v in data.items():
        if isinstance(v, bytes):
            logger.info(f"{k}: {v.hex()} ({len(v)} bytes)")
        else:
            logger.info(f"{k}: {v}")
    logger.info(f"{'=' * 70}\n")
#--------------------------------------------------------------------------------------

#Extended Euclidean Algotithm EEA - Lab 1
def extended_gcd(a, b): 
    if b == 0: 
        return a, 1, 0 
    g, x1, y1 = extended_gcd(b, a % b) 
    x = y1 
    y = x1 - (a // b) * y1 
    return g, x, y 
          
def mod_inverse(a,m):
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError("No inverse")
    return x % m

#Square and Multiply - Lab 2
def square_and_multiply(base, exp, modulus): 
    if modulus == 1: 
        return 0 
    result = 1 
    base = base % modulus 
    while exp > 0: 
        if exp % 2 == 1:          # LSB is set 
            result = (result * base) % modulus 
        base = (base * base) % modulus  # square 
        exp >>= 1                 # shift right 
    return result

#Method Miller Rabin - Lab 3
def miller_rabin(n, k=40):    #Pr(Error)<2**-80
    if n<2 : return False
    if n in (2,3) : return True
    if n%2==0 : return False
    d, s =n-1, 0
    while d%2==0:
        d//=2
        s+=1
    for _ in range(k):
        a=random.randint(2,n-2) #random witness
        x=square_and_multiply(a,d,n) #a elevado a la d mod n
        if x in (1,n-1):
            continue # primo probable
        for _ in range(s-1):
            x=square_and_multiply(x,2,n)
            if x==n-1:
                break
        else:
            return False #composite witness found
    return True #primo probable

def generate_prime(bits):
    while True:
        p=secrets.randbits(bits) #P=random.getrandbits(bits)
        p|=(1 << (bits-1)) # hace que MSB=1 1er digito=1
        p|=1 # hace a impar(odd) ultimo digito=1
        if miller_rabin(p):
            return p

#generate keys
def generate_rsa_keys(key_size=1024): #estableciendo keys 
    half = key_size//2
    p=generate_prime(half)
    q=generate_prime(half)
    while p==q:
        q=generate_prime(half)
    n=p*q
    phi=(p-1)*(q-1)
    e = 65537 #1<e<phi(n) 0x10001  ** puede ser optimizado
    d = mod_inverse(e, phi) #e.d=1mod(phi(n))
    log_event("RSA KEYGEN", {
        "key_size": key_size,
        "p": p,
        "q": q,
        "n": n,
        "phi(n)": phi,
        "e": e,
        "d": d
    })
    return {"public": (n, e), "private": (n, d)}
    #cifrado c=m**e mod n descifrado m=c**d mod n

############################RSA##############################################

def rsa_encrypt(plaintext: bytes, n: int, e: int) -> bytes:
    m_int = int.from_bytes(plaintext, "big")
    if m_int >= n:
        raise ValueError("Message too large for modulus")
    c_int = square_and_multiply(m_int, e, n)
    k = (n.bit_length()+7)//8
    log_event("RSA ENCRIPT (textplain)", {
            "n": n, "e": e, "k": k,
            "plaintext": plaintext
        })
    return c_int.to_bytes(k, "big")
    

def rsa_decrypt(ciphertext: bytes, n: int, d: int) -> bytes:
    c_int = int.from_bytes(ciphertext, "big")
    if c_int >= n:
        raise ValueError("Ciphertext too large for modulus")
    m_int = square_and_multiply(c_int, d, n)
    k = (n.bit_length()+7)//8
    log_event("RSA DECRYPT (Ciphertext)", {
            "n": n, "d": d, "k": k,
            "Ciphertext": ciphertext
        })
    return m_int.to_bytes(k, "big")

##########################RSA-OAEP##########################################
#creación de cadena de bytes lenght
def mgf1(X, length, hash_func="sha256"):
    hlen = hashlib.new(hash_func).digest_size #32 bytes hash 256
    out = b""
    for counter in range((length+hlen-1)//hlen):
        c = counter.to_bytes(4, "big") #b00000001..b00000002.. 4 bytes
        h = hashlib.new(hash_func)
        h.update(X + c)
        out += h.digest() #H(X∥0)∥H(X∥1)∥H(X∥2)∥…
    return out[:length]

#encriptar RSA-OAEP
def oaep_encode(message, k, hash_func="sha256"): #k longitud de RSA. RSA-1024 128 bytes
    hlen = hashlib.new(hash_func).digest_size #32bytes con SHA256
    db_len = k - 1 - hlen # 128-1-32=95 bytes max size message with RSA1024 SHA256
    #checking size of message
    if len(message) + 1 > db_len: 
        raise ValueError("Message too long for OAEP+RSA")

    ps_len=db_len-1-len(message)
    ps=b"\x00"*ps_len #how many x00 ?
    db= ps+b"\x01"+message #DB=PS∥0x01∥M m∥00..0

    seed = os.urandom(hlen) #CRUCIALLLLLL tamaño que hash r
    db_mask = mgf1(seed, db_len, hash_func) #G(r)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask)) # X=m'⊕ G(r) ,a ^ b a⊕b bite a bite
    seed_mask = mgf1(masked_db, hlen, hash_func) #H(X)
    masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask)) # Y=r⊕ H(X)

    em = b"\x00" + masked_seed + masked_db #EM=0x00||maskedSeed||maskedDB

    log_event("RSA-OAEP ENCRIPT", {
        "k": k,
        "hlen": hlen,
        "db_len": db_len,
        "ps_len": ps_len,
        "ps": ps,
        "db": db,
        "seed": seed,
        "db_mask": db_mask,
        "masked_db": masked_db,
        "seed_mask": seed_mask,
        "masked_seed": masked_seed,
        "em": em
    })
    return em

#desencriptar RSA-OAEP
def oaep_decode(em, hash_func="sha256"):
    hlen = hashlib.new(hash_func).digest_size
    em_len = len(em)
    #checking EM
    if em_len<1+2*hlen: #leng(0x00+leng(maskedSeed)+leng(maskedDB)=1byte+hlen+(k - 1 - hlen)
        raise ValueError("Padding wrong (too short)")
    if em[0]!=0x00:
        raise ValueError("Padding wrong (firts byte != 0x00)")
    #EM=0x00||maskedSeed||maskedDB
    masked_seed=em[1:1+hlen]
    masked_db=em[1+hlen:]

    seed_mask = mgf1(masked_db, hlen, hash_func) #H(X)
    seed = bytes(a ^ b for a, b in zip(masked_seed, seed_mask)) #r=Y⊕H(X)
    db_mask = mgf1(seed, len(masked_db), hash_func) #G(r)
    db = bytes(a ^ b for a, b in zip(masked_db, db_mask)) #m'=X⊕G(r)

    try:
        sep_index = db.index(0x01) #busca 0x01 antes hay0x00completados
    except ValueError:
        raise ValueError("Invalid padding (0x01 not found)")

    message = db[sep_index + 1:] 

    log_event("RSA-OAEP DECRIPT", {
        "em_len": em_len,
        "hlen": hlen,
        "masked_seed": masked_seed,
        "masked_db": masked_db,
        "seed": seed,
        "db": db,
        "sep_index": sep_index,
        "message": message
    })
    return message
##################################################################################


class RSAOAEP:
    def __init__(self, key_size=1024):
        self.keys = generate_rsa_keys(key_size)
        self.public_key = self.keys["public"]
        self.private_key = self.keys["private"]

    def encrypt_oaep(self, message, hash_func="sha256"):
        n, e = self.public_key
        k = (n.bit_length()+7)//8 #+7 lo mismo que ceil
        em = oaep_encode(message, k, hash_func)
        m = int.from_bytes(em, "big")
        c = square_and_multiply(m, e, n)
        ct = c.to_bytes(k, "big")
        log_event("RSA OAEP ENCRYPT", {
            "n": n, "e": e, "k": k,
            "message": message,
            "em": em,
            "m": m,
            "ciphertext": ct
        })
        return ct

    def decrypt_oaep(self, ciphertext, hash_func="sha256"):
        n, d = self.private_key 
        k = (n.bit_length()+7)//8
        if len(ciphertext) != k:
            raise ValueError("wrong ciphertext lenght")
        c = int.from_bytes(ciphertext, "big")
        m = square_and_multiply(c, d, n)
        em = m.to_bytes(k, "big")
        msg = oaep_decode(em, hash_func)
        log_event("RSA OAEP DECRYPT", {
            "n": n, "d": d, "k": k,
            "ciphertext": ciphertext,
            "c": c,
            "m": m,
            "em": em,
            "message": msg
        })
        return msg

    def encrypt_plain(self, message):
        n, e = self.public_key
        k = (n.bit_length()+7)//8
        m = int.from_bytes(message, "big")
        c = square_and_multiply(m, e, n)
        ct = c.to_bytes(k, "big")
        log_event("RSA ENCRYPT (textplain)", {
            "n": n, "e": e, "k": k,
            "message": message,
            "m": m,
            "ciphertext": ct
        })
        return ct

    def decrypt_plain(self, ciphertext):
        n, d = self.private_key
        k = (n.bit_length()+7)//8
        if len(ciphertext) != k:
            raise ValueError("wrong ciphertext lenght")
        c = int.from_bytes(ciphertext, "big")
        m = square_and_multiply(c, d, n)
        msg = m.to_bytes(k, "big")
        log_event("RSA DECRYPT (textplain)", {
            "n": n, "d": d, "k": k,
            "ciphertext": ciphertext,
            "c": c,
            "m": m,
            "message": msg
        })
        return msg