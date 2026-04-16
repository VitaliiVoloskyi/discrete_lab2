import hashlib
import random
import struct


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _mr_witness(a: int, d: int, n: int, s: int) -> bool:
    x = pow(a, d, n)
    if x in (1, n - 1):
        return False
    for _ in range(s - 1):
        x = pow(x, 2, n)
        if x == n - 1:
            return False
    return True


def is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(40):
        a = random.randrange(2, n - 1)
        if _mr_witness(a, d, n, s):
            return False
    return True


def random_prime(bits: int) -> int:
    while True:
        p = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(p):
            return p


def gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def egcd(a: int, b: int):
    if a == 0:
        return b, 0, 1
    g, y, x = egcd(b % a, a)
    return g, x - (b // a) * y, y


def modinv(a: int, m: int) -> int:
    g, x, _ = egcd(a, m)
    if g != 1:
        raise Exception("модулярний обернений не існує")
    return x % m


def generate_keypair(prime_bits: int = 128):
    """Повертає (e, n), (d, n). Менші біти — швидше генерувати ключі на лабі."""
    p = random_prime(prime_bits)
    q = random_prime(prime_bits)
    while q == p:
        q = random_prime(prime_bits)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    if gcd(e, phi) != 1:
        e = 3
        while gcd(e, phi) != 1:
            e += 2
    d = modinv(e, phi)
    return (e, n), (d, n)


def _chunk_len(n: int) -> int:
    k = (n.bit_length() - 1) // 8
    while k > 0 and int.from_bytes(b"\xff" * k, "big") >= n:
        k -= 1
    return max(k, 1)


def encrypt_bytes(data: bytes, pub) -> bytes:
    e, n = pub
    step = _chunk_len(n)
    parts = [data[i : i + step] for i in range(0, len(data), step)]
    w = (n.bit_length() + 7) // 8
    out = bytearray(struct.pack("!I", len(parts)))
    for part in parts:
        m = int.from_bytes(part, "big")
        c = pow(m, e, n)
        out.extend(c.to_bytes(w, "big"))
    return bytes(out)


def decrypt_bytes(blob: bytes, priv) -> bytes:
    d, n = priv
    w = (n.bit_length() + 7) // 8
    k = struct.unpack("!I", blob[:4])[0]
    pos, plain = 4, bytearray()
    for _ in range(k):
        c = int.from_bytes(blob[pos : pos + w], "big")
        pos += w
        m = pow(c, d, n)
        bl = (m.bit_length() + 7) // 8
        plain.extend(m.to_bytes(bl, "big"))
    return bytes(plain)


def pack_message(text: str, pub) -> bytes:
    """Хеш тексту + RSA(UTF-8 текст) у вигляді hash|hex(шифр)."""
    h = sha256_hex(text)
    enc = encrypt_bytes(text.encode("utf-8"), pub)
    return h.encode("ascii") + b"|" + enc.hex().encode("ascii")


def unpack_message(raw: bytes, priv) -> str:
    i = raw.find(b"|")
    if i < 0:
        raise Exception("не той формат повідомлення — немає розділювача «|»")
    want = raw[:i].decode("ascii")
    body = bytes.fromhex(raw[i + 1 :].decode("ascii"))
    text = decrypt_bytes(body, priv).decode("utf-8")
    if sha256_hex(text) != want:
        raise Exception("хеш і текст після розшифрування не збігаються — повідомлення могло зіпсуватись")
    return text
