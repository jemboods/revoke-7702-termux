#!/usr/bin/env python3
"""
Revoke ALL - SEMUA CHAIN EVM - v2.2 (Python, TANPA library tambahan)

Satu tool simpel untuk SATU wallet di chain EVM mana pun:
  1. Cabut delegasi EIP-7702 (kalau wallet terdelegasi).
  2. Revoke SEMUA allowance token ERC-20 yang masih aktif (approve -> 0).
  3. Revoke approval NFT setApprovalForAll yang masih aktif (-> false).
  4. Revoke allowance internal Permit2 (Uniswap) yang masih aktif (-> 0).
Mode SEMUA CHAIN: scan semua preset dulu (baca saja), tampilkan ringkasan,
satu konfirmasi REVOKE, lalu eksekusi per chain berurutan. Chain yang
saldo pembayar gas-nya 0 diskip otomatis, sisanya tetap jalan.
Mode AUTO (bawaan): deteksi sendiri chain mana saja yang wallet-nya
terdelegasi (cek cepat semua preset), hanya chain itu yang diproses full.
Sekali jalan, satu konfirmasi: ketik REVOKE, semua dieksekusi berurutan.

Chain dipilih dari MENU preset (Base, Base Sepolia, Ethereum, Sepolia,
BSC, BSC Testnet, Optimism, Arbitrum, Polygon, Avalanche) atau custom.
Biar tidak ditanya tiap jalan, isi chain.txt:
  CHAIN=base-sepolia          (slug preset, daftar lengkap di TUTORIAL.md)
atau custom:
  CHAIN_ID=84532
  RPC_URL=https://sepolia.base.org
  NAME=Base Sepolia
  BLOCKSCOUT=https://base-sepolia.blockscout.com   (opsional)
Bisa juga langsung: python revoke_all.py --chain base-sepolia

Private key dibaca dari privatekey.txt (baris key pertama yang valid).
MODE SPONSOR: kalau ada file sponsor.txt berisi private key wallet lain
(wallet rescue), cabut delegasinya dibayari sponsor itu - wallet utama
cukup tanda tangan authorization, saldo 0 pun bisa bersih delegasinya.
Allowance tetap dibayar wallet utama sendiri (approve harus dari pemilik).
Daftar allowance dicari lewat Blockscout API (kalau chain-nya punya)
+ scan log Approval (daftar RPC diambil segar dari chainlist.org),
lalu SETIAP kandidat diverifikasi on-chain (eth_call allowance())
sebelum direvoke - jadi yang direvoke pasti yang benar-benar aktif.

Hanya Python standard library: keccak-256, ECDSA secp256k1, RLP, dan
tanda tangan transaksi ditulis sendiri di file ini.
"""
import getpass
import hashlib
import hmac as hmac_mod
import json
import os
import sys
import time
import urllib.request

# ---------------------------------------------------------------- keccak-256
_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
       0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
       0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
       0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44]
_PILN = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1]
_MASK64 = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK64 if n else x


def _keccak_f(state):
    for rnd in range(24):
        bc = [state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20] for i in range(5)]
        for i in range(5):
            t = bc[(i + 4) % 5] ^ _rol(bc[(i + 1) % 5], 1)
            for j in range(0, 25, 5):
                state[j + i] ^= t
        t = state[1]
        for i in range(24):
            j = _PILN[i]
            state[j], t = _rol(t, _ROT[i]), state[j]
        for j in range(0, 25, 5):
            row = state[j:j + 5]
            for i in range(5):
                state[j + i] = row[i] ^ ((~row[(i + 1) % 5]) & row[(i + 2) % 5])
        state[0] ^= _RC[rnd]
    return state


def keccak_256(data: bytes) -> bytes:
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], 'little')
        _keccak_f(state)
    out = bytearray()
    for i in range(4):
        out += state[i].to_bytes(8, 'little')
    return bytes(out[:32])


# ---------------------------------------------------------------- secp256k1
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _pt_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % _P == 0:
        return None
    if a == b:
        m = (3 * a[0] * a[0]) * pow(2 * a[1], -1, _P) % _P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, _P) % _P
    x = (m * m - a[0] - b[0]) % _P
    return (x, (m * (a[0] - x) - a[1]) % _P)


def _pt_mul(k, pt=_G):
    r = None
    while k:
        if k & 1:
            r = _pt_add(r, pt)
        pt = _pt_add(pt, pt)
        k >>= 1
    return r


def privkey_to_address(priv: bytes) -> str:
    d = int.from_bytes(priv, 'big')
    x, y = _pt_mul(d)
    pub = x.to_bytes(32, 'big') + y.to_bytes(32, 'big')
    addr = keccak_256(pub)[-20:]
    # checksum EIP-55
    hexaddr = addr.hex()
    digest = keccak_256(hexaddr.encode()).hex()
    out = ''.join(c.upper() if int(digest[i], 16) >= 8 else c for i, c in enumerate(hexaddr))
    return '0x' + out


def _rfc6979_k(priv_int, msg_hash):
    bx = priv_int.to_bytes(32, 'big')
    bh = (int.from_bytes(msg_hash, 'big') % _N).to_bytes(32, 'big')
    v = b'\x01' * 32
    k = b'\x00' * 32
    k = hmac_mod.new(k, v + b'\x00' + bx + bh, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    k = hmac_mod.new(k, v + b'\x01' + bx + bh, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac_mod.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, 'big')
        if 1 <= cand < _N:
            return cand
        k = hmac_mod.new(k, v + b'\x00', hashlib.sha256).digest()
        v = hmac_mod.new(k, v, hashlib.sha256).digest()


def ecdsa_sign(priv: bytes, msg_hash: bytes):
    d = int.from_bytes(priv, 'big')
    z = int.from_bytes(msg_hash, 'big')
    k = _rfc6979_k(d, msg_hash)
    x, _ = _pt_mul(k)
    r = x % _N
    s = (pow(k, -1, _N) * (z + r * d)) % _N
    recid = (x > _N) and 1 or 0
    # recid parity: y of k*G
    _, y = _pt_mul(k)
    recid = y & 1
    if s > _N // 2:
        s = _N - s
        recid ^= 1
    return r, s, recid


# ---------------------------------------------------------------- RLP
def rlp_encode(item):
    if isinstance(item, int):
        if item == 0:
            return rlp_encode(b'')
        return rlp_encode(item.to_bytes((item.bit_length() + 7) // 8, 'big'))
    if isinstance(item, (bytes, bytearray)):
        item = bytes(item)
        if len(item) == 1 and item[0] < 0x80:
            return item
        if len(item) <= 55:
            return bytes([0x80 + len(item)]) + item
        lb = len(item).to_bytes((len(item).bit_length() + 7) // 8, 'big')
        return bytes([0xB7 + len(lb)]) + lb + item
    if isinstance(item, (list, tuple)):
        payload = b''.join(rlp_encode(x) for x in item)
        if len(payload) <= 55:
            return bytes([0xC0 + len(payload)]) + payload
        lb = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, 'big')
        return bytes([0xF7 + len(lb)]) + lb + payload
    raise TypeError(type(item))


def sign_legacy_tx(priv: bytes, chain_id: int, nonce: int, gas_price: int,
                   gas_limit: int, to_addr: str, data: bytes) -> str:
    to_b = bytes.fromhex(to_addr[2:] if to_addr.startswith('0x') else to_addr)
    unsigned = [nonce, gas_price, gas_limit, to_b, 0, data, chain_id, 0, 0]
    tx_hash = keccak_256(rlp_encode(unsigned))
    r, s, recid = ecdsa_sign(priv, tx_hash)
    v = chain_id * 2 + 35 + recid
    signed = [nonce, gas_price, gas_limit, to_b, 0, data, v, r, s]
    return '0x' + rlp_encode(signed).hex()


# ---------------------------------------------------------------- JSON-RPC
class Rpc:
    def __init__(self, url):
        self.url = url
        self._id = 0

    def call(self, method, params):
        last_err = None
        for attempt in range(3):
            try:
                return self._call_once(method, params)
            except RuntimeError:
                raise  # error dari RPC sendiri (bukan koneksi) — jangan retry
            except Exception as e:
                last_err = e
                time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f'koneksi RPC gagal 3x: {last_err}')

    def _call_once(self, method, params):
        self._id += 1
        body = json.dumps({'jsonrpc': '2.0', 'id': self._id, 'method': method, 'params': params}).encode()
        req = urllib.request.Request(self.url, data=body, headers={'Content-Type': 'application/json', 'User-Agent': 'bulk-revoke-termux/1.1', 'Accept': 'application/json'})
        with urllib.request.urlopen(req, timeout=30) as resp:
            out = json.loads(resp.read().decode())
        if 'error' in out and out['error']:
            raise RuntimeError(str(out['error'].get('message', out['error'])))
        return out['result']

    def eth_call(self, to, data_hex, block='latest'):
        return self.call('eth_call', [{'to': to, 'data': data_hex}, block])


def hx(n):
    return hex(n)


def selector(sig: str) -> str:
    return '0x' + keccak_256(sig.encode())[:4].hex()


def enc_addr(a: str) -> str:
    return a.lower().replace('0x', '').rjust(64, '0')


def enc_uint(v: int) -> str:
    return v.to_bytes(32, 'big').hex()


def call_uint(rpc, to, data_hex):
    return int(rpc.eth_call(to, data_hex), 16)


def token_symbol(rpc, token):
    try:
        raw = bytes.fromhex(rpc.eth_call(token, selector('symbol()'))[2:])
        if len(raw) >= 64:
            ln = int.from_bytes(raw[32:64], 'big')
            return raw[64:64 + ln].decode('utf-8', 'replace')
        return raw.rstrip(b'\x00').decode('utf-8', 'replace') or '???'
    except Exception:
        return '???'


def token_decimals(rpc, token):
    try:
        return call_uint(rpc, token, selector('decimals()'))
    except Exception:
        return 18


def fmt_amount(v, dec):
    if v == (1 << 256) - 1:
        return 'UNLIMITED (maks uint256)'
    whole, frac = divmod(v, 10 ** dec)
    if frac == 0:
        return str(whole)
    return f"{whole}.{str(frac).rjust(dec, '0').rstrip('0')}"



# ---------------------------------------------------------------- EIP-7702
ZERO_ADDR = '0x' + '00' * 20


def ecrecover(msg_hash: bytes, r: int, s: int, recid: int):
    """Pulihkan alamat penandatangan dari signature (untuk selftest/verifikasi)."""
    z = int.from_bytes(msg_hash, 'big')
    x = r + (recid // 2) * _N
    if x >= _P:
        return None
    # y dari x: y^2 = x^3 + 7 (mod p), p % 4 == 3
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if (y & 1) != (recid & 1):
        y = _P - y
    R = (x, y)
    # Q = r^-1 * (s*R - z*G)
    sR = _pt_mul(s, R)
    zG = _pt_mul(z % _N)
    neg_zG = (zG[0], (-zG[1]) % _P)
    Q = _pt_mul(pow(r, -1, _N), _pt_add(sR, neg_zG))
    pub = Q[0].to_bytes(32, 'big') + Q[1].to_bytes(32, 'big')
    addr = keccak_256(pub)[-20:]
    hexaddr = addr.hex()
    digest = keccak_256(hexaddr.encode()).hex()
    out = ''.join(c.upper() if int(digest[i], 16) >= 8 else c for i, c in enumerate(hexaddr))
    return '0x' + out


def sign_authorization(priv: bytes, chain_id: int, delegate: str, nonce: int):
    """Authorization EIP-7702: hash = keccak(0x05 || rlp([chainId, address, nonce]))."""
    addr_b = bytes.fromhex(delegate[2:])
    payload = rlp_encode([chain_id, addr_b, nonce])
    h = keccak_256(b'\x05' + payload)
    r, s, recid = ecdsa_sign(priv, h)
    return [chain_id, addr_b, nonce, recid, r, s], h


def sign_type4_tx(priv: bytes, chain_id: int, nonce: int, max_prio: int, max_fee: int,
                  gas_limit: int, to_addr: str, auth_list: list):
    """Transaksi tipe-4 (SetCode): hash = keccak(0x04 || rlp(payload))."""
    to_b = bytes.fromhex(to_addr[2:])
    payload = [chain_id, nonce, max_prio, max_fee, gas_limit, to_b, 0, b'', [], auth_list]
    h = keccak_256(b'\x04' + rlp_encode(payload))
    r, s, recid = ecdsa_sign(priv, h)
    signed = payload + [recid, r, s]
    return '0x04' + rlp_encode(signed).hex(), h


def get_delegation(rpc, address):
    """Kembalikan alamat delegate kalau wallet terdelegasi 7702, else None."""
    code = rpc.call('eth_getCode', [address, 'latest'])
    if code and code.lower().startswith('0xef0100') and len(code) >= 46:
        return '0x' + code[8:48]
    return None


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
APPROVAL_TOPIC = '0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925'
SCAN_BLOCKS = 100000

PERMIT2_ADDR = '0x000000000022D473030F116dDEE9F6B43aC78BA3'
APPROVAL_FOR_ALL_TOPIC = '0x' + keccak_256(b'ApprovalForAll(address,address,bool)').hex()
PERMIT2_APPROVAL_TOPIC = '0x' + keccak_256(b'Approval(address,address,address,uint160,uint48)').hex()

# ---------------------------------------------------------------- chain config
# slug -> (nama tampil, chainId, [RPC], blockscout base URL atau None, simbol gas)
PRESETS = {
    'base':         ('Base', 8453, ['https://base-rpc.publicnode.com', 'https://mainnet.base.org'], 'https://base.blockscout.com', 'ETH'),
    'base-sepolia': ('Base Sepolia', 84532, ['https://sepolia.base.org', 'https://base-sepolia-rpc.publicnode.com', 'https://base-sepolia.drpc.org'], 'https://base-sepolia.blockscout.com', 'ETH'),
    'ethereum':     ('Ethereum', 1, ['https://ethereum-rpc.publicnode.com', 'https://eth.drpc.org'], 'https://eth.blockscout.com', 'ETH'),
    'sepolia':      ('Sepolia', 11155111, ['https://ethereum-sepolia-rpc.publicnode.com', 'https://sepolia.drpc.org'], 'https://eth-sepolia.blockscout.com', 'ETH'),
    'bsc':          ('BSC', 56, ['https://bsc-rpc.publicnode.com', 'https://bsc-dataseed.bnbchain.org'], 'https://bsc.blockscout.com', 'BNB'),
    'bsc-testnet':  ('BSC Testnet', 97, ['https://bsc-testnet-rpc.publicnode.com', 'https://data-seed-prebsc-1-s1.bnbchain.org:8545'], None, 'tBNB'),
    'optimism':     ('Optimism', 10, ['https://optimism-rpc.publicnode.com', 'https://mainnet.optimism.io'], 'https://optimism.blockscout.com', 'ETH'),
    'arbitrum':     ('Arbitrum One', 42161, ['https://arbitrum-one-rpc.publicnode.com', 'https://arb1.arbitrum.io/rpc'], 'https://arbitrum.blockscout.com', 'ETH'),
    'polygon':      ('Polygon', 137, ['https://polygon-bor-rpc.publicnode.com', 'https://polygon-rpc.com'], 'https://polygon.blockscout.com', 'POL'),
    'avalanche':    ('Avalanche C-Chain', 43114, ['https://avalanche-c-chain-rpc.publicnode.com', 'https://api.avax.network/ext/bc/C/rpc'], 'https://avalanche.blockscout.com', 'AVAX'),
}
PRESET_ORDER = ['base', 'base-sepolia', 'ethereum', 'sepolia', 'bsc', 'bsc-testnet',
                'optimism', 'arbitrum', 'polygon', 'avalanche']

# Diisi oleh select_chain() sebelum main() jalan.
CHAIN_NAME = ''
CHAIN_ID = 0
RPC_URLS = []
BLOCKSCOUT_URL = None
NATIVE_SYMBOL = 'ETH'
SCAN_RPC_URLS = []  # seed buat dedupe chainlist; isinya RPC preset terpilih


def _apply_preset(slug):
    global CHAIN_NAME, CHAIN_ID, RPC_URLS, BLOCKSCOUT_URL, NATIVE_SYMBOL, SCAN_RPC_URLS
    name, cid, rpcs, bs, sym = PRESETS[slug]
    CHAIN_NAME, CHAIN_ID, RPC_URLS = name, cid, list(rpcs)
    BLOCKSCOUT_URL, NATIVE_SYMBOL = bs, sym
    SCAN_RPC_URLS = list(rpcs)
    return True


def _apply_custom(name, cid, rpc_url, blockscout):
    global CHAIN_NAME, CHAIN_ID, RPC_URLS, BLOCKSCOUT_URL, NATIVE_SYMBOL, SCAN_RPC_URLS
    CHAIN_NAME = name or f'Custom-{cid}'
    CHAIN_ID = cid
    RPC_URLS = [rpc_url]
    BLOCKSCOUT_URL = blockscout or None
    NATIVE_SYMBOL = 'koin gas'
    SCAN_RPC_URLS = [rpc_url]
    return True


def _read_chain_file():
    """chain.txt -> dict KEY=VALUE (baris # = komentar). None kalau tidak ada."""
    path = os.path.join(BASE_DIR, 'chain.txt')
    if not os.path.exists(path):
        return None
    cfg = {}
    for line in open(path, encoding='utf-8'):
        line = line.strip()
        if line and not line.startswith('#') and '=' in line:
            k, v = line.split('=', 1)
            cfg[k.strip().upper()] = v.strip()
    return cfg or None


# Daftar rencana jalan: list of ('preset', slug) atau ('custom', (name, cid, rpc, blockscout)).
# Mode 'all' = semua preset sekaligus (diisi select_chain).
# Mode AUTO: RUN_PLAN diisi belakangan oleh detect_delegated_chains().
RUN_PLAN = []
AUTO_MODE = False


def _apply_plan_entry(entry):
    kind, val = entry
    if kind == 'preset':
        return _apply_preset(val)
    name, cid, rpc_url, blockscout = val
    return _apply_custom(name, cid, rpc_url, blockscout)


def select_chain():
    """Urutan: --chain <slug|all|auto> / --all-chains / --auto > chain.txt > menu."""
    global RUN_PLAN, AUTO_MODE
    RUN_PLAN = []
    AUTO_MODE = False
    slug_arg = None
    if '--all-chains' in sys.argv:
        slug_arg = 'all'
    elif '--auto' in sys.argv:
        slug_arg = 'auto'
    elif '--chain' in sys.argv:
        slug_arg = sys.argv[sys.argv.index('--chain') + 1].strip().lower()
    if slug_arg is not None:
        if slug_arg == 'auto':
            AUTO_MODE = True
            return True
        if slug_arg == 'all':
            RUN_PLAN = [('preset', s) for s in PRESET_ORDER]
            return True
        if slug_arg in PRESETS:
            RUN_PLAN = [('preset', slug_arg)]
            return True
        print(f' slug chain tidak dikenal: {slug_arg}. Pilihan: {", ".join(PRESET_ORDER)}, all')
        return False
    cfg = _read_chain_file()
    if cfg:
        if cfg.get('CHAIN'):
            slug = cfg['CHAIN'].strip().lower()
            if slug == 'auto':
                AUTO_MODE = True
                return True
            if slug == 'all':
                RUN_PLAN = [('preset', s) for s in PRESET_ORDER]
                return True
            if slug in PRESETS:
                RUN_PLAN = [('preset', slug)]
                return True
            print(f' chain.txt: CHAIN={slug} tidak dikenal. Pilihan: {", ".join(PRESET_ORDER)}, all')
            return False
        if cfg.get('RPC_URL') and cfg.get('CHAIN_ID'):
            try:
                RUN_PLAN = [('custom', (cfg.get('NAME', ''), int(cfg['CHAIN_ID']),
                                        cfg['RPC_URL'], cfg.get('BLOCKSCOUT', '')))]
                return True
            except ValueError:
                print(' chain.txt: CHAIN_ID harus angka.')
                return False
    # Menu interaktif
    print('Pilih chain:')
    print('   0. AUTO - deteksi sendiri chain yang terdelegasi (disarankan)')
    for i, slug in enumerate(PRESET_ORDER, 1):
        name, cid, _, _, _ = PRESETS[slug]
        print(f'  {i:2}. {name} (chainId {cid})')
    print(f'  {len(PRESET_ORDER) + 1:2}. SEMUA chain preset sekaligus (loop)')
    print(f'  {len(PRESET_ORDER) + 2:2}. Custom (isi RPC + chainId manual)')
    try:
        pick = input('Nomor chain: ').strip()
        n = int(pick)
    except (ValueError, EOFError):
        print('Pilihan tidak valid. Isi chain.txt biar tidak ditanya lagi (lihat TUTORIAL.md).')
        return False
    if n == 0:
        AUTO_MODE = True
        return True
    if 1 <= n <= len(PRESET_ORDER):
        RUN_PLAN = [('preset', PRESET_ORDER[n - 1])]
        return True
    if n == len(PRESET_ORDER) + 1:
        RUN_PLAN = [('preset', s) for s in PRESET_ORDER]
        return True
    if n == len(PRESET_ORDER) + 2:
        try:
            rpc_url = input('RPC_URL (https://...): ').strip()
            cid = int(input('CHAIN_ID (angka): ').strip())
            name = input('Nama chain (bebas, boleh kosong): ').strip()
        except (ValueError, EOFError):
            print('Input custom tidak valid.')
            return False
        if not rpc_url.startswith('http'):
            print('RPC_URL tidak valid.')
            return False
        RUN_PLAN = [('custom', (name, cid, rpc_url, ''))]
        return True
    print('Nomor di luar daftar.')
    return False




def load_privkey():
    path = os.path.join(BASE_DIR, 'privatekey.txt')
    if not os.path.exists(path):
        print('File privatekey.txt TIDAK ADA. Bikin dulu: nano privatekey.txt, isi private key wallet-nya.')
        return None
    for line in open(path, encoding='utf-8'):
        line = line.strip()
        if line and not line.startswith('#'):
            return line
    print('privatekey.txt masih kosong. Isi private key wallet-nya (nano privatekey.txt).')
    return None


def load_sponsor():
    """sponsor.txt (opsional): private key wallet rescue yang bayar gas cabut delegasi."""
    path = os.path.join(BASE_DIR, 'sponsor.txt')
    if not os.path.exists(path):
        return None
    for line in open(path, encoding='utf-8'):
        line = line.strip()
        if line and not line.startswith('#'):
            return line
    return None


def find_rpc():
    for url in RPC_URLS:
        rpc = Rpc(url)
        try:
            cid = int(rpc.call('eth_chainId', []), 16)
            if cid == CHAIN_ID:
                return rpc, url
            print(f'  {url} -> chainId {cid} (bukan {CHAIN_NAME} {CHAIN_ID}), skip.')
        except Exception as e:
            print(f'  {url} -> gagal ({e}), coba berikutnya.')
    return None, None


def blockscout_candidates(address):
    """Daftar (token, spender) kandidat dari Blockscout API chain terpilih. Best-effort."""
    if not BLOCKSCOUT_URL:
        print('  Chain ini tidak punya Blockscout di preset - kandidat dari scan log saja.')
        return set()
    url = f'{BLOCKSCOUT_URL}/api/v2/addresses/{address}/token-approvals'
    out = set()
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'revoke-base-all/1.0', 'Accept': 'application/json'})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode())
        items = data.get('items', []) if isinstance(data, dict) else []
        for it in items:
            try:
                tok = it.get('token') or {}
                spn = it.get('spender') or {}
                t = tok.get('address_hash') or tok.get('address') or it.get('token_address')
                s = spn.get('address_hash') or spn.get('address') or it.get('spender_address')
                if t and s:
                    out.add((t, s))
            except Exception:
                continue
    except Exception as e:
        print(f'  Blockscout tidak bisa dihubungi ({e}) - lanjut scan log saja.')
    return out


def _quick_rpc(url):
    """Client RPC sekali-coba timeout pendek, khusus buat coba-coba scan."""
    class Q:
        def __init__(self, u):
            self.url = u
        def call(self, method, params):
            body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode()
            req = urllib.request.Request(self.url, data=body, headers={'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=10) as resp:
                out = json.loads(resp.read().decode())
            if 'error' in out and out['error']:
                raise RuntimeError(str(out['error'].get('message', out['error'])))
            return out['result']
    return Q(url)


def _scan_one_multi(rpc, address, chunk):
    """Satu RPC, satu lintasan blok: kumpulkan kandidat ERC-20, NFT, Permit2."""
    erc20, nft, permit2 = set(), set(), set()
    head = int(rpc.call('eth_blockNumber', []), 16)
    start = max(0, head - SCAN_BLOCKS)
    owner_topic = '0x' + '0' * 24 + address[2:].lower()
    cur = start
    while cur <= head:
        end = min(cur + chunk - 1, head)
        rng = {'fromBlock': hx(cur), 'toBlock': hx(end)}
        logs = rpc.call('eth_getLogs', [dict(rng, topics=[APPROVAL_TOPIC, owner_topic])]) or []
        for lg in logs:
            topics = lg.get('topics') or []
            if len(topics) >= 3:
                erc20.add((lg['address'], '0x' + topics[2][-40:]))
        logs = rpc.call('eth_getLogs', [dict(rng, topics=[APPROVAL_FOR_ALL_TOPIC, owner_topic])]) or []
        for lg in logs:
            topics = lg.get('topics') or []
            if len(topics) >= 3:
                nft.add((lg['address'], '0x' + topics[2][-40:]))
        logs = rpc.call('eth_getLogs', [dict(rng, address=PERMIT2_ADDR,
                                             topics=[PERMIT2_APPROVAL_TOPIC, owner_topic])]) or []
        for lg in logs:
            topics = lg.get('topics') or []
            if len(topics) >= 4:
                permit2.add(('0x' + topics[2][-40:], '0x' + topics[3][-40:]))
        cur = end + 1
    return erc20, nft, permit2


def _scan_via_multi(url, address):
    """Coba scan lewat satu RPC dengan chunk menurun. Return ((e, n, p), status)."""
    rpc = _quick_rpc(url)
    last = ''
    for chunk in (10000, 2000, 500):
        try:
            return _scan_one_multi(rpc, address, chunk), f'OK chunk {chunk}'
        except Exception as e:
            msg = str(e).lower()
            if 'specify an address' in msg or 'invalid params' in msg:
                return None, 'ditolak permanen'
            last = str(e)[:50]
    return None, f'gagal ({last})'


def _chainlist_fresh_urls():
    """Ambil daftar RPC terbaru buat CHAIN_ID terpilih dari chainlist.org."""
    try:
        req = urllib.request.Request('https://chainlist.org/rpcs.json', headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode())
        for chain in data:
            if chain.get('chainId') == CHAIN_ID:
                out = []
                for r in chain.get('rpc', []):
                    u = (r.get('url') or '').rstrip('/')
                    if u.startswith('https://') and '${' not in u and u not in SCAN_RPC_URLS:
                        out.append(u)
                return out
    except Exception:
        pass
    return []


def logscan_all(address):
    """Scan log Approval + ApprovalForAll + Permit2, rotasi RPC preset + Chainlist.
    Return (erc20_set, nft_set, permit2_set)."""
    tried = 0
    for url in SCAN_RPC_URLS:
        tried += 1
        res, status = _scan_via_multi(url, address)
        if res is not None:
            print(f'  Scan log berhasil lewat {url} ({status}).')
            return res
    print(f'  {tried} RPC preset gagal scan - coba daftar segar dari chainlist.org...')
    for url in _chainlist_fresh_urls()[:15]:
        res, status = _scan_via_multi(url, address)
        if res is not None:
            print(f'  Scan log berhasil lewat {url} ({status}).')
            return res
    print('  Semua RPC menolak scan log lebar - kandidat dari Blockscout saja.')
    return set(), set(), set()


def permit2_allowance(rpc, owner, token, spender):
    """Baca Permit2.allowance(owner, token, spender) -> (amount, expiration)."""
    data = selector('allowance(address,address,address)') + enc_addr(owner) + enc_addr(token) + enc_addr(spender)
    res = rpc.call('eth_call', [{'to': PERMIT2_ADDR, 'data': data}, 'latest'])
    if not res or res == '0x' or len(res) < 130:
        return 0, 0
    return int(res[2:66], 16), int(res[66:130], 16)


def permit2_deployed(rpc):
    try:
        code = rpc.call('eth_getCode', [PERMIT2_ADDR, 'latest'])
        return bool(code and code != '0x')
    except Exception:
        return False




def wait_receipt(rpc, txh, tries=40):
    for _ in range(tries):
        time.sleep(2)
        rc = rpc.call('eth_getTransactionReceipt', [txh])
        if rc:
            return int(rc['status'], 16)
    return None


def selftest():
    assert keccak_256(b'').hex() == 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
    test_priv = bytes.fromhex('ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80')
    test_addr = privkey_to_address(test_priv)
    assert test_addr.lower() == '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266'
    auth, ah = sign_authorization(test_priv, 8453, ZERO_ADDR, 7)
    assert ecrecover(ah, auth[4], auth[5], auth[3]).lower() == test_addr.lower()
    raw, th = sign_type4_tx(test_priv, 8453, 6, 10 ** 8, 10 ** 9, 100000, test_addr, [auth])
    assert raw.startswith('0x04')
    print('SELFTEST OK: keccak, alamat, authorization 7702, dan tx tipe-4 semua benar (terverifikasi ecrecover).')


def scan_chain(rpc, rpc_url, address, sponsor_addr):
    """Fase baca saja buat satu chain: delegasi + allowance + NFT + Permit2."""
    st = {'rpc': rpc, 'rpc_url': rpc_url, 'delegate': None, 'active': [],
          'nfts': [], 'permit2': [], 'bal': 0, 'sponsor_bal': 0,
          'delegasi_bisa': False, 'allowance_bisa': False, 'gas_price': 10 ** 7}
    print(f'\n########## {CHAIN_NAME} (chainId {CHAIN_ID}) via {rpc_url} ##########')
    bal = int(rpc.call('eth_getBalance', [address, 'latest']), 16)
    st['bal'] = bal
    print(f'Saldo gas: {fmt_amount(bal, 18)} {NATIVE_SYMBOL}')
    if bal == 0:
        print(f'CATATAN: saldo 0 - yang bayar wallet sendiri di chain ini akan GAGAL.')

    delegate = get_delegation(rpc, address)
    st['delegate'] = delegate
    if delegate:
        print(f'[1] Delegasi 7702: TERDELEGASI ke {delegate} -> akan dicabut.')
    else:
        print('[1] Delegasi 7702: polos, tidak ada yang dicabut.')

    print('[2] Mencari allowance ERC-20 aktif...')
    cand_e, cand_n, cand_p = logscan_all(address)
    cand = blockscout_candidates(address) | cand_e
    for token, spender in sorted(cand):
        try:
            val = call_uint(rpc, token, selector('allowance(address,address)') + enc_addr(address) + enc_addr(spender))
        except Exception:
            continue
        if val > 0:
            sym = token_symbol(rpc, token)
            dec = token_decimals(rpc, token)
            st['active'].append((token, spender, val, sym, dec))
            tag = ' (spender = Permit2)' if spender.lower() == PERMIT2_ADDR.lower() else ''
            print(f'  - {sym} ({token})')
            print(f'    spender {spender} - allowance: {fmt_amount(val, dec)}{tag}')
    if not st['active']:
        print('  Tidak ada allowance ERC-20 aktif yang ditemukan.')

    print('[3] Mencari approval NFT (setApprovalForAll) aktif...')
    for coll, oper in sorted(cand_n):
        try:
            ok = call_uint(rpc, coll, selector('isApprovedForAll(address,address)') + enc_addr(address) + enc_addr(oper))
        except Exception:
            continue
        if ok:
            st['nfts'].append((coll, oper))
            print(f'  - koleksi {coll} - operator {oper} - MASIH APPROVED')
    if not st['nfts']:
        print('  Tidak ada approval NFT aktif yang ditemukan.')

    print('[4] Mencari allowance Permit2 internal...')
    now = int(time.time())
    for token, spender in sorted(cand_p):
        try:
            amount, expiration = permit2_allowance(rpc, address, token, spender)
        except Exception:
            continue
        if amount > 0 and expiration > now:
            sym = token_symbol(rpc, token)
            st['permit2'].append((token, spender, amount, sym))
            print(f'  - {sym} ({token}) - spender {spender} - amount {amount}')
    if not st['permit2']:
        print('  Tidak ada allowance Permit2 internal yang aktif.')

    if sponsor_addr:
        sbal = int(rpc.call('eth_getBalance', [sponsor_addr, 'latest']), 16)
        st['sponsor_bal'] = sbal
        print(f'Saldo sponsor: {fmt_amount(sbal, 18)} {NATIVE_SYMBOL}' +
              (' - SPONSOR KOSONG, cabut delegasi akan gagal.' if sbal == 0 else ''))

    try:
        st['gas_price'] = int(rpc.call('eth_gasPrice', []), 16)
    except Exception:
        pass
    gas_price = st['gas_price']
    est_gas = (100000 if delegate else 0) + 60000 * (len(st['active']) + len(st['nfts']) + len(st['permit2']))
    est_fee = est_gas * gas_price
    payer_bal = None
    if delegate:
        payer_bal = st['sponsor_bal'] if sponsor_addr else bal
    print(f'--- Rencana {CHAIN_NAME}: delegasi {"DICABUT" if delegate else "-"}, '
          f'{len(st["active"])} allowance, {len(st["nfts"])} NFT approval, '
          f'{len(st["permit2"])} Permit2 ---')
    print(f'Estimasi fee: ~{fmt_amount(est_fee, 18)} {NATIVE_SYMBOL} '
          f'(gas {est_gas} x {gas_price / 10**9:.4f} gwei, perkiraan kasar)')
    st['delegasi_bisa'] = bool(delegate) and (payer_bal or 0) > 0
    st['allowance_bisa'] = (bool(st['active']) or bool(st['nfts']) or bool(st['permit2'])) and bal > 0
    st['actionable'] = bool(delegate) or bool(st['active']) or bool(st['nfts']) or bool(st['permit2'])
    if delegate and not st['delegasi_bisa']:
        print('CATATAN: pembayar gas cabut delegasi saldo 0 di chain ini - delegasi akan DISKIP.')
    if (st['active'] or st['nfts'] or st['permit2']) and not st['allowance_bisa']:
        print('CATATAN: saldo wallet 0 di chain ini - allowance/NFT/Permit2 akan DISKIP.')
    return st


def execute_chain(st, priv, sponsor_priv, sponsor_addr, address):
    """Eksekusi rencana satu chain. Return (ok, fail)."""
    rpc = st['rpc']
    gas_price = st['gas_price']
    print(f'\n----- Eksekusi {CHAIN_NAME} -----')
    nonce = int(rpc.call('eth_getTransactionCount', [address, 'latest']), 16)
    ok = fail = 0

    if st['delegate'] and not st['delegasi_bisa']:
        print('  Delegasi: DISKIP (pembayar gas saldo 0).')
    if st['delegate'] and st['delegasi_bisa']:
        try:
            blk = rpc.call('eth_getBlockByNumber', ['latest', False])
            base_fee = int(blk['baseFeePerGas'], 16)
            try:
                prio = int(rpc.call('eth_maxPriorityFeePerGas', []), 16)
            except Exception:
                prio = gas_price
            max_fee = base_fee * 2 + prio
            if sponsor_priv:
                auth, _ = sign_authorization(priv, CHAIN_ID, ZERO_ADDR, nonce)
                s_nonce = int(rpc.call('eth_getTransactionCount', [sponsor_addr, 'latest']), 16)
                raw, _ = sign_type4_tx(sponsor_priv, CHAIN_ID, s_nonce, prio, max_fee, 100000, address, [auth])
            else:
                auth, _ = sign_authorization(priv, CHAIN_ID, ZERO_ADDR, nonce + 1)
                raw, _ = sign_type4_tx(priv, CHAIN_ID, nonce, prio, max_fee, 100000, address, [auth])
            txh = rpc.call('eth_sendRawTransaction', [raw])
            print(f'  Delegasi: tx {txh} (menunggu...)')
            if wait_receipt(rpc, txh) == 1 and get_delegation(rpc, address) is None:
                print('    OK - delegasi bersih, wallet polos lagi.')
                ok += 1
            else:
                print('    GAGAL / belum bersih - cek manual.')
                fail += 1
            nonce += 1
        except Exception as e:
            print(f'  Delegasi GAGAL: {e}')
            fail += 1

    for token, spender, val, sym, dec in st['active']:
        try:
            data = bytes.fromhex((selector('approve(address,uint256)') + enc_addr(spender) + enc_uint(0))[2:])
            raw = sign_legacy_tx(priv, CHAIN_ID, nonce, gas_price, 60000, token, data)
            txh = rpc.call('eth_sendRawTransaction', [raw])
            print(f'  {sym}: tx {txh} (menunggu...)')
            status = wait_receipt(rpc, txh)
            left = None
            try:
                left = call_uint(rpc, token, selector('allowance(address,address)') + enc_addr(address) + enc_addr(spender))
            except Exception:
                pass
            if status == 1 and left == 0:
                print('    OK - allowance sudah 0.')
                ok += 1
            else:
                print(f'    Status receipt={status}, allowance tersisa={left} - cek manual.')
                fail += 1
            nonce += 1
        except Exception as e:
            print(f'  {sym} GAGAL: {e}')
            fail += 1
            nonce += 1

    for coll, oper in st['nfts']:
        try:
            data = bytes.fromhex((selector('setApprovalForAll(address,bool)') + enc_addr(oper) + enc_uint(0))[2:])
            raw = sign_legacy_tx(priv, CHAIN_ID, nonce, gas_price, 60000, coll, data)
            txh = rpc.call('eth_sendRawTransaction', [raw])
            print(f'  NFT {coll} operator {oper}: tx {txh} (menunggu...)')
            status = wait_receipt(rpc, txh)
            left = None
            try:
                left = call_uint(rpc, coll, selector('isApprovedForAll(address,address)') + enc_addr(address) + enc_addr(oper))
            except Exception:
                pass
            if status == 1 and left == 0:
                print('    OK - approval NFT sudah dicabut.')
                ok += 1
            else:
                print(f'    Status receipt={status}, isApprovedForAll={left} - cek manual.')
                fail += 1
            nonce += 1
        except Exception as e:
            print(f'  NFT {coll} GAGAL: {e}')
            fail += 1
            nonce += 1

    for token, spender, amount, sym in st['permit2']:
        try:
            data = bytes.fromhex((selector('approve(address,address,uint160,uint48)') +
                                  enc_addr(token) + enc_addr(spender) + enc_uint(0) + enc_uint(0))[2:])
            raw = sign_legacy_tx(priv, CHAIN_ID, nonce, gas_price, 60000, PERMIT2_ADDR, data)
            txh = rpc.call('eth_sendRawTransaction', [raw])
            print(f'  Permit2 {sym}: tx {txh} (menunggu...)')
            status = wait_receipt(rpc, txh)
            left = None
            try:
                left, _exp = permit2_allowance(rpc, address, token, spender)
            except Exception:
                pass
            if status == 1 and left == 0:
                print('    OK - allowance Permit2 sudah 0.')
                ok += 1
            else:
                print(f'    Status receipt={status}, amount tersisa={left} - cek manual.')
                fail += 1
            nonce += 1
        except Exception as e:
            print(f'  Permit2 {sym} GAGAL: {e}')
            fail += 1
            nonce += 1

    return ok, fail


def detect_delegated_chains(address):
    """Mode AUTO: cek delegasi di semua chain preset (baca code + saldo saja,
    cepat). RUN_PLAN diisi hanya chain yang terdelegasi."""
    global RUN_PLAN
    print('\nMode AUTO: mengecek delegasi wallet di semua chain preset...')
    hits = []
    for slug in PRESET_ORDER:
        _apply_preset(slug)
        rpc, _url = find_rpc()
        if rpc is None:
            print(f'  {CHAIN_NAME}: semua RPC gagal - dilewati, tidak bisa dipastikan.')
            continue
        try:
            delegate = get_delegation(rpc, address)
            bal = int(rpc.call('eth_getBalance', [address, 'latest']), 16)
        except Exception as e:
            print(f'  {CHAIN_NAME}: gagal cek ({e}) - dilewati.')
            continue
        if delegate:
            print(f'  {CHAIN_NAME}: TERDELEGASI ke {delegate} - saldo {fmt_amount(bal, 18)} {NATIVE_SYMBOL}')
            hits.append(('preset', slug))
        else:
            print(f'  {CHAIN_NAME}: polos')
    RUN_PLAN = hits
    return hits


def main():
    if '--selftest' in sys.argv:
        selftest()
        return
    print('==============================================')
    print('  REVOKE ALL - SEMUA CHAIN EVM (v2.2)')
    print('  1. Cabut delegasi EIP-7702')
    print('  2. Revoke semua allowance ERC-20 aktif')
    print('  3. Revoke approval NFT (setApprovalForAll)')
    print('  4. Revoke allowance Permit2')
    print('  Sekali jalan. Private key dari privatekey.txt')
    print('==============================================\n')

    if not select_chain():
        return
    multi = len(RUN_PLAN) > 1
    if multi:
        print(f'Mode SEMUA CHAIN: {len(RUN_PLAN)} chain preset akan discan.\n')

    raw_key = load_privkey()
    if not raw_key:
        return
    kh = raw_key[2:] if raw_key.startswith('0x') else raw_key
    try:
        priv = bytes.fromhex(kh)
        assert len(priv) == 32
        address = privkey_to_address(priv)
    except Exception:
        print('Private key di privatekey.txt tidak valid.')
        return
    print(f'Wallet: {address}')

    sponsor_priv = sponsor_addr = None
    if os.path.exists(os.path.join(BASE_DIR, 'sponsor.txt')) and not load_sponsor():
        print('Info: sponsor.txt ada tapi belum diisi key valid - mode sponsor MATI.')
    raw_sponsor = load_sponsor()
    if raw_sponsor:
        sk = raw_sponsor[2:] if raw_sponsor.startswith('0x') else raw_sponsor
        try:
            sp = bytes.fromhex(sk)
            assert len(sp) == 32
            sponsor_priv, sponsor_addr = sp, privkey_to_address(sp)
            if sponsor_addr.lower() == address.lower():
                sponsor_priv = sponsor_addr = None
                print('sponsor.txt isinya wallet yang sama - mode sponsor dimatikan (self-sponsored).')
            else:
                print(f'Wallet sponsor (rescue): {sponsor_addr} - dia yang bayar gas cabut delegasi.')
        except Exception:
            print('sponsor.txt ada tapi key-nya tidak valid - mode sponsor dimatikan.')
            sponsor_priv = sponsor_addr = None

    if AUTO_MODE:
        if not detect_delegated_chains(address):
            print('\nWallet TIDAK terdelegasi di chain preset mana pun.')
            print('Mau tetap sapu allowance di semua chain? Jalanin: python3 revoke_all.py --all-chains')
            print('Delegasinya di chain di luar preset? Pakai mode custom di chain.txt.')
            return
        print(f'\nMode AUTO: {len(RUN_PLAN)} chain terdelegasi akan diproses full.')

    # ---- Fase 1: scan semua chain terpilih (baca saja)
    states = []
    for entry in RUN_PLAN:
        _apply_plan_entry(entry)
        print(f'\nMencari RPC {CHAIN_NAME} yang hidup...')
        rpc, rpc_url = find_rpc()
        if rpc is None:
            print(f'Semua RPC {CHAIN_NAME} gagal - chain ini DISKIP.')
            continue
        try:
            st = scan_chain(rpc, rpc_url, address, sponsor_addr)
        except Exception as e:
            print(f'Scan {CHAIN_NAME} gagal di tengah jalan ({e}) - chain ini DISKIP, lanjut chain berikutnya.')
            continue
        st['entry'] = entry
        st['chain_name'] = CHAIN_NAME
        states.append(st)

    if not states:
        print('\nTidak ada chain yang berhasil discan. Cek koneksi internet, jalankan lagi.')
        return

    print('\n================ RINGKASAN ================')
    any_action = False
    for st in states:
        if st['actionable']:
            any_action = True
            print(f'{st["chain_name"]}: delegasi {"ADA" if st["delegate"] else "-"}, '
                  f'{len(st["active"])} allowance, {len(st["nfts"])} NFT, {len(st["permit2"])} Permit2')
        else:
            print(f'{st["chain_name"]}: bersih')
    if not any_action:
        print('\nWallet sudah bersih di semua chain yang discan. Selesai.')
        return

    print('\nEksekusi per chain: delegasi (gas sponsor/wallet sendiri), lalu allowance,')
    print('NFT approval, dan Permit2 (gas selalu dari wallet sendiri). Item di chain')
    print('yang saldo pembayarnya 0 akan DISKIP otomatis, sisanya tetap jalan.')
    try:
        go = input('Ketik REVOKE (huruf besar) untuk eksekusi semua: ').strip()
    except EOFError:
        go = ''
    if go != 'REVOKE':
        print('Tidak dikirim. Keluar aman.')
        return

    # ---- Fase 2: eksekusi per chain
    tot_ok = tot_fail = 0
    for st in states:
        if not st['actionable']:
            continue
        _apply_plan_entry(st['entry'])
        try:
            ok, fail = execute_chain(st, priv, sponsor_priv, sponsor_addr, address)
        except Exception as e:
            print(f'Eksekusi {st["chain_name"]} berhenti di tengah ({e}) - lanjut chain berikutnya.')
            ok, fail = 0, 1
        tot_ok += ok
        tot_fail += fail

    print(f'\nSelesai semua chain. Berhasil: {tot_ok}, gagal: {tot_fail}.')
    print('Verifikasi ulang: jalankan tool ini lagi - harusnya tampil bersih semua.')


if __name__ == '__main__':
    main()
