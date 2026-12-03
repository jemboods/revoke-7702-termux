#!/usr/bin/env python3
"""
Revoke EIP-7702 for Termux - v1.0 (Python, TANPA library tambahan)

Cabut delegasi EIP-7702 (tempelan kode smart account) dari wallet EOA,
kembali polos. Support BULK: banyak wallet sekaligus.

Cara kerja:
  - Chain dibaca dari chain.txt (RPC_URL + CHAIN_ID), default contoh Base.
  - Private key dibaca dari privatekey.txt: SATU key per baris,
    boleh banyak baris = banyak wallet diproses sekaligus.
  - Tool cek eth_getCode tiap wallet: yang terdelegasi tampil alamat
    delegate-nya (kode wallet diawali 0xef0100 + alamat delegate).
  - Revoke = transaksi tipe-4 (EIP-7702) berisi authorization yang
    ditandatangani wallet itu sendiri dengan alamat delegate = alamat
    nol (0x0000...0). Itu cara resmi membersihkan delegasi.
  - Kamu pilih nomornya, ketik REVOKE, baru tx dikirim satu-satu.

Hanya Python standard library: keccak-256, ECDSA secp256k1, RLP, dan
tanda tangan transaksi (termasuk tipe-4) ditulis sendiri di file ini.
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


def load_chain_file():
    path = os.path.join(BASE_DIR, 'chain.txt')
    if not os.path.exists(path):
        print('File chain.txt TIDAK ADA. Bikin dulu dari contoh di PANDUAN.md.')
        return None
    cfg = {}
    for line in open(path, encoding='utf-8'):
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        k, v = line.split('=', 1)
        cfg[k.strip().upper()] = v.strip()
    if not cfg.get('RPC_URL'):
        print('chain.txt belum diisi: RPC_URL masih kosong. Edit chain.txt dulu (nano chain.txt).')
        return None
    return cfg


def load_privkeys():
    """privatekey.txt: satu private key per baris (boleh banyak wallet)."""
    path = os.path.join(BASE_DIR, 'privatekey.txt')
    if not os.path.exists(path):
        print('File privatekey.txt TIDAK ADA. Bikin dulu: nano privatekey.txt, isi private key (satu per baris).')
        return []
    keys = []
    for line in open(path, encoding='utf-8'):
        line = line.strip()
        if line and not line.startswith('#'):
            keys.append(line)
    if not keys:
        print('privatekey.txt masih kosong. Isi private key kamu, satu per baris (nano privatekey.txt).')
    return keys


def selftest():
    assert keccak_256(b'').hex() == 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
    test_priv = bytes.fromhex('ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80')
    test_addr = privkey_to_address(test_priv)
    assert test_addr.lower() == '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266'
    # authorization revoke (delegate = alamat nol), verifikasi penandatangan
    auth, ah = sign_authorization(test_priv, 8453, ZERO_ADDR, 7)
    r, s, recid = auth[4], auth[5], auth[3]
    assert ecrecover(ah, r, s, recid).lower() == test_addr.lower()
    # transaksi tipe-4 berisi authorization itu, verifikasi sender
    raw, th = sign_type4_tx(test_priv, 8453, 6, 10 ** 8, 10 ** 9, 100000, test_addr, [auth])
    assert raw.startswith('0x04')
    # ambil r/s/recid dari hasil sign terakhir lewat sign ulang deterministik
    payload = [8453, 6, 10 ** 8, 10 ** 9, 100000, bytes.fromhex(test_addr[2:]), 0, b'', [], [auth]]
    h2 = keccak_256(b'\x04' + rlp_encode(payload))
    r2, s2, recid2 = ecdsa_sign(test_priv, h2)
    assert ecrecover(h2, r2, s2, recid2).lower() == test_addr.lower()
    print('SELFTEST OK: keccak, alamat, authorization 7702, dan tx tipe-4 semua benar (terverifikasi ecrecover).')


def main():
    if '--selftest' in sys.argv:
        selftest()
        return
    print('==============================================')
    print('  REVOKE EIP-7702 — cabut delegasi smart account')
    print('  Chain dibaca dari chain.txt')
    print('  Private key dibaca dari privatekey.txt')
    print('  (satu key per baris — banyak baris = bulk)')
    print('  Kamu cuma perlu: pilih nomor, ketik REVOKE.')
    print('==============================================\n')

    cfg = load_chain_file()
    if cfg is None:
        return
    rpc_url = cfg['RPC_URL']
    want_cid = int(cfg['CHAIN_ID']) if cfg.get('CHAIN_ID') else None
    rpc = Rpc(rpc_url)
    try:
        chain_id = int(rpc.call('eth_chainId', []), 16)
    except Exception as e:
        print('Gagal konek ke RPC:', e)
        return
    print(f'Terhubung: chainId {chain_id} — RPC {rpc_url}')
    if want_cid and chain_id != want_cid:
        print(f'PERINGATAN: chainId RPC ({chain_id}) beda dari CHAIN_ID di chain.txt ({want_cid}). Berhenti demi keamanan.')
        return

    raw_keys = load_privkeys()
    if not raw_keys:
        return
    wallets = []
    for i, k in enumerate(raw_keys, 1):
        kh = k[2:] if k.startswith('0x') else k
        try:
            priv = bytes.fromhex(kh)
            assert len(priv) == 32
            wallets.append((priv, privkey_to_address(priv)))
        except Exception:
            print(f'Baris key ke-{i} di privatekey.txt tidak valid, dilewati.')
    if not wallets:
        print('Tidak ada private key valid. Keluar.')
        return

    print(f'\nCek delegasi {len(wallets)} wallet...')
    delegated = []
    for priv, address in wallets:
        try:
            bal = int(rpc.call('eth_getBalance', [address, 'latest']), 16)
            target = get_delegation(rpc, address)
        except Exception as e:
            print(f'  {address} — GAGAL cek ({e}), dilewati.')
            continue
        if target:
            print(f'  {address} — TERDELEGASI ke {target} | saldo gas: {fmt_amount(bal, 18)}')
            delegated.append((priv, address, target, bal))
        else:
            print(f'  {address} — polos (tidak ada delegasi), aman, dilewati.')

    if not delegated:
        print('\nTidak ada wallet yang terdelegasi 7702. Tidak ada yang perlu direvoke.')
        return

    print(f'\n=== WALLET TERDELEGASI: {len(delegated)} ===')
    for i, (_, address, target, bal) in enumerate(delegated, 1):
        print(f'{i}. {address}')
        print(f'   delegate: {target} | saldo gas: {fmt_amount(bal, 18)}')
    sel = input('\nRevoke nomor berapa? (contoh: all / 1,3 / Enter = batal): ').strip()
    if not sel:
        print('Dibatalkan, tidak ada tx dikirim.')
        return
    if sel.lower() == 'all':
        chosen = delegated
    else:
        idx = []
        for s in sel.split(','):
            try:
                i = int(s.strip()) - 1
                if 0 <= i < len(delegated):
                    idx.append(i)
            except ValueError:
                pass
        chosen = [delegated[i] for i in idx]
    if not chosen:
        print('Tidak ada pilihan valid. Keluar.')
        return

    print('\n--- CEK SEBELUM EKSEKUSI ---')
    print(f'Chain  : chainId {chain_id}')
    print(f'RPC    : {rpc_url}')
    print(f'Jumlah : {len(chosen)} wallet akan direvoke delegasinya (delegate -> alamat nol)')
    go = input('Kalau sudah benar, ketik REVOKE (huruf besar) untuk kirim: ').strip()
    if go != 'REVOKE':
        print('Tidak dikirim. Keluar aman.')
        return

    # Fee EIP-1559 dari blok terakhir
    try:
        blk = rpc.call('eth_getBlockByNumber', ['latest', False])
        base_fee = int(blk['baseFeePerGas'], 16)
    except Exception:
        base_fee = 10 ** 8
    try:
        prio = int(rpc.call('eth_maxPriorityFeePerGas', []), 16)
    except Exception:
        prio = 10 ** 8
    max_fee = base_fee * 2 + prio

    ok = fail = 0
    for priv, address, target, bal in chosen:
        try:
            nonce = int(rpc.call('eth_getTransactionCount', [address, 'latest']), 16)
            # Self-sponsored: authority == sender, jadi nonce authorization = nonce tx + 1
            auth, _ = sign_authorization(priv, chain_id, ZERO_ADDR, nonce + 1)
            gas = 100000
            try:
                est = rpc.call('eth_estimateGas', [{
                    'from': address, 'to': address,
                    'authorizationList': [{'chainId': hex(chain_id), 'address': ZERO_ADDR,
                                           'nonce': hex(nonce + 1), 'yParity': hex(auth[3]),
                                           'r': hex(auth[4]), 's': hex(auth[5])}],
                }])
                gas = int(int(est, 16) * 1.3) + 5000
            except Exception:
                pass
            raw, _ = sign_type4_tx(priv, chain_id, nonce, prio, max_fee, gas, address, [auth])
            txh = rpc.call('eth_sendRawTransaction', [raw])
            print(f'  {address} tx {txh} (menunggu konfirmasi...)')
            status = None
            for _ in range(40):
                time.sleep(2)
                rc = rpc.call('eth_getTransactionReceipt', [txh])
                if rc:
                    status = int(rc['status'], 16)
                    break
            if status == 1:
                after = get_delegation(rpc, address)
                if after is None:
                    print('    OK — delegasi sudah bersih, wallet polos lagi.')
                    ok += 1
                else:
                    print(f'    Tx sukses tapi kode masih terdelegasi ke {after} — cek manual.')
                    fail += 1
            else:
                print('    Status receipt tidak sukses / timeout.')
                fail += 1
        except Exception as e:
            print(f'  {address} GAGAL: {e}')
            fail += 1
    print(f'\nSelesai. Berhasil: {ok}, gagal: {fail}.')
    print('Verifikasi ulang: jalankan tool ini lagi — wallet yang berhasil harus tampil "polos".')


if __name__ == '__main__':
    main()
