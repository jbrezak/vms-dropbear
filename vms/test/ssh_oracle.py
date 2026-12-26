"""Paramiko additions the VMS tests need: the chacha20-poly1305@openssh.com cipher, the sntrup761x25519 key exchange,
transport configuration and a rekey counter.

Copyright (c) 2026 jbrezak, under the same licence as Dropbear (see LICENSE); written with the help of an AI coding agent. It is an implementation independent of the VMS code, which
is what makes it useful as a check. sntrup761 needs liboqs with its Python bindings (see requirements.txt); nothing else does.
"""
import hashlib
import struct
import sys
import paramiko
from paramiko.message import Message
from paramiko.ssh_exception import SSHException
from paramiko.common import byte_chr, byte_ord, xffffffff
from paramiko.packet import Packetizer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers.algorithms import ChaCha20
from cryptography.hazmat.primitives.poly1305 import Poly1305

VERBOSE = bool(__import__("os").environ.get("VAXTEST_VERBOSE"))
_CC20_POLY_NAME = "chacha20-poly1305@openssh.com"


class _ChaCha20Poly1305Engine:
    """Chacha20-poly1305 engine called by Paramiko's AEAD path and our override."""

    def __init__(self, key_64b):
        if len(key_64b) != 64:
            raise ValueError("chacha20-poly1305 requires a 64-byte key")
        self._K2 = key_64b[0:32]   # main data key
        self._K1 = key_64b[32:64]  # length key

    def _keystream(self, key32, counter, seqno, nbytes):
        # 16-byte nonce: counter_LE(4) + 8 zeros + seqno_BE(4)
        nonce16 = struct.pack('<I', counter) + b'\x00' * 8 + struct.pack('>I', seqno & 0xFFFFFFFF)
        alg = ChaCha20(key32, nonce16)
        enc = Cipher(alg, mode=None).encryptor()
        return enc.update(b'\x00' * nbytes)

    def _poly1305_otk(self, seqno):
        # Generate one-time key: K_2, counter=0, take first 32 of 64-byte stream
        return self._keystream(self._K2, 0, seqno, 64)[:32]

    def encrypt_length(self, seqno, plaintext_4b):
        ks = self._keystream(self._K1, 0, seqno, 4)
        return bytes(a ^ b for a, b in zip(plaintext_4b, ks))

    def decrypt_length(self, seqno, enc_4b):
        return self.encrypt_length(seqno, enc_4b)  # XOR is symmetric

    def encrypt_payload(self, seqno, plaintext):
        if not plaintext:
            return b""
        ks = self._keystream(self._K2, 1, seqno, len(plaintext))
        return bytes(a ^ b for a, b in zip(plaintext, ks))

    def decrypt_payload(self, seqno, ciphertext):
        return self.encrypt_payload(seqno, ciphertext)  # symmetric

    def compute_mac(self, seqno, enc_len_4b, enc_payload):
        otk = self._poly1305_otk(seqno)
        p = Poly1305(otk)
        p.update(enc_len_4b + enc_payload)
        return p.finalize()

    def verify_mac(self, seqno, enc_len_4b, enc_payload, tag_16b):
        otk = self._poly1305_otk(seqno)
        p = Poly1305(otk)
        p.update(enc_len_4b + enc_payload)
        try:
            p.verify(tag_16b)
            return True
        except Exception:
            return False


class _ChaCha20Poly1305Packetizer(Packetizer):
    """Packetizer subclass that adds chacha20-poly1305@openssh.com support.

    For all other ciphers the parent class handles everything unchanged.
    """

    # Accessor helpers — name-mangled private attrs of the parent class.
    def _cc20_out(self):
        e = self._Packetizer__block_engine_out
        return e if isinstance(e, _ChaCha20Poly1305Engine) else None

    def _cc20_in(self):
        e = self._Packetizer__block_engine_in
        return e if isinstance(e, _ChaCha20Poly1305Engine) else None

    def send_message(self, data):
        cc20 = self._cc20_out()
        if cc20 is None:
            return super().send_message(data)

        # --- custom chacha20-poly1305 send path ---
        data = data.asbytes()
        self._Packetizer__write_lock.acquire()
        try:
            if self._Packetizer__compress_engine_out is not None:
                data = self._Packetizer__compress_engine_out(data)

            packet = self._build_packet(data)   # length(4) + padding_len(1) + data + padding
            seqno  = self._Packetizer__sequence_number_out

            enc_len = cc20.encrypt_length(seqno, packet[:4])
            enc_pay = cc20.encrypt_payload(seqno, packet[4:])
            tag     = cc20.compute_mac(seqno, enc_len, enc_pay)

            out = enc_len + enc_pay + tag

            next_seq = (seqno + 1) & xffffffff
            if next_seq == 0 and not self._initial_kex_done:
                raise SSHException("Sequence number rolled over during initial kex!")
            self._Packetizer__sequence_number_out = next_seq
            self.write_all(out)

            self._Packetizer__sent_bytes   += len(out)
            self._Packetizer__sent_packets += 1
            if (
                self._Packetizer__sent_packets >= self.REKEY_PACKETS
                or self._Packetizer__sent_bytes >= self.REKEY_BYTES
            ) and not self._Packetizer__need_rekey:
                self._trigger_rekey()
        finally:
            self._Packetizer__write_lock.release()

    def read_message(self):
        cc20 = self._cc20_in()
        if cc20 is None:
            return super().read_message()

        # --- custom chacha20-poly1305 receive path ---
        seqno = self._Packetizer__sequence_number_in

        enc_len = self.read_all(4, check_rekey=True)
        dec_len = cc20.decrypt_length(seqno, enc_len)
        packet_size = struct.unpack(">I", dec_len)[0]

        if packet_size > 32768:
            raise SSHException(
                "Invalid packet size {:d}".format(packet_size)
            )

        enc_pay_and_tag = self.read_all(packet_size + 16, check_rekey=False)
        enc_pay = enc_pay_and_tag[:packet_size]
        tag     = enc_pay_and_tag[packet_size:]

        if not cc20.verify_mac(seqno, enc_len, enc_pay, tag):
            raise SSHException("Poly1305 MAC mismatch")

        packet = cc20.decrypt_payload(seqno, enc_pay)
        # packet = padding_len(1) + payload(includes cmd byte) + random_padding

        if self._Packetizer__compress_engine_in is not None:
            # decompress everything after the padding_len byte
            padding = byte_ord(packet[0])
            raw = packet[1 : packet_size - padding]
            payload = self._Packetizer__compress_engine_in(raw)
        else:
            padding = byte_ord(packet[0])
            payload = packet[1 : packet_size - padding]

        msg        = Message(payload[1:])
        msg.seqno  = seqno
        next_seq   = (seqno + 1) & xffffffff
        if next_seq == 0 and not self._initial_kex_done:
            raise SSHException("Sequence number rolled over during initial kex!")
        self._Packetizer__sequence_number_in = next_seq

        self._Packetizer__received_bytes   += 4 + len(enc_pay_and_tag)
        self._Packetizer__received_packets += 1
        if (
            self._Packetizer__received_packets >= self.REKEY_PACKETS
            or self._Packetizer__received_bytes >= self.REKEY_BYTES
        ) and not self._Packetizer__need_rekey:
            self._Packetizer__received_bytes_overflow   = 0
            self._Packetizer__received_packets_overflow = 0
            self._trigger_rekey()

        return byte_ord(payload[0]), msg


# ---------------------------------------------------------------------------
# sntrup761x25519-sha512@openssh.com  —  custom Paramiko KEX class
# ---------------------------------------------------------------------------
#
# Wire format per draft-kampanakis-curdle-ssh-pq-ke-01 / OpenSSH:
#
#   C→S  SSH_MSG_KEX_ECDH_INIT  (type 30):
#          string  Q_C = sntrup761_pk (1158 B) || x25519_pk (32 B)
#
#   S→C  SSH_MSG_KEX_ECDH_REPLY (type 31):
#          string  K_S = server host-key blob
#          string  Q_S = sntrup761_ct (1039 B) || server_x25519_pk (32 B)
#          string  sig = host-key signature over H
#
#   Shared secret:
#          sntrup_ss = sntrup761_decap(ct, client_sk)     # 32 B
#          x25519_ss = x25519(client_sk, server_pk)       # 32 B
#          K         = SHA-512(sntrup_ss || x25519_ss)    # 64 B → mpint
#
#   Exchange hash H = SHA-512(V_C||V_S||I_C||I_S||K_S||Q_C||Q_S||K)

_SNTRUP_NAME      = "sntrup761x25519-sha512@openssh.com"
_SNTRUP761_PK_LEN = 1158   # sntrup761 public key bytes
_SNTRUP761_CT_LEN = 1039   # sntrup761 ciphertext bytes
_X25519_LEN       = 32     # X25519 raw key / shared secret bytes

# Reuse the ECDH message type numbers (same as curve25519 / ECDH-NIST)
_MSG_KEXECDH_INIT, _MSG_KEXECDH_REPLY = range(30, 32)
c_MSG_KEXECDH_INIT = byte_chr(30)


class KexSntrupX25519:
    """Client-only KEX handler for sntrup761x25519-sha512@openssh.com."""

    name = _SNTRUP_NAME
    hash_algo = hashlib.sha512

    def __init__(self, transport):
        self.transport   = transport
        self._kem        = None   # oqs.KeyEncapsulation("sntrup761")
        self._sntrup_pk  = None   # bytes sent to server (1158 B)
        self._x25519_key = None   # X25519PrivateKey

    # Called by Transport._negotiate_keys after KEX algorithm is agreed.
    def start_kex(self):
        try:
            import oqs
        except ImportError:
            raise RuntimeError(
                "liboqs-python is required for sntrup761 KEX — install with: "
                "pip install git+https://github.com/open-quantum-safe/liboqs-python.git "
                "(requires liboqs; brew install liboqs on macOS). "
                "Note: PyPI packages 'oqs' and 'oqs-python' are NOT the right package."
            )
        if not hasattr(oqs, "KeyEncapsulation"):
            raise RuntimeError(
                "Wrong 'oqs' package installed (no KeyEncapsulation attribute) — "
                "uninstall it (pip uninstall oqs oqs-python) and install the real "
                "liboqs-python instead: "
                "pip install git+https://github.com/open-quantum-safe/liboqs-python.git"
            )

        # sntrup761 keypair; generate_keypair() stores the private key internally
        self._kem       = oqs.KeyEncapsulation("sntrup761")
        self._sntrup_pk = self._kem.generate_keypair()   # bytes, 1158 B

        # X25519 ephemeral keypair
        self._x25519_key = X25519PrivateKey.generate()
        x25519_pub = self._x25519_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )   # 32 B

        # SSH_MSG_KEX_ECDH_INIT: Q_C = sntrup761_pk || x25519_pk
        m = Message()
        m.add_byte(c_MSG_KEXECDH_INIT)
        m.add_string(self._sntrup_pk + x25519_pub)
        self.transport._send_message(m)
        self.transport._expect_packet(_MSG_KEXECDH_REPLY)

    # Dispatcher called by Transport for every packet during active KEX.
    def parse_next(self, ptype, m):
        if not self.transport.server_mode and ptype == _MSG_KEXECDH_REPLY:
            return self._parse_kexecdh_reply(m)
        raise SSHException(
            "KexSntrupX25519: unexpected packet type {:d}".format(ptype)
        )

    def _parse_kexecdh_reply(self, m):
        host_key = m.get_string()   # K_S: server host-key blob
        q_s      = m.get_string()   # sntrup761_ct || server_x25519_pk
        sig      = m.get_binary()   # host-key signature

        ct             = q_s[:_SNTRUP761_CT_LEN]
        srv_x25519_raw = q_s[_SNTRUP761_CT_LEN : _SNTRUP761_CT_LEN + _X25519_LEN]

        # Decapsulate sntrup761 → 32 B shared secret
        sntrup_ss = self._kem.decap_secret(ct)

        # X25519 DH → 32 B shared secret
        srv_pub   = X25519PublicKey.from_public_bytes(srv_x25519_raw)
        x25519_ss = self._x25519_key.exchange(srv_pub)

        # K = SHA-512(sntrup_ss || x25519_ss)
        K_bytes = hashlib.sha512(sntrup_ss + x25519_ss).digest()

        # Q_C as originally sent in start_kex()
        x25519_pub_bytes = self._x25519_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        q_c = self._sntrup_pk + x25519_pub_bytes

        # Exchange hash H = SHA-512(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)
        hm = Message()
        hm.add(
            self.transport.local_version,    # V_C  (str)
            self.transport.remote_version,   # V_S  (str)
            self.transport.local_kex_init,   # I_C  (bytes)
            self.transport.remote_kex_init,  # I_S  (bytes)
        )
        hm.add_string(host_key)   # K_S
        hm.add_string(q_c)        # Q_C
        hm.add_string(q_s)        # Q_S
        # The reference client hashes K as a length-prefixed SSH string (APPSTR: 4-byte
        # length + 64 raw bytes), NOT as an mpint (no sign-bit padding) and
        # not as an unprefixed raw blob — see telnetd/sshkxdh.mac around the
        # "K = string(SHA512(...))" comment.
        hm.add_string(K_bytes)

        H = hashlib.sha512(hm.asbytes()).digest()
        self.transport._set_K_H(0, H)
        self._patch_compute_key(K_bytes)
        self.transport._verify_key(host_key, sig)
        self.transport._activate_outbound()

    def _patch_compute_key(self, K_bytes):
        """Override Transport._compute_key for this session.

        Paramiko's stock _compute_key() always does add_mpint(self.K), which
        would re-introduce mpint sign-bit padding. The reference client derives session
        keys the same way it hashes K into H: a plain length-prefixed string,
        not an mpint. self.K itself is unused here (set to 0 above) since
        this override ignores it entirely in favor of the closed-over bytes.
        """
        transport = self.transport
        hash_algo = self.hash_algo

        def _compute_key(id_, nbytes):
            m = Message()
            m.add_string(K_bytes)
            m.add_bytes(transport.H)
            m.add_byte(byte_chr(ord(id_)))
            m.add_bytes(transport.session_id)
            out = sofar = hash_algo(m.asbytes()).digest()
            while len(out) < nbytes:
                m = Message()
                m.add_string(K_bytes)
                m.add_bytes(transport.H)
                m.add_bytes(sofar)
                digest = hash_algo(m.asbytes()).digest()
                out += digest
                sofar += digest
            return out[:nbytes]

        transport._compute_key = _compute_key


def _configure_transport(transport, kex_algs):
    """Inject chacha20-poly1305 cipher and optional custom KEX into transport.

    Must be called before start_client().
    """
    # --- chacha20-poly1305 cipher ---
    transport._cipher_info = dict(transport._cipher_info)
    transport._cipher_info[_CC20_POLY_NAME] = {
        "class":      _ChaCha20Poly1305Engine,
        "block-size": 8,
        "key-size":   64,
        "iv-size":    8,    # placeholder; not used by our engine
        "is_aead":    True,
    }
    transport._preferred_ciphers = (_CC20_POLY_NAME,) + transport._preferred_ciphers

    # --- optional KEX preferences ---
    if not kex_algs:
        return

    # Make an instance-level copy so we don't modify the class dict.
    transport._kex_info = dict(transport._kex_info)

    if _SNTRUP_NAME in kex_algs:
        transport._kex_info[_SNTRUP_NAME] = KexSntrupX25519

    # Older Paramiko uses 'curve25519-sha256@libssh.org' internally; newer
    # versions also register the IANA name 'curve25519-sha256'.  If the caller
    # requests the bare IANA name and it's not yet in _kex_info, alias it to
    # the @libssh.org variant so negotiation and the subsequent lookup both
    # succeed.
    _CURVE25519_IANA   = "curve25519-sha256"
    _CURVE25519_LIBSSH = "curve25519-sha256@libssh.org"
    if (
        _CURVE25519_IANA not in transport._kex_info
        and _CURVE25519_LIBSSH in transport._kex_info
    ):
        transport._kex_info[_CURVE25519_IANA] = transport._kex_info[_CURVE25519_LIBSSH]

    transport._preferred_kex = list(kex_algs)


# ---------------------------------------------------------------------------
# Authentication helpers
# ---------------------------------------------------------------------------

_DEFAULT_KEY_PATHS = [
    ("~/.ssh/id_ed25519",   paramiko.Ed25519Key),
    ("~/.ssh/id_ecdsa",     paramiko.ECDSAKey),
    ("~/.ssh/id_rsa",       paramiko.RSAKey),
]


def _progress(msg):
    if VERBOSE:
        print("[progress] {}".format(msg), file=sys.stderr, flush=True)


def _count_kex_inits(t):
    """Wrap Transport._send_kex_init to count how many KEXINITs get sent.

    1 = the initial handshake only. >= 2 means at least one rekey was
    actually attempted (client-initiated, e.g. forced via REKEY_BYTES).
    Returns a single-element list so the caller can read the live count.
    """
    count = [0]
    orig = t._send_kex_init

    def _wrapped():
        count[0] += 1
        _progress("KEXINIT #{} sent ({})".format(
            count[0], "initial handshake" if count[0] == 1 else "REKEY"))
        return orig()

    t._send_kex_init = _wrapped
    return count
