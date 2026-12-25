"""Minimal WinRM client (standard library only) for WIN-SRV01 recovery when VMware Tools is not running.

Uses the guest's default WinRM HTTP listener (5985, enabled by Windows Server) with NTLMv2 authentication and
WinRM message encryption (NTLM sealing), so the host needs no WinRM/TrustedHosts change and no extra package.
The password is read from a file and never printed.

Usage:
  python winrm_ntlm.py --password-file <file> --ps "Get-Service vm3dservice"
  python winrm_ntlm.py --password-file <file> --ps-file script.ps1
  python winrm_ntlm.py --password-file <file> --put local.txt C:\\SentinelOps\\local.txt   (small files only)
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import os
import re
import struct
import sys
import time
import uuid
import xml.etree.ElementTree as ET

M32 = 0xFFFFFFFF


def md4(data: bytes) -> bytes:
    """RFC 1320 MD4 (hashlib often lacks it under OpenSSL 3)."""
    def rol(v: int, s: int) -> int:
        v &= M32
        return ((v << s) | (v >> (32 - s))) & M32

    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off:off + 64])
        aa, bb, cc, dd = a, b, c, d
        f = lambda p, q, r: (p & q) | (~p & r)  # noqa: E731
        g = lambda p, q, r: (p & q) | (p & r) | (q & r)  # noqa: E731
        h = lambda p, q, r: p ^ q ^ r  # noqa: E731
        for i in (0, 4, 8, 12):
            a = rol(a + f(b, c, d) + x[i], 3)
            d = rol(d + f(a, b, c) + x[i + 1], 7)
            c = rol(c + f(d, a, b) + x[i + 2], 11)
            b = rol(b + f(c, d, a) + x[i + 3], 19)
        for i in (0, 1, 2, 3):
            a = rol(a + g(b, c, d) + x[i] + 0x5A827999, 3)
            d = rol(d + g(a, b, c) + x[i + 4] + 0x5A827999, 5)
            c = rol(c + g(d, a, b) + x[i + 8] + 0x5A827999, 9)
            b = rol(b + g(c, d, a) + x[i + 12] + 0x5A827999, 13)
        for i in (0, 2, 1, 3):
            a = rol(a + h(b, c, d) + x[i] + 0x6ED9EBA1, 3)
            d = rol(d + h(a, b, c) + x[i + 8] + 0x6ED9EBA1, 9)
            c = rol(c + h(d, a, b) + x[i + 4] + 0x6ED9EBA1, 11)
            b = rol(b + h(c, d, a) + x[i + 12] + 0x6ED9EBA1, 15)
        a, b, c, d = (a + aa) & M32, (b + bb) & M32, (c + cc) & M32, (d + dd) & M32
    return struct.pack("<4I", a, b, c, d)


class RC4:
    def __init__(self, key: bytes) -> None:
        s = list(range(256))
        j = 0
        for i in range(256):
            j = (j + s[i] + key[i % len(key)]) & 0xFF
            s[i], s[j] = s[j], s[i]
        self.s, self.i, self.j = s, 0, 0

    def update(self, data: bytes) -> bytes:
        s, i, j = self.s, self.i, self.j
        out = bytearray(len(data))
        for n, byte in enumerate(data):
            i = (i + 1) & 0xFF
            j = (j + s[i]) & 0xFF
            s[i], s[j] = s[j], s[i]
            out[n] = byte ^ s[(s[i] + s[j]) & 0xFF]
        self.i, self.j = i, j
        return bytes(out)


def _hm(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.md5).digest()


FLAGS = (0x00000001 | 0x00000004 | 0x00000010 | 0x00000020 | 0x00000200 | 0x00008000 | 0x00080000
         | 0x00800000 | 0x02000000 | 0x20000000 | 0x40000000 | 0x80000000)
KEY_EXCH = 0x40000000
VERSION = struct.pack("<BBH3xB", 10, 0, 19041, 15)


class Ntlm:
    """NTLMv2 client with extended session security, 128-bit sealing and key exchange (MS-NLMP)."""

    def __init__(self, user: str, password: str, domain: str = "", workstation: str = "SENTINELOPS") -> None:
        self.user, self.password, self.domain, self.ws = user, password, domain, workstation
        self.seq_out = self.seq_in = 0

    def negotiate(self) -> bytes:
        self.t1 = b"NTLMSSP\x00" + struct.pack("<II", 1, FLAGS) + b"\x00" * 16 + VERSION
        return self.t1

    def authenticate(self, t2: bytes) -> bytes:
        if t2[:8] != b"NTLMSSP\x00" or struct.unpack("<I", t2[8:12])[0] != 2:
            raise RuntimeError("unexpected NTLM challenge")
        flags = struct.unpack("<I", t2[20:24])[0] & FLAGS
        challenge = t2[24:32]
        ti_len, _, ti_off = struct.unpack("<HHI", t2[40:48])
        ti = t2[ti_off:ti_off + ti_len]
        avs, pos, ts = [], 0, None
        while pos + 4 <= len(ti):
            av_id, av_len = struct.unpack("<HH", ti[pos:pos + 4])
            val = ti[pos + 4:pos + 4 + av_len]
            pos += 4 + av_len
            if av_id == 0:
                break
            if av_id == 7:
                ts = val
            avs.append((av_id, val))
        if ts is None:
            ts = struct.pack("<Q", (int(time.time()) + 11644473600) * 10000000)
        av_flags = [v for i, v in avs if i == 6]
        avs = [(i, v) for i, v in avs if i != 6]
        avs.append((6, struct.pack("<I", (struct.unpack("<I", av_flags[0])[0] if av_flags else 0) | 2)))
        av_blob = b"".join(struct.pack("<HH", i, len(v)) + v for i, v in avs) + b"\x00\x00\x00\x00"
        nt_hash = md4(self.password.encode("utf-16-le"))
        ntowf2 = _hm(nt_hash, (self.user.upper() + self.domain).encode("utf-16-le"))
        client_chal = os.urandom(8)
        temp = b"\x01\x01" + b"\x00" * 6 + ts + client_chal + b"\x00" * 4 + av_blob + b"\x00" * 4
        proof = _hm(ntowf2, challenge + temp)
        nt_resp, lm_resp = proof + temp, b"\x00" * 24
        session_base = _hm(ntowf2, proof)
        if flags & KEY_EXCH:
            self.esk = os.urandom(16)
            enc_key = RC4(session_base).update(self.esk)
        else:
            self.esk, enc_key = session_base, b""
        dom, usr, wks = (s.encode("utf-16-le") for s in (self.domain, self.user, self.ws))
        payload, fields, off = b"", b"", 88
        for blob in (lm_resp, nt_resp, dom, usr, wks, enc_key):
            fields += struct.pack("<HHI", len(blob), len(blob), off)
            payload += blob
            off += len(blob)
        head = b"NTLMSSP\x00" + struct.pack("<I", 3) + fields + struct.pack("<I", flags) + VERSION
        t3 = head + b"\x00" * 16 + payload
        mic = _hm(self.esk, self.t1 + t2 + t3)
        t3 = head + mic + payload
        magic = "session key to {}-to-{} {} key magic constant\x00"
        key = lambda a, b, c: hashlib.md5(self.esk + magic.format(a, b, c).encode()).digest()  # noqa: E731
        self.sign_out, self.sign_in = key("client", "server", "signing"), key("server", "client", "signing")
        self.rc4_out = RC4(key("client", "server", "sealing"))
        self.rc4_in = RC4(key("server", "client", "sealing"))
        return t3

    def wrap(self, msg: bytes) -> tuple[bytes, bytes]:
        sealed = self.rc4_out.update(msg)
        seq = struct.pack("<I", self.seq_out)
        chk = self.rc4_out.update(_hm(self.sign_out, seq + msg)[:8])
        self.seq_out += 1
        return struct.pack("<I", 1) + chk + seq, sealed

    def unwrap(self, sig: bytes, sealed: bytes) -> bytes:
        msg = self.rc4_in.update(sealed)
        chk = self.rc4_in.update(sig[4:12])
        seq = struct.pack("<I", self.seq_in)
        if chk != _hm(self.sign_in, seq + msg)[:8] or sig[12:16] != seq:
            raise RuntimeError("WinRM response signature check failed")
        self.seq_in += 1
        return msg


NS = {"s": "http://www.w3.org/2003/05/soap-envelope", "w": "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd",
      "rsp": "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"}
SHELL = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
BOUNDARY = b"Encrypted Boundary"
PROTO = b"application/HTTP-SPNEGO-session-encrypted"


class WinRM:
    def __init__(self, host: str, user: str, password: str, port: int = 5985) -> None:
        self.url = f"http://{host}:{port}/wsman"
        self.conn = http.client.HTTPConnection(host, port, timeout=180)
        self.ntlm = Ntlm(user, password)
        self._auth()

    def _post(self, body: bytes, headers: dict[str, str]) -> http.client.HTTPResponse:
        headers = {"Content-Length": str(len(body)), "Connection": "Keep-Alive", **headers}
        self.conn.request("POST", "/wsman", body=body, headers=headers)
        return self.conn.getresponse()

    def _auth(self) -> None:
        ct = {"Content-Type": "application/soap+xml;charset=UTF-8"}
        r = self._post(b"", {**ct, "Authorization": "Negotiate " + base64.b64encode(self.ntlm.negotiate()).decode()})
        r.read()
        m = re.search(r"Negotiate ([A-Za-z0-9+/=]+)", r.getheader("WWW-Authenticate", ""))
        if r.status != 401 or not m:
            raise RuntimeError(f"no NTLM challenge (HTTP {r.status})")
        t3 = self.ntlm.authenticate(base64.b64decode(m.group(1)))
        r = self._post(b"", {**ct, "Authorization": "Negotiate " + base64.b64encode(t3).decode()})
        r.read()
        if r.status not in (200, 500):  # an empty authenticated body may return a SOAP fault; 401 means bad creds
            raise RuntimeError(f"authentication failed (HTTP {r.status})")

    def send(self, xml: str) -> ET.Element:
        msg = xml.encode("utf-8")
        sig, sealed = self.ntlm.wrap(msg)
        body = (b"--" + BOUNDARY + b"\r\n\tContent-Type: " + PROTO + b"\r\n\tOriginalContent: "
                b"type=application/soap+xml;charset=UTF-8;Length=" + str(len(msg)).encode() + b"\r\n--" + BOUNDARY
                + b"\r\n\tContent-Type: application/octet-stream\r\n" + struct.pack("<I", len(sig)) + sig + sealed
                + b"--" + BOUNDARY + b"--\r\n")
        r = self._post(body, {"Content-Type": 'multipart/encrypted;protocol="application/HTTP-SPNEGO-session-'
                                              'encrypted";boundary="Encrypted Boundary"'})
        data = r.read()
        if r.status == 401:
            raise RuntimeError("HTTP 401: credentials rejected")
        part = data.split(b"application/octet-stream\r\n", 1)
        if len(part) != 2:
            raise RuntimeError(f"HTTP {r.status}: unencrypted response")
        enc = part[1].rsplit(b"--" + BOUNDARY + b"--", 1)[0]
        sig_len = struct.unpack("<I", enc[:4])[0]
        plain = self.ntlm.unwrap(enc[4:4 + sig_len], enc[4 + sig_len:])
        root = ET.fromstring(plain)
        fault = root.find(".//s:Fault", NS)
        if fault is not None:
            detail = fault.find(".//w:WSManFault", NS)
            code = detail.get("Code") if detail is not None else ""
            raise WsmanFault(code or "", "".join(fault.itertext()).strip()[:400])
        return root

    def envelope(self, action: str, body: str, shell_id: str | None = None, options: str = "") -> str:
        sel = f'<w:SelectorSet><w:Selector Name="ShellId">{shell_id}</w:Selector></w:SelectorSet>' if shell_id else ""
        opt = f"<w:OptionSet>{options}</w:OptionSet>" if options else ""
        return ('<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
                'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
                'xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" '
                'xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" '
                f'xmlns:rsp="{SHELL}"><s:Header><a:To>{self.url}</a:To><a:ReplyTo><a:Address '
                's:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address>'
                '</a:ReplyTo><w:MaxEnvelopeSize s:mustUnderstand="true">512000</w:MaxEnvelopeSize>'
                f'<a:MessageID>uuid:{uuid.uuid4()}</a:MessageID><w:Locale xml:lang="en-US" s:mustUnderstand="false"/>'
                '<w:OperationTimeout>PT60S</w:OperationTimeout>'
                f'<w:ResourceURI s:mustUnderstand="true">{SHELL}/cmd</w:ResourceURI>'
                f'<a:Action s:mustUnderstand="true">{action}</a:Action>{sel}{opt}</s:Header><s:Body>{body}</s:Body>'
                '</s:Envelope>')

    def run_ps(self, script: str) -> tuple[int, str, str]:
        transfer = "http://schemas.xmlsoap.org/ws/2004/09/transfer"
        root = self.send(self.envelope(
            f"{transfer}/Create", "<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams>"
            "<rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>",
            options='<w:Option Name="WINRS_NOPROFILE">TRUE</w:Option><w:Option Name="WINRS_CODEPAGE">65001</w:Option>'))
        shell_id = root.find(".//rsp:ShellId", NS).text
        try:
            enc = base64.b64encode(("$ProgressPreference='SilentlyContinue'\n" + script).encode("utf-16-le")).decode()
            if len(enc) > 8000:
                raise RuntimeError("script too long for -EncodedCommand; use --put and run the file")
            root = self.send(self.envelope(
                f"{SHELL}/Command", "<rsp:CommandLine><rsp:Command>powershell.exe</rsp:Command><rsp:Arguments>"
                f"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {enc}</rsp:Arguments>"
                "</rsp:CommandLine>", shell_id,
                '<w:Option Name="WINRS_CONSOLEMODE_STDIN">TRUE</w:Option>'
                '<w:Option Name="WINRS_SKIP_CMD_SHELL">FALSE</w:Option>'))
            cmd_id = root.find(".//rsp:CommandId", NS).text
            out, err, code = bytearray(), bytearray(), None
            while code is None:
                try:
                    root = self.send(self.envelope(
                        f"{SHELL}/Receive", f'<rsp:Receive><rsp:DesiredStream CommandId="{cmd_id}">stdout stderr'
                        "</rsp:DesiredStream></rsp:Receive>", shell_id))
                except WsmanFault as f:
                    if f.code == "2150858793":  # operation timeout: no output yet
                        continue
                    raise
                for st in root.findall(".//rsp:Stream", NS):
                    if st.text:
                        (out if st.get("Name") == "stdout" else err).extend(base64.b64decode(st.text))
                state = root.find(".//rsp:CommandState", NS)
                if state is not None and state.get("State", "").endswith("Done"):
                    ec = state.find("rsp:ExitCode", NS)
                    code = int(ec.text) if ec is not None else 0
            self.send(self.envelope(f"{SHELL}/Signal", f'<rsp:Signal CommandId="{cmd_id}"><rsp:Code>{SHELL}/signal/'
                                    "terminate</rsp:Code></rsp:Signal>", shell_id))
        finally:
            self.send(self.envelope(f"{transfer}/Delete", "", shell_id))
        return code, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")

    def put(self, local: str, remote: str) -> None:
        data = open(local, "rb").read()
        rq = remote.replace("'", "''")
        self.run_ps(f"Remove-Item -LiteralPath '{rq}' -ErrorAction SilentlyContinue; "
                    f"New-Item -ItemType Directory -Force (Split-Path '{rq}') | Out-Null")
        for i in range(0, len(data), 3000):
            chunk = base64.b64encode(data[i:i + 3000]).decode()
            code, _, err = self.run_ps(f"$b=[Convert]::FromBase64String('{chunk}'); $f=[IO.File]::Open('{rq}',"
                                       "'Append','Write'); $f.Write($b,0,$b.Length); $f.Close()")
            if code:
                raise RuntimeError(f"upload failed: {err.strip()[:300]}")


class WsmanFault(RuntimeError):
    def __init__(self, code: str, text: str) -> None:
        super().__init__(f"WS-Man fault {code}: {text}")
        self.code = code


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="10.10.10.30")
    ap.add_argument("--user", default="Administrator")
    ap.add_argument("--password-file", required=True)
    ap.add_argument("--ps")
    ap.add_argument("--ps-file")
    ap.add_argument("--put", nargs=2, action="append", metavar=("LOCAL", "REMOTE"), default=[])
    ap.add_argument("--selftest", action="store_true", help="check MD4/RC4 against known vectors and exit")
    a = ap.parse_args()
    if a.selftest:
        ok = (md4(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0" and md4(b"abc").hex() ==
              "a448017aaf21d8525fc10ae87aa6729d" and RC4(b"Key").update(b"Plaintext").hex() == "bbf316e8d940af0ad3")
        print("selftest", "OK" if ok else "FAIL")
        return 0 if ok else 1
    with open(a.password_file, encoding="utf-8") as fh:
        password = fh.read().strip()
    try:
        client = WinRM(a.host, a.user, password)
        for local, remote in a.put:
            client.put(local, remote)
            print(f"uploaded {os.path.basename(local)}")
        script = a.ps if a.ps else (open(a.ps_file, encoding="utf-8-sig").read() if a.ps_file else None)
        if script is None:
            return 0
        code, out, err = client.run_ps(script)
    except (OSError, RuntimeError) as exc:
        print(f"winrm error: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(out)
    if err.strip():
        sys.stderr.write(err)
    return code


if __name__ == "__main__":
    sys.exit(main())
