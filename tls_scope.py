#!/usr/bin/env python3
"""TLS Scope: observe an HTTPS handshake without sending an HTTP request."""

import argparse
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
import sys
import textwrap
import unicodedata
from urllib.parse import urlsplit

VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
            0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
CLASSIC = {
    23: "secp256r1", 24: "secp384r1", 25: "secp521r1",
    26: "brainpoolP256r1", 27: "brainpoolP384r1", 28: "brainpoolP512r1",
    29: "X25519", 30: "X448", 31: "brainpoolP256r1tls13",
    32: "brainpoolP384r1tls13", 33: "brainpoolP512r1tls13", 41: "curveSM2",
    256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096",
    259: "ffdhe6144", 260: "ffdhe8192",
}
PQ = {512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024"}
HYBRID = {
    4585: "SecP256r1MLKEM512", 4586: "MLKEM512X25519",
    4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768",
    4589: "SecP384r1MLKEM1024", 4590: "curveSM2MLKEM768", 4591: "MLKEM1024X448",
}
DRAFT = {25497: "X25519Kyber768Draft00", 25498: "SecP256r1Kyber768Draft00"}
GROUPS = {**CLASSIC, **PQ, **HYBRID, **DRAFT}
SIGNATURES = {
    0x0201: "rsa_pkcs1_sha1", 0x0203: "ecdsa_sha1", 0x0401: "rsa_pkcs1_sha256",
    0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512",
    0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384",
    0x0603: "ecdsa_secp521r1_sha512", 0x0708: "sm2sig_sm3",
    0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512", 0x0807: "ed25519", 0x0808: "ed448",
    0x0809: "rsa_pss_pss_sha256", 0x080A: "rsa_pss_pss_sha384",
    0x080B: "rsa_pss_pss_sha512", 0x081A: "ecdsa_brainpoolP256r1tls13_sha256",
    0x081B: "ecdsa_brainpoolP384r1tls13_sha384",
    0x081C: "ecdsa_brainpoolP512r1tls13_sha512",
    0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87",
}
TLS13 = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
}
HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)
HEADER = re.compile(r"^(>>>|<<<) [^\n]*?, Handshake \[length [0-9a-fA-F]+\][^\n]*$")
HEX = re.compile(r"^[ \t]+(?:[0-9a-fA-F]{2}[ \t]+)*[0-9a-fA-F]{2}[ \t]*$")
PEM = re.compile(r"^-----BEGIN CERTIFICATE-----\r?\n.*?^-----END CERTIFICATE-----",
                 re.MULTILINE | re.DOTALL)


class DecodeError(ValueError):
    pass


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, n):
        if self.pos + n > len(self.data):
            raise DecodeError("message TLS tronque")
        start, self.pos = self.pos, self.pos + n
        return self.data[start:self.pos]

    def uint(self, n=2):
        return int.from_bytes(self.take(n), "big")

    def vector(self, n=2):
        return Reader(self.take(self.uint(n)))

    def __bool__(self):
        return self.pos < len(self.data)

    def done(self):
        if self:
            raise DecodeError("donnees inattendues dans le message TLS")


def messages(output):
    """Extract handshake message bytes, never record headers or application data."""
    direction, lines = None, []
    for line in output.splitlines() + [""]:
        if direction and HEX.fullmatch(line):
            lines.append(line)
            continue
        if direction and lines:
            raw = bytes.fromhex(" ".join(lines))
            if len(raw) >= 4 and len(raw) - 4 == int.from_bytes(raw[1:4], "big"):
                yield direction, raw[0], raw[4:]
        match = HEADER.fullmatch(line)
        direction, lines = (match[1] if match else None), []


def extensions(reader):
    if not reader:
        return {}
    content = reader.vector()
    reader.done()
    result = {}
    while content:
        kind = content.uint()
        if kind in result:
            raise DecodeError("extension TLS en double")
        result[kind] = content.vector()
    return result


def code_list(reader):
    codes = []
    while reader:
        codes.append(reader.uint())
    return codes


def extension_codes(ext, kind, size=2):
    if kind not in ext:
        return None
    content = ext[kind].vector(size)
    ext[kind].done()
    return code_list(content)


def alpn_list(ext):
    if 16 not in ext:
        return []
    content = ext[16].vector()
    ext[16].done()
    names = []
    while content:
        value = content.vector(1).data
        names.append(value.decode("ascii") if all(32 < b < 127 for b in value)
                     else "hex:" + value.hex())
    return names


def client_hello(data):
    reader = Reader(data)
    legacy = reader.uint()
    reader.take(32)
    reader.vector(1)  # legacy_session_id
    suites = code_list(reader.vector())
    reader.vector(1)  # legacy_compression_methods
    ext = extensions(reader)
    versions = extension_codes(ext, 43, 1)
    shares = []
    if 51 in ext:
        content = ext[51].vector()
        ext[51].done()
        while content:
            shares.append(content.uint())
            content.vector()  # key_exchange
    return {
        "versions": versions if versions is not None else [legacy],
        "suites": suites, "groups": extension_codes(ext, 10), "key_shares": shares,
        "signatures": extension_codes(ext, 13),
        "certificate_signatures": extension_codes(ext, 50), "alpn": alpn_list(ext),
    }


def server_hello(data):
    reader = Reader(data)
    legacy = reader.uint()
    retry = reader.take(32) == HRR_RANDOM
    reader.vector(1)
    suite = reader.uint()
    reader.uint(1)
    ext = extensions(reader)
    version = ext[43].uint() if 43 in ext else legacy
    group = None
    if 51 in ext:
        group = ext[51].uint()
        if not retry:
            ext[51].vector()
        ext[51].done()
    if 43 in ext:
        ext[43].done()
    return retry, version, suite, group, alpn_list(ext)


def parse_trace(output):
    offers, warnings = [], []
    selected = None
    retry = received_finished = False
    for direction, kind, data in messages(output):
        try:
            if direction == ">>>" and kind == 1:
                offers.append(client_hello(data))
            elif direction == "<<<" and kind == 2:
                is_retry, version, suite, group, alpn = server_hello(data)
                if is_retry:
                    retry = True
                elif selected is None:
                    selected = dict(version=version, suite=suite, group=group,
                                    signature=None, alpn=alpn[0] if alpn else None)
            elif direction == "<<<" and selected and not received_finished:
                if kind == 8 and selected["version"] == 0x0304:
                    alpn = alpn_list(extensions(Reader(data)))
                    selected["alpn"] = alpn[0] if alpn else None
                elif kind == 15 and selected["version"] == 0x0304:
                    reader = Reader(data)
                    scheme = reader.uint()
                    reader.vector()
                    reader.done()
                    selected["signature"] = scheme
                elif kind == 12 and selected["version"] == 0x0303:
                    # Named-curve ECDHE only. Do not apply this layout to DHE or PSK.
                    if re.search(r"^New, TLSv1\.2, Cipher is ECDHE-(RSA|ECDSA)-",
                                 output, re.MULTILINE):
                        reader = Reader(data)
                        if reader.uint(1) == 3:
                            group = reader.uint()
                            reader.vector(1)
                            scheme = reader.uint()
                            reader.vector()
                            reader.done()
                            selected.update(group=group, signature=scheme)
                elif kind == 20:
                    received_finished = True
        except DecodeError as error:
            warnings.append(f"Message {kind}: {error}")
    return offers, selected, retry, received_finished, warnings


def target(value):
    try:
        # A bare IPv6 literal is accepted, with brackets required for a port.
        if "://" not in value and ":" in value:
            try:
                value = "[" + str(ipaddress.IPv6Address(value)) + "]"
            except ValueError:
                pass
        if any(c.isspace() or ord(c) < 32 for c in value) or "%" in value.split("/")[0]:
            raise ValueError
        url = urlsplit(value if "://" in value else "https://" + value)
        if url.scheme != "https" or not url.hostname or url.username is not None:
            raise ValueError
        host = url.hostname.rstrip(".")
        try:
            host, is_ip = str(ipaddress.ip_address(host)), True
            if "%" in host:
                raise ValueError
        except ValueError:
            host, is_ip = host.encode("idna").decode("ascii"), False
            if not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?",
                                    label) for label in host.split(".")) or len(host) > 253:
                raise ValueError
        port = 443 if url.port is None else url.port
        if not 1 <= port <= 65535:
            raise ValueError
        address = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        return host, address, is_ip
    except (ValueError, UnicodeError):
        raise argparse.ArgumentTypeError("indiquer un hote, hote:port ou une URL HTTPS valide")


def run(exe, args, timeout, data=None):
    env = {**os.environ, "LC_ALL": "C"}
    env.pop("SSLKEYLOGFILE", None)
    if data is None:
        return subprocess.run([exe, *args], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, errors="replace", timeout=timeout, env=env)
    return subprocess.run([exe, *args], input=data, capture_output=True,
                          text=True, errors="replace", timeout=timeout, env=env)


def field(output, name):
    match = re.search(r"^" + re.escape(name) + r"[ \t]*[:=][ \t]*(.+)$", output, re.MULTILINE)
    return match[1].strip() if match else None


def label(code, names):
    if code is None:
        return None
    if code in names:
        return names[code]
    if code >> 8 == code & 0xFF and code & 0x0F == 0x0A:
        return f"GREASE (0x{code:04X})"
    return f"0x{code:04X}"


def suite_names(exe, timeout):
    result = run(exe, ["ciphers", "-V", "-stdname", "ALL"], timeout)
    names = {0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
             0x5600: "TLS_FALLBACK_SCSV", **TLS13}
    for high, low, name in re.findall(
            r"0x([\da-fA-F]{2}),0x([\da-fA-F]{2})\s+-\s+(\S+)", result.stdout):
        names[int(high + low, 16)] = name
    return names


def pq_status(version, group):
    if group in HYBRID:
        return "echange de cles post-quantique hybride"
    if group in PQ:
        return "echange de cles post-quantique (ML-KEM seul)"
    if group in DRAFT:
        return "echange hybride Kyber (brouillon obsolete)"
    if group in CLASSIC or version == 0x0303:
        return "pas d'echange de cles post-quantique observe"
    return "statut post-quantique indetermine"


def diagnostic(stderr):
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    return next((line for line in lines if "verify error:" in line.lower()),
                next((line for line in lines if ":error:" in line.lower()),
                     lines[-1] if lines else "aucun diagnostic OpenSSL"))[:350]


def certificate(exe, output, timeout):
    match = PEM.search(output)
    if not match:
        return {}
    result = run(exe, ["x509", "-noout", "-nameopt", "RFC2253", "-subject", "-issuer",
                       "-dates", "-sha256", "-fingerprint", "-text"], timeout, match[0] + "\n")
    if result.returncode:
        return {}
    values = {}
    for key, name in (("subject", "subject"), ("issuer", "issuer"),
                      ("valid_from", "notBefore"), ("valid_until", "notAfter"),
                      ("sha256", "sha256 Fingerprint")):
        values[key] = field(result.stdout, name)
    # OpenSSL capitalisation differs by release.
    if not values["sha256"]:
        values["sha256"] = field(result.stdout, "SHA256 Fingerprint")
    unindented = "\n".join(line.lstrip() for line in result.stdout.splitlines())
    values["x509_signature"] = field(unindented, "Signature Algorithm")
    values["public_key_algorithm"] = field(unindented, "Public Key Algorithm")
    return values


def handshake(exe, dest, timeout, suites, ca_file=None, profile=(), details=False):
    host, address, is_ip = dest
    flags = ["-connect", address, "-verify_return_error", "-verify_quiet",
             "-alpn", "h2,http/1.1", "-msg", "-no_ticket"]
    flags += ["-noservername", "-verify_ip", host] if is_ip else [
        "-servername", host, "-verify_hostname", host
    ]
    if ca_file:
        flags += ["-CAfile", ca_file]
    if not profile:
        flags += ["-min_protocol", "TLSv1.2"]
    try:
        result = run(exe, ["s_client", *flags, *profile], timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"delai depasse ({timeout:g} s)"}
    output = result.stdout
    offers, selected, retry, finished, warnings = parse_trace(output)
    verified = bool(re.search(r"^[ \t]*Verify return code: 0 \(ok\)[ \t]*\r?$", output, re.MULTILINE))
    if result.returncode != 0:
        return {"ok": False, "error": diagnostic(result.stderr)}
    if not (verified and finished and selected):
        return {"ok": False, "error": "negociation verifiee non confirmee dans la trace"}
    version, group, suite, signature = (selected[key] for key in
                                        ("version", "group", "suite", "signature"))
    signing = label(signature, SIGNATURES)
    if not signing:
        signing = " / ".join(filter(None, (field(output, "Peer signature type"),
                                            field(output, "Peer signing digest")))) or None
    group_name = label(group, GROUPS)
    if not group_name and version == 0x0303:
        group_name = next((value for name in ("Server Temp Key", "Peer Temp Key",
                                             "Negotiated TLS1.2 group")
                           if (value := field(output, name))), None)
    suite_name = label(suite, suites)
    bulk, hkdf = (TLS13[suite][4:].rsplit("_", 1) if version == 0x0304 and suite in TLS13
                  else (None, None))
    report = {
        "ok": True, "bulk_cipher": bulk, "hkdf_hash": hkdf, "version": label(version, VERSIONS), "suite": suite_name,
        "group": group_name, "signature": signing, "alpn": selected["alpn"],
        "pq": pq_status(version, group), "certificate_verified": True,
    }
    if details:
        domains = {"versions": VERSIONS, "suites": suites, "groups": GROUPS,
                   "key_shares": GROUPS, "signatures": SIGNATURES,
                   "certificate_signatures": SIGNATURES}
        report["client_hellos"] = [
            {name: ([label(code, domains[name]) for code in codes]
                    if name in domains and codes is not None else codes)
             for name, codes in offer.items()} for offer in offers
        ]
        report["hello_retry_request"] = retry
        try:
            report["certificate"] = certificate(exe, output, timeout)
        except subprocess.TimeoutExpired:
            report["certificate"] = {}
            warnings.append("detail du certificat non disponible (delai depasse)")
        if not offers:
            warnings.append("ClientHello absent ou illisible dans la trace")
        report["warnings"] = warnings
    return report


def ascii_text(value):
    normalized = unicodedata.normalize("NFKD", str(value))
    return "".join(c if 32 <= ord(c) <= 126 else "?"
                   for c in normalized if not unicodedata.combining(c))


PALETTE = {
    "brand": "1;36", "section": "1;36", "rule": "36", "muted": "2",
    "emphasis": "1", "verified": "1;32", "pqc": "1;35",
    "warning": "1;33", "error": "1;31",
}


def color_enabled(mode, stream, env):
    if mode != "auto":
        return mode == "always"
    return stream.isatty() and not env.get("NO_COLOR") and env.get("TERM") != "dumb"


def render(report, *, width=88, color=False):
    """Render a terminal report. Width always refers to visible ASCII columns."""
    width = max(24, min(width, 92))
    rows = []
    indent = "  "

    def paint(value, role):
        if color and role and value.strip():
            return f"\x1b[{PALETTE[role]}m{value}\x1b[0m"
        return value

    def wrap(value, columns):
        return textwrap.wrap(ascii_text(value), columns, break_on_hyphens=False) or [""]

    def line(value="", role=None, margin=indent):
        for part in wrap(value, width - len(margin)):
            rows.append(margin + paint(part, role) if part else "")

    def label_value(title, value, *, title_role="muted", value_role=None, margin=indent):
        label_width = 21
        prefix = margin + title.ljust(label_width)
        if width - len(prefix) < 20:
            line(title, title_role, margin)
            line(value if value is not None else "Non observe", value_role, margin + indent)
            return
        parts = wrap(value if value is not None else "Non observe", width - len(prefix))
        rows.append(margin + paint(title.ljust(label_width), title_role)
                    + paint(parts[0], value_role))
        for part in parts[1:]:
            rows.append(" " * len(prefix) + paint(part, value_role))

    def section(number, title):
        rows.append("")
        line(f"{number}  {title}", "section")
        line("-" * (width - len(indent)), "rule")

    line("=" * width, "rule", margin="")
    rows.append("  " + paint("TLS SCOPE", "brand") + "  "
                + paint("/  HTTPS", "muted"))
    line(f'{report["target"]}', "emphasis")
    line(report["openssl"], "muted")
    line("=" * width, "rule", margin="")

    main = report["negotiated"]
    rows.append("")
    if not main["ok"]:
        line("[ECHEC]  Negociation non confirmee", "error")
        section("01", "DIAGNOSTIC")
        line(main["error"])
        return "\n".join(rows)

    line(f'[OK]  {main["version"]} / Certificat verifie', "verified")
    pq = main["pq"]
    pq_role = ("pqc" if pq.startswith("echange de cles post-quantique")
               else "warning" if "indetermine" in pq or "obsolete" in pq else "muted")
    line("PQC  " + pq[0].upper() + pq[1:], pq_role)

    section("01", "NEGOCIATION")
    label_value("Suite", main["suite"], value_role="emphasis")
    label_value("Echange de cles", main["group"], value_role="pqc" if pq_role == "pqc" else None)
    if main["bulk_cipher"]:
        label_value("Chiffrement AEAD", main["bulk_cipher"])
        label_value("Hachage HKDF", main["hkdf_hash"])
    label_value("Signature TLS", main["signature"])
    label_value("ALPN", main["alpn"])

    section("02", "CERTIFICAT")
    label_value("Verification", "Chaine et identite confirmees")
    for key, title in (("subject", "Sujet"), ("issuer", "Emetteur"),
                       ("valid_from", "Valide depuis"), ("valid_until", "Expire le"),
                       ("public_key_algorithm", "Cle publique X.509"),
                       ("x509_signature", "Signature X.509"),
                       ("sha256", "Empreinte SHA-256")):
        if main["certificate"].get(key):
            label_value(title, main["certificate"][key])

    section("03", "OFFRE CLIENT")
    for index, offer in enumerate(main["client_hellos"], 1):
        if index > 1:
            rows.append("")
        line(f"ClientHello #{index}" +
             (" / apres HelloRetryRequest" if index > 1 and main["hello_retry_request"] else ""),
             "emphasis")
        for key, title in (("versions", "Versions"), ("suites", "Suites"),
                           ("groups", "Groupes"), ("key_shares", "Parts envoyees"),
                           ("signatures", "Signatures TLS"),
                           ("certificate_signatures", "Signatures X.509"),
                           ("alpn", "ALPN proposes")):
            values = offer[key]
            label_value(title, ", ".join(values) if values else
                        ("Extension absente" if values is None else "-"))
    for warning in main["warnings"]:
        line("Note - " + warning, "warning")

    if report["comparisons"]:
        section("04", "PROFILS TESTES COTE SERVEUR")
        for result in report["comparisons"]:
            badge, role = ("[OK]", "verified") if result["ok"] else ("[--]", "warning")
            profile_margin = indent + " " * (len(badge) + 2)
            profile = wrap(result["profile"], width - len(profile_margin))
            rows.append(indent + paint(badge, role) + "  " + profile[0])
            rows.extend(profile_margin + part for part in profile[1:])
            if result["ok"]:
                line(" / ".join(filter(None, (result["version"], result["suite"], result["group"]))),
                     "muted", profile_margin)
            else:
                line("Non confirme - " + result["error"], "muted", profile_margin)

    rows.append("")
    line("PQC decrit l'echange de cles, pas la signature du certificat.", "muted")
    if report["comparisons"]:
        line("Un test non confirme ne prouve pas une absence de support.", "muted")
    return "\n".join(rows)


def positive_timeout(value):
    try:
        result = float(value)
        if math.isfinite(result) and 0 < result <= 120:
            return result
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("delai attendu entre 0 et 120 s (0 exclu)")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=target, help="nom, hote:port ou URL HTTPS")
    parser.add_argument("--compare", action="store_true", help="sept connexions de comparaison")
    parser.add_argument("--json", action="store_true", help="rapport JSON")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                        help="couleurs ANSI du rapport terminal (defaut: auto)")
    parser.add_argument("--timeout", type=positive_timeout, default=5.0,
                        help="delai par connexion en secondes (defaut: 5)")
    parser.add_argument("--openssl", default="openssl", help="chemin du binaire OpenSSL")
    parser.add_argument("--ca-file", help="certificats de confiance au format PEM")
    args = parser.parse_args(argv)
    exe = shutil.which(args.openssl)
    if not exe:
        parser.error("binaire OpenSSL introuvable")
    try:
        version = run(exe, ["version"], args.timeout).stdout.strip()
        if not re.match(r"^OpenSSL (?:[3-9]|[1-9][0-9]+)\.", version):
            parser.error("OpenSSL 3.x ou ulterieur requis (OpenSSL 3.5+ conseille pour ML-KEM)")
        suites = suite_names(exe, args.timeout)
        report = {"target": args.target[1], "openssl": version, "negotiated": handshake(
            exe, args.target, args.timeout, suites, args.ca_file, details=True
        ), "comparisons": []}
        if args.compare and report["negotiated"]["ok"]:
            profiles = [
                ("TLS 1.2", ("-tls1_2",)),
                ("TLS 1.3", ("-tls1_3",)),
                ("TLS 1.3 / X25519 seul", ("-tls1_3", "-groups", "X25519")),
                ("TLS 1.3 / X25519MLKEM768 seul", ("-tls1_3", "-groups", "X25519MLKEM768")),
                *((f"TLS 1.3 / {name} seule", ("-tls1_3", "-ciphersuites", name))
                  for name in list(TLS13.values())[:3]),
            ]
            for name, flags in profiles:
                measured = handshake(exe, args.target, args.timeout, suites, args.ca_file, flags)
                report["comparisons"].append({"profile": name, **measured})
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            width = shutil.get_terminal_size((88, 24)).columns if sys.stdout.isatty() else 88
            print(render(report, width=width, color=color_enabled(args.color, sys.stdout, os.environ)))
        return 0 if report["negotiated"]["ok"] else 1
    except (OSError, subprocess.TimeoutExpired) as error:
        print("TLS Scope: " + ascii_text(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
