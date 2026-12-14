#!/usr/bin/env python3
"""Vidimus — de post-kwantum mede-handtekening in een bewijsbundel nagaan (ML-DSA-65, FIPS 204).

Naast verify_bundle.py, niet in de plaats ervan: verify_bundle.py rekent de bestaande controles na (vingerafdruk, groep,
Ed25519-handtekening, tijdstempels, Bitcoin). Dit script rekent één extra controle na: de mede-handtekening die Vidimus sinds
december 2026 bij het verankeren zet met een ML-DSA-65-sleutel (FIPS 204), over dezelfde vingerafdruk.

Wat ondertekend is (context 'vidimus-pq-1/registratie', FIPS 204 §5.2):
    vingerafdruk (32 bytes) ‖ SHA-256 van het DER van signer-cert.pem (32 bytes) ‖ de bestaande handtekening van de indiener (bytes)
Zo bindt de mede-handtekening de vingerafdruk, wie tekende (het certificaat) en de bestaande handtekening aan elkaar.

Zelfstandig: Python 3 + 'cryptography' 48 of nieuwer (ML-DSA). Zonder die bibliotheek: 'niet nagerekend', met de reden.
Gebruik:  python3 verify_pq.py bundel.zip
Uitkomst: 'check' true = stemt overeen, false = wijkt af, null = niet nagerekend (reden in 'reden' en 'uitleg').
Een bundel zonder pq.json komt van vóór de mede-handtekening: null, en de controles van verify_bundle.py gelden zoals voorheen.
Afsluitcode: 0 (stemt overeen), 1 (wijkt af), 3 (niet nagerekend), 2 (verkeerd gebruik).
"""
import base64
import hashlib
import json
import sys
import zipfile

VERSIE = "vidimus-pq-1"
ALG = "ML-DSA-65"
STANDAARD = "FIPS 204"
CONTEXT_REGISTRATIE = b"vidimus-pq-1/registratie"
BESTAND = "pq.json"
SLEUTELBESTAND = "pq-platform.pem"
MAX_BESTAND = 64 * 1024   # pq.json en de sleutel zijn klein; groter = geen bundel van Vidimus
MAX_MANIFEST = 16 * 1024 * 1024

# Vastgepinde publieke ML-DSA-sleutel(s) van Vidimus: SHA-256 over het DER (SubjectPublicKeyInfo). Vergelijk met
# https://app.vidimus.be/pq-sleutel en vidimus.be/verificatie. Wat in de bundel zelf zit, bewijst alleen dat de bundel intern
# overeenstemt; herkomst telt pas als de sleutel naar dit anker leidt (of naar een sleutel die de aanroeper zelf vertrouwt).
VIDIMUS_PQ_SHA256 = {
    "b5614e67cb9eaec4b10641d0bf4dcad8527977dc08b68d5053fbf697c937b6ca",   # ML-DSA-65, aangemaakt op app.vidimus.be op 03-12-2026
}

REDENEN = {   # taal: nee (vaste codes en uitleg, zoals verify_bundle.py)
    "van_voor_pq": "registratie van vóór de post-kwantum mede-handtekening; de controles van verify_bundle.py gelden zoals voorheen",
    "geen_ml_dsa": "de bibliotheek 'cryptography' met ML-DSA (versie 48 of nieuwer) ontbreekt hier",
    "sleutel_niet_vastgepind": "de handtekening stemt wiskundig overeen, maar de sleutel is niet de vastgepinde van Vidimus: vergelijk 'sleutel_sha256' met app.vidimus.be/pq-sleutel",
    "onvolledig": "pq.json, pq-platform.pem, signer-cert.pem of de vingerafdruk in het manifest ontbreekt of is onleesbaar",
    "vingerafdruk_wijkt_af": "de vingerafdruk in pq.json verschilt van die in het manifest",
    "certificaat_wijkt_af": "het certificaat waarover ondertekend is, verschilt van signer-cert.pem",
    "handtekening_wijkt_af": "de ML-DSA-handtekening stemt niet overeen met vingerafdruk, certificaat en bestaande handtekening",
}


def _heeft_mldsa() -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: F401
        return True
    except ImportError:
        return False


def _cert_der(cert_pem: str) -> bytes:
    romp = cert_pem.split("-----BEGIN CERTIFICATE-----", 1)[1].split("-----END CERTIFICATE-----", 1)[0]
    return base64.b64decode("".join(romp.split()), validate=True)


def certificaat_sha256(cert_pem: str) -> str:
    """SHA-256 van het DER van een PEM-certificaat (hex)."""
    return hashlib.sha256(_cert_der(cert_pem)).hexdigest()


def sleutel_sha256(public_pem: str) -> str:
    """SHA-256 van het DER (SubjectPublicKeyInfo) van een publieke sleutel in PEM (hex)."""
    romp = public_pem.split("-----BEGIN PUBLIC KEY-----", 1)[1].split("-----END PUBLIC KEY-----", 1)[0]
    return hashlib.sha256(base64.b64decode("".join(romp.split()), validate=True)).hexdigest()


def bericht_registratie(hash_hex: str, cert_pem: str, handtekening_b64: str) -> bytes:
    """De bytes die de mede-handtekening dekt: vingerafdruk ‖ SHA-256(DER certificaat) ‖ bestaande handtekening."""
    h = bytes.fromhex(hash_hex)
    if len(h) != 32: raise ValueError("vingerafdruk is geen SHA-256")   # taal: nee (fout voor programma's)
    return h + hashlib.sha256(_cert_der(cert_pem)).digest() + base64.b64decode(handtekening_b64, validate=True)


def controleer_handtekening(public_pem: str, bericht: bytes, pq_handtekening_b64: str) -> bool:
    """ML-DSA-65 over `bericht` met context CONTEXT_REGISTRATIE. Werpt ImportError zonder ML-DSA."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import mldsa
    pub = serialization.load_pem_public_key(public_pem.encode())
    if not isinstance(pub, mldsa.MLDSA65PublicKey): return False
    try:
        pub.verify(base64.b64decode(pq_handtekening_b64, validate=True), bericht, CONTEXT_REGISTRATIE)
        return True
    except (InvalidSignature, ValueError):
        return False


def _uit(check, reden=None, **meer) -> dict:
    return {"check": check, "alg": ALG, "standaard": STANDAARD, "reden": reden, "uitleg": REDENEN.get(reden) if reden else None, **meer}


def _lees(z: zipfile.ZipFile, naam: str, grens: int = MAX_BESTAND) -> str:
    info = z.getinfo(naam)
    if info.file_size > grens: raise ValueError(f"{naam} is te groot")   # taal: nee (fout voor programma's)
    return z.read(naam).decode()


def controleer_bundel(pad, vertrouwd=()) -> dict:
    """De post-kwantum controle van één bundel. `vertrouwd`: extra sleutelvingerafdrukken (SHA-256, hex) die de aanroeper vertrouwt.
    Nooit een uitzondering voor een onleesbare bundel: dan 'check' false of null met de reden."""
    try:
        with zipfile.ZipFile(pad) as z:
            namen = set(z.namelist())
            if BESTAND not in namen: return _uit(None, "van_voor_pq")
            pq = json.loads(_lees(z, BESTAND)); reg = pq.get("registratie") or {}
            m = json.loads(_lees(z, "manifest.json", MAX_MANIFEST)); mreg = m.get("registration") or {}
            pub_pem = _lees(z, SLEUTELBESTAND) if SLEUTELBESTAND in namen else None
            cert_pem = _lees(z, "signer-cert.pem") if "signer-cert.pem" in namen else None
    except (zipfile.BadZipFile, KeyError, ValueError, UnicodeDecodeError, OSError, AttributeError, TypeError):
        return _uit(None, "onvolledig")
    if not (isinstance(reg, dict) and isinstance(mreg, dict)): return _uit(None, "onvolledig")
    if not (pub_pem and cert_pem and reg.get("handtekening_b64") and mreg.get("hash") and mreg.get("signature_b64")):
        return _uit(None, "onvolledig")
    try: vinger = sleutel_sha256(pub_pem)
    except (IndexError, ValueError): return _uit(None, "onvolledig")
    meer = {"sleutel_sha256": vinger, "getekend": reg.get("getekend")}
    # wat pq.json zegt over de vingerafdruk en het certificaat moet overeenstemmen met het manifest en signer-cert.pem
    try: cert_vinger = certificaat_sha256(cert_pem)
    except (IndexError, ValueError): return _uit(None, "onvolledig", **meer)
    if reg.get("hash") not in (None, mreg["hash"]): return _uit(False, "vingerafdruk_wijkt_af", **meer)
    if reg.get("certificaat_sha256") not in (None, cert_vinger): return _uit(False, "certificaat_wijkt_af", **meer)
    if not _heeft_mldsa(): return _uit(None, "geen_ml_dsa", **meer)
    try: ok = controleer_handtekening(pub_pem, bericht_registratie(mreg["hash"], cert_pem, mreg["signature_b64"]), reg["handtekening_b64"])
    except (ValueError, TypeError): ok = False
    if not ok: return _uit(False, "handtekening_wijkt_af", **meer)
    bekend = {str(v).lower() for v in vertrouwd} | set(VIDIMUS_PQ_SHA256)
    if vinger not in bekend: return _uit(None, "sleutel_niet_vastgepind", **meer)
    return _uit(True, None, **meer)


AFSLUITCODE = {True: 0, False: 1, None: 3}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__); sys.exit(2)
    res = controleer_bundel(sys.argv[1])
    print(json.dumps(res, indent=2, ensure_ascii=False))
    woord = {True: "stemt overeen", False: "wijkt af", None: "niet nagerekend"}[res["check"]]   # taal: nee (vaste woorden, zoals verify_bundle.py)
    print(f"post-kwantum mede-handtekening ({ALG}, {STANDAARD}): {woord}" + (f" — {res['uitleg']}" if res.get("uitleg") else ""))   # taal: nee (CLI)
    sys.exit(AFSLUITCODE[res["check"]])
