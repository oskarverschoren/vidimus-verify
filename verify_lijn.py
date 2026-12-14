#!/usr/bin/env python3
"""Vidimus — de lijn van een object narekenen, zonder Vidimus (bouwplan golf 8 §6.4, VERIFICATIE-LIJN.md in de bundel van een object).

Zelfstandig: Python 3 + 'cryptography', en verify_bundle.py in dezelfde map (dat script rekent elke registratie apart na; dit script
importeert het, zonder iets eraan te veranderen). Geen Vidimus-code, geen account, geen netwerk (behalve wat verify_bundle.py zelf voor
Bitcoin opvraagt).
Gebruik de scripts van https://app.vidimus.be/verify_lijn.py en https://app.vidimus.be/verify_bundle.py (elk met .sha256), niet die uit
een bundel die u niet vertrouwt: wie een bundel vervalst, kan ook de scripts erin vervangen.

Gebruik:  python3 verify_lijn.py object-bundel.zip          (leesbare uitvoer)
          python3 verify_lijn.py object-bundel.zip --json   (alles als JSON)

Wat het nagaat, gebeurtenis per gebeurtenis (lijn.json, met de bundel van elke registratie in gebeurtenissen/):
  1. registraties — elke registratie rekent na met verify_bundle.py, komt uit een logboek met sector 'object', en haar vingerafdruk is
                    die in lijn.json; zit de inhoud erin, dan zegt de inhoud zelf hetzelfde als lijn.json (object, n, vorige, houder,
                    soort, voorstel, nieuwe houder);
  2. volgorde     — n loopt van 1 zonder gat; de lijn begint met 'aangemaakt';
  3. aansluiting  — elke 'vorige' is de vingerafdruk van de gebeurtenis ervoor;
  4. regel B      — wie schrijft, is volgens deze lijn de houder (behalve een aanvaarding en een betwisting), en de sleutel die tekende
                    heeft een certificaat van dezelfde CA dat datzelfde houderkenmerk draagt (pseudonym, OID 2.5.4.65);
  5. aanvaarding  — elke aanvaarding verwijst naar de vingerafdruk van het voorstel dat openstond; de nieuwe houder is het houderkenmerk
                    in het certificaat van wie aanvaardde (regel 4), en zit de inhoud erin, dan zegt de getekende aanvaarding hetzelfde;
  6. kop          — de kop van de lijn staat in een verankerd koppenblad (koppen/): het blad object|code|n|vingerafdruk leidt via het
                    Merkle-pad naar de wortel in die registratie (logboek objectkoppen, sleutel objectkoppen.vidimus). Zo is een
                    weggelaten laatste gebeurtenis zichtbaar;
  7. lijn.json    — ondertekend met dezelfde platformsleutel als de registraties (een handtekening die afwijkt: gewijzigd).
Uitkomst: 'de lijn is ongewijzigd en sluit aan', of 'gewijzigd bij gebeurtenis n' met de reden. Kan iets niet nagerekend worden
(een gebeurtenis die nog verankerd wordt, geen verankerd koppenblad, geen lijn.sig, een bundel te groot om veilig na te rekenen), dan
'niet volledig nagerekend'; leiden de certificaten niet naar de gepubliceerde Vidimus-CA, dan 'herkomst niet vastgesteld'. Van een
gebeurtenis die u niet mag lezen, zit de inhoud niet in de bundel: 'inhoud hier niet nagerekend'. Haar houder volgt dan uit het
certificaat; haar soort, n en vorige alleen uit lijn.json (ondertekend door Vidimus), haar vingerafdruk ook uit de getekende 'vorige' van
de gebeurtenis erna als u die mag lezen. De uitkomst zegt dan erbij van hoeveel gebeurtenissen de inhoud niet nagerekend is.
In een gedeelde bundel zit van een gebeurtenis die de houder niet mag lezen alleen een ankerbewijs (ankers/): geen registratiebundel, geen
handtekening, geen certificaat en geen mandaat, dus geen naam (een getekend certificaat bewerken zou zijn handtekening breken). Het script
rekent dan na dat het ankerbewijs het bestand is dat lijn.json noemt, dat zijn vingerafdruk die van lijn.json is, dat het Merkle-pad naar
de wortel van de verankerde groep leidt en dat de tijdstempels (en het Bitcoin-bewijs) over die wortel gaan: 'niet leesbaar voor u ·
vingerafdruk wel aanwezig'. Wie ze tekende (regel 4) en haar plaats in de lijn volgen dan alleen uit lijn.json; de uitkomst zegt erbij
hoeveel zulke gebeurtenissen. Zonder externe tijdsgetuige over haar groep (tijdstempel of Bitcoin-blok) is zo'n gebeurtenis 'niet
volledig nagerekend': dat ze verankerd is, zegt dan alleen Vidimus.
Wat de lijn niet bewijst: dat het label op dit object zit, en dat er na het laatste verankerde koppenblad niets meer bijkwam.
Afsluitcode: 0 (ongewijzigd en sluit aan), 1 (gewijzigd), 3 (niet volledig nagerekend, herkomst niet vastgesteld, of de bundel is niet
te lezen), 2 (verkeerd gebruik).
"""
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import zipfile

VERSIE = "2026-10-30"
LIJN_VERSIE = "vidimus-lijn-1"
HOST = "id.vidimus.be"
MAX_LID_BYTES = 200 * 1024 * 1024
MAX_TOTAAL_BYTES = 2 * 1024 * 1024 * 1024

# Een kopie van het woordenboek (webapp/merk/statuswoorden.js, blok 'object'): dit script blijft zelfstandig. Een test bewaakt de gelijkheid.
WOORDEN = {
    "ongewijzigd": "de lijn is ongewijzigd en sluit aan",
    "gewijzigd": "gewijzigd bij gebeurtenis {n}",
    "niet-volledig": "niet volledig nagerekend",
    "herkomst": "herkomst niet vastgesteld",
    "inhoud-niet": "inhoud hier niet nagerekend",
    "alleen-vingerafdruk": "niet leesbaar voor u · vingerafdruk wel aanwezig",
    "nagerekend": "nagerekend",
    "vastleggen": "wordt vastgelegd",
    "mandaat-niet": "mandaat niet geverifieerd",
    "mandaat-eid": "eID-mandaat · nagekeken door Vidimus",
}
# review B, M1: van een gebeurtenis met alleen haar vingerafdruk bindt geen handtekening object, n en vorige; staan er twee na elkaar,
# dan bindt alleen lijn.json de vingerafdruk van de eerste. De uitkomst zegt dat zelf.
PLAATS = "hun plaats in deze lijn volgt alleen uit lijn.json van Vidimus"
REGELS = ("registraties", "volgorde", "aansluiting", "regel_b", "aanvaarding", "kop", "lijn_ondertekend")
_NAMEN = {"registraties": "registraties", "volgorde": "volgorde (n zonder gat)", "aansluiting": "aansluiting (vorige)",
          "regel_b": "regel B (alleen de houder)", "aanvaarding": "aanvaarding bij haar voorstel", "kop": "kop in een verankerd koppenblad",
          "lijn_ondertekend": "lijn.json ondertekend door Vidimus"}
SECTOR = "object"
KOPPEN_LOGBOEK, KOPPEN_SECTOR, KOPPEN_CN = "objectkoppen", "systeem", "objectkoppen.vidimus"
_VRIJ = ("aanvaard", "betwist")     # geschreven door wie (nog) niet de houder is
_SLUIT_VOORSTEL = ("aanvaard", "geweigerd", "ingetrokken")


def _verify_bundle():
    """verify_bundle.py uit dezelfde map (in de bundel), of verify.py ernaast (in de broncode van Vidimus)."""
    hier = os.path.dirname(os.path.abspath(__file__))
    for naam in ("verify_bundle.py", "verify.py"):
        pad = os.path.join(hier, naam)
        if os.path.isfile(pad):
            spec = importlib.util.spec_from_file_location("verify_bundle", pad)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise FileNotFoundError("verify_bundle.py ontbreekt naast verify_lijn.py")


def _pub(cert_pem: str) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    c = x509.load_pem_x509_certificate(cert_pem.encode())
    return c.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def _pseudonym(cert_pem: str):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    v = x509.load_pem_x509_certificate(cert_pem.encode()).subject.get_attributes_for_oid(NameOID.PSEUDONYM)
    return v[0].value if v else None


class TeGroot(ValueError):
    """Een bundel of een lid boven de grenzen: niet volledig nagerekend, niet gewijzigd."""


def _cn(cert_pem: str):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    v = x509.load_pem_x509_certificate(cert_pem.encode()).subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return v[0].value if v else None


def _zip(pad) -> dict:
    """Alle bestanden van een zip, met dezelfde grenzen als verify_bundle.py (geen zipbom)."""
    uit, totaal = {}, 0
    with zipfile.ZipFile(pad) as z:
        for info in z.infolist():
            totaal += info.file_size
            if info.file_size > MAX_LID_BYTES or totaal > MAX_TOTAAL_BYTES:
                raise TeGroot(f"bundel te groot om veilig na te rekenen ({info.filename})")
        for info in z.infolist():
            uit[info.filename] = z.read(info.filename)
    return uit


class _Stand:
    """Wat tot nu toe gevonden is: per regel True/False/None, de afwijkingen per gebeurtenis, wat niet nagerekend kon worden."""

    def __init__(self):
        self.regels = {k: True for k in REGELS}
        self.regels["kop"] = None
        self.fouten, self.niet, self.notes = [], [], []
        self.herkomst = True
        self.zonder_getuige = 0
        self.inhoud_niet = 0
        self.alleen_vingerafdruk = 0

    def fout(self, n, regel: str, reden: str):
        self.regels[regel] = False
        self.fouten.append({"n": n, "regel": regel, "reden": reden})


def _registratie(vb, bestanden, g, tmp, opties, st: _Stand, bestandsnaam: str, sector: str = SECTOR) -> dict:
    """Eén gebeurtenis: haar bundel narekenen met verify_bundle.py. Geeft {res, manifest, payload, signer_cert, ica, ca, platform}.
    `bestandsnaam` komt nooit uit lijn.json (een volgnummer van het script)."""
    n = g.get("n")
    if g.get("bundel") not in bestanden:
        st.fout(n, "registraties", "de bundel van deze gebeurtenis ontbreekt")
        return {}
    pad = os.path.join(tmp, bestandsnaam)
    with open(pad, "wb") as f:
        f.write(bestanden[g["bundel"]])
    try:
        sub = _zip(pad)
        res = vb.verify_bundle(pad, **opties)
        m = json.loads(sub["manifest.json"])
    except TeGroot as e:
        st.niet.append(f"gebeurtenis {n if n is not None else '(koppenblad)'}: {e}")
        return {}
    except Exception as e:
        st.fout(n, "registraties", f"de bundel van deze gebeurtenis is niet te lezen ({str(e)[:120]})")
        return {}
    af = {k: v for k, v in (res.get("checks") or {}).items() if v is False}
    if af:
        wat = "; ".join(f"{k}: {(res.get('afwijking') or {}).get(k, 'wijkt af')}" for k in af)
        st.fout(n, "registraties", f"de registratie wijkt af ({wat})")
    if (m.get("registration") or {}).get("hash") != g.get("hash"):
        st.fout(n, "registraties", "de vingerafdruk in lijn.json is niet die van de registratie")
    if ((m.get("stream") or {}).get("sector")) != sector:
        st.fout(n, "registraties", f"deze registratie komt niet uit een logboek met sector '{sector}'")
    if not (res.get("herkomst") or {}).get("vertrouwd"):
        st.herkomst = False
    if not res.get("getuigen"):
        st.zonder_getuige += 1
    payload = None
    if (res.get("checks") or {}).get("hash") is True and "registration.json" in sub:
        payload = json.loads(sub["registration.json"])
    return {"res": res, "manifest": m, "payload": payload, "signer_cert": sub.get("signer-cert.pem", b"").decode(),
            "ica": sub.get("org-ica.pem", b"").decode(), "ca": sub.get("org-ca.pem", b"").decode(),
            "platform": sub.get("platform-cert.pem", b"").decode()}


def _schakel(payload: dict, adres: str):
    if isinstance(payload.get("objecten"), list):
        return next((s for s in payload["objecten"] if isinstance(s, dict) and s.get("object") == adres), None)
    return {"object": payload.get("object"), "n": payload.get("n"), "vorige": payload.get("vorige")} if payload.get("object") == adres else None


def _inhoud_zegt_hetzelfde(payload: dict, g: dict, adres: str, st: _Stand) -> None:
    """De inhoud (onder de handtekening) zegt hetzelfde als lijn.json."""
    n = g.get("n")
    s = _schakel(payload, adres)
    verschil = []
    if not s: verschil.append("object")
    else:
        if s.get("n") != n: verschil.append("n")
        if (s.get("vorige") or None) != (g.get("vorige") or None): verschil.append("vorige")
    if payload.get("houder") != g.get("houder"): verschil.append("houder")
    if payload.get("soort") != f"object.{g.get('soort')}": verschil.append("soort")
    if g.get("soort") == "aanvaard":
        if "nieuwe_houder" in payload and payload.get("nieuwe_houder") != g.get("nieuwe_houder"): verschil.append("nieuwe_houder")
        if "nieuwe_houder" in payload and payload.get("nieuwe_houder") != payload.get("houder"):
            st.fout(n, "aanvaarding", "de getekende aanvaarding noemt een andere nieuwe houder dan wie ze tekende")
    if verschil:
        st.fout(n, "aansluiting", "lijn.json zegt iets anders dan de registratie zelf: " + ", ".join(verschil))


def _regel_b_certificaat(vb, bestanden, g, r, st: _Stand) -> None:
    """De sleutel die tekende, heeft een certificaat van dezelfde CA met het houderkenmerk van deze gebeurtenis."""
    n = g.get("n"); naam = g.get("houder_certificaat")
    if not naam or naam not in bestanden:
        st.fout(n, "regel_b", "het certificaat met het houderkenmerk ontbreekt"); return
    pem = bestanden[naam].decode()
    if g.get("houder_certificaat_sha256") and hashlib.sha256(bestanden[naam]).hexdigest() != g["houder_certificaat_sha256"]:
        st.fout(n, "regel_b", f"{naam} is niet het certificaat dat lijn.json noemt"); return
    try:
        if r.get("signer_cert") and _pub(pem) != _pub(r["signer_cert"]):
            st.fout(n, "regel_b", "het houdercertificaat hoort niet bij de sleutel die tekende"); return
        uitgevers = [x for x in (r.get("ica"), r.get("ca")) if x]
        if not any(vb._cert_pub_pem_and_chain(pem, ca)[1] for ca in uitgevers):
            st.fout(n, "regel_b", "het houdercertificaat is niet uitgegeven door de CA in deze bundel"); return
        if _pseudonym(pem) != g.get("houder"):
            st.fout(n, "regel_b", "het certificaat van de sleutel draagt een ander houderkenmerk dan deze gebeurtenis")
    except Exception as e:
        st.fout(n, "regel_b", f"het houdercertificaat is niet te lezen ({str(e)[:80]})")


def _houder(g, i: int, toestand: dict, st: _Stand, payload=None) -> None:
    """Regel B en de aanvaarding: wie volgens de lijn houder is, schrijft; een aanvaarding past bij het voorstel dat openstond. Zit de
    inhoud van de aanvaarding in de bundel, dan telt het voorstel dat de ontvanger zelf tekende (payload), anders dat van lijn.json."""
    n, soort = g.get("n"), g.get("soort")
    if i == 0:
        if soort != "aangemaakt": st.fout(n, "volgorde", "de lijn begint niet met 'aangemaakt'")
        toestand["houder"] = g.get("houder")
        return
    if soort == "aanvaard":
        voorstel = payload.get("voorstel", g.get("voorstel")) if isinstance(payload, dict) else g.get("voorstel")
        if not toestand.get("voorstel") or voorstel != toestand["voorstel"]:
            st.fout(n, "aanvaarding", "de aanvaarding verwijst niet naar de vingerafdruk van het voorstel dat openstond")
        if (g.get("nieuwe_houder") or g.get("houder")) != g.get("houder"):
            st.fout(n, "regel_b", "de nieuwe houder is niet wie aanvaardde")
        toestand["houder"] = g.get("nieuwe_houder") or g.get("houder")
    elif soort not in _VRIJ and g.get("houder") != toestand.get("houder"):
        st.fout(n, "regel_b", "geschreven door wie volgens deze lijn niet de houder was")
    if soort == "voorstel": toestand["voorstel"] = g.get("hash")
    elif soort in _SLUIT_VOORSTEL: toestand["voorstel"] = None


def _deel(a, k: str) -> dict:
    """Een deelobject van het ankerbewijs: {} als het ontbreekt, anders een object; iets anders maakt het ankerbewijs onleesbaar."""
    x = a.get(k)
    if x is None: return {}
    if not isinstance(x, dict): raise ValueError(f"'{k}' is geen object")
    return x


def _ankerbewijs(vb, bestanden, g, opties, st: _Stand) -> None:
    """Een gebeurtenis met alleen haar vingerafdruk (gedeelde bundel, besluit 5): geen inhoud, geen handtekening, geen certificaat. Wel
    na te rekenen: het ankerbewijs is het bestand dat lijn.json (ondertekend) noemt, zijn vingerafdruk is die in lijn.json, het Merkle-pad
    leidt naar de wortel van de groep, en de tijdstempels (en het Bitcoin-bewijs) gaan over die wortel. Een ankerbewijs van de verkeerde
    vorm is 'gewijzigd bij gebeurtenis n', nooit een traceback (review B, L6)."""
    try:
        _ankerbewijs_na(vb, bestanden, g, opties, st)
    except Exception as e:
        st.fout(g.get("n"), "registraties", f"het ankerbewijs is niet te lezen ({str(e)[:80]})")


def _ankerbewijs_na(vb, bestanden, g, opties, st: _Stand) -> None:
    n, naam = g.get("n"), g.get("ankerbewijs")
    if naam not in bestanden:
        st.fout(n, "registraties", "het ankerbewijs van deze gebeurtenis ontbreekt"); return
    data = bestanden[naam]
    if hashlib.sha256(data).hexdigest() != g.get("ankerbewijs_sha256"):
        st.fout(n, "registraties", f"{naam} is niet het ankerbewijs dat lijn.json noemt"); return
    a = json.loads(data)
    if not isinstance(a, dict): raise ValueError("geen object")
    mk = _deel(a, "merkle")
    root, pad = str(mk.get("root") or ""), list(mk.get("path") or [])
    if a.get("hash") != g.get("hash") or a.get("registratie") != g.get("registratie"):
        st.fout(n, "registraties", "het ankerbewijs gaat over een andere vingerafdruk dan lijn.json"); return
    try: in_groep = vb.merkle_verify(g.get("hash"), pad, root)
    except Exception: in_groep = False
    if not in_groep:
        st.fout(n, "registraties", "de vingerafdruk leidt niet naar de wortel van de verankerde groep"); return
    getuigen, notes = 0, []
    ts = _deel(a, "tsa")
    if ts.get("token_b64"):
        ok = vb._token_geldig(ts["token_b64"], root, "tsa", notes)
        if ok is False: st.fout(n, "registraties", "het tijdstempel gaat over een andere groep"); return
        getuigen += ok is True
    q = _deel(a, "qualified")
    if q.get("root"):
        try: pad_ok = q.get("batch_root") == root and vb.merkle_verify(root, list(q.get("path") or []), q["root"])
        except Exception: pad_ok = False
        if not pad_ok: st.fout(n, "registraties", "het pad naar de gekwalificeerde wortel hoort niet bij deze groep"); return
        if q.get("token_b64"):
            ok = vb._token_geldig(q["token_b64"], q["root"], "gekwalificeerd", notes, vb.ANKERS_GEKWALIFICEERD)
            if ok is False: st.fout(n, "registraties", "de gekwalificeerde tijdstempel gaat over een andere wortel"); return
            getuigen += ok is True
    btc = _deel(a, "bitcoin")
    if btc.get("file") and (btc["file"] not in bestanden or hashlib.sha256(bestanden[btc["file"]]).hexdigest() != btc.get("sha256")):
        st.fout(n, "registraties", "het Bitcoin-bewijs is niet het bestand dat het ankerbewijs noemt"); return   # ook als het nog wacht (L7)
    if btc.get("status") == "bitcoin" and btc.get("block_height") and btc.get("file"):
        ok = vb._bitcoin_bewijs(bestanden[btc["file"]], root, int(btc["block_height"]),
                                **({"blok": opties["blok"]} if opties.get("blok") else {}))[0]
        if ok is False: st.fout(n, "registraties", "het Bitcoin-bewijs gaat over een andere groep"); return
        getuigen += ok is True
    er = _deel(a, "evidence_record")
    if er.get("file") and (er["file"] not in bestanden or hashlib.sha256(bestanden[er["file"]]).hexdigest() != er.get("sha256")):
        st.fout(n, "registraties", "het Evidence Record is niet het bestand dat het ankerbewijs noemt"); return
    if not getuigen:   # review B, M1: zonder getuige pint niets de wortel vast; dat ze verankerd is, zegt dan alleen Vidimus
        st.zonder_getuige += 1
        st.niet.append(f"gebeurtenis {n}: alleen de vingerafdruk en geen externe tijdsgetuige (tijdstempel of Bitcoin-blok) over haar "
                       "groep, dus dat ze verankerd is, zegt alleen Vidimus")


_VIA_LINK = ("ontvanger via link", "huurder via link")   # een sleutel in de browser van wie zonder account antwoordde


def _mandaat(r: dict, g: dict) -> str:
    """Het mandaat van wie tekende. Een sleutel *… via link* staat onder de organisatie van de houder, maar wie tekende heeft geen
    mandaat: altijd *mandaat niet geverifieerd*, ook als het manifest het mandaat van die organisatie noemt."""
    try: cn = _cn(r["signer_cert"]) if r.get("signer_cert") else None
    except Exception: cn = None
    if cn and str(cn).startswith(_VIA_LINK): return WOORDEN["mandaat-niet"]
    if r.get("res"):
        sig = ((r["res"].get("details") or {}).get("signature") or {})
        return WOORDEN["mandaat-eid"] if sig.get("mandaat_eid") else WOORDEN["mandaat-niet"]
    return g.get("mandaat") or WOORDEN["mandaat-niet"]


def _kop(vb, bestanden, l: dict, tmp, opties, st: _Stand) -> dict:
    """Regel 6: het verankerde koppenblad. Geeft wat de kop zegt (n, wanneer verankerd)."""
    kb = l.get("koppenbewijs") or {}
    geb = l.get("gebeurtenissen") or []
    if not kb.get("bundel") or kb["bundel"] not in bestanden:
        st.niet.append("deze lijn heeft (nog) geen verankerd koppenblad")
        return {}
    sub_st = _Stand()
    r = _registratie(vb, bestanden, {"n": None, "bundel": kb["bundel"], "hash": (kb.get("registratie_hash") or None)}, tmp, opties, sub_st,
                     "koppenblad.zip", KOPPEN_SECTOR)
    if not r and sub_st.niet:
        st.niet.extend(sub_st.niet)
        return {}
    res = r.get("res") or {}
    checks = res.get("checks") or {}
    payload = r.get("payload") or {}
    if any(v is False for v in checks.values()) or checks.get("merkle") is not True or payload.get("wortel") != kb.get("wortel"):
        st.fout(None, "kop", "het koppenblad is niet het verankerde: de registratie in koppen/ wijkt af of noemt een andere wortel")
        return {}
    try: cn = _cn(r.get("signer_cert") or "")
    except Exception: cn = None
    m = r.get("manifest") or {}
    if (m.get("stream") or {}).get("name") != KOPPEN_LOGBOEK or (m.get("stream") or {}).get("sector") != KOPPEN_SECTOR or cn != KOPPEN_CN:
        st.fout(None, "kop", f"de registratie in koppen/ komt niet uit het logboek {KOPPEN_LOGBOEK} van Vidimus (sleutel {KOPPEN_CN})")
        return {}
    if not (res.get("herkomst") or {}).get("vertrouwd"): st.herkomst = False
    pcert = bestanden.get("platform-cert.pem", b"").decode()
    if r.get("platform") and pcert and r["platform"] != pcert:   # besluit 5: lijn.json kan gebeurtenissen dragen zonder eigen bundel
        st.fout(None, "lijn_ondertekend", "lijn.json is ondertekend met een ander platformcertificaat dan het koppenblad")
        return {}
    leaf = hashlib.sha256(str(kb.get("blad") or "").encode("utf-8")).hexdigest()
    delen = str(kb.get("blad") or "").split("|")
    obj = l.get("object") or {}
    if (len(delen) != 4 or not delen[2].isdigit() or not vb.merkle_verify(leaf, kb.get("pad") or [], kb.get("wortel"))
            or delen[0] != obj.get("id") or delen[1] != obj.get("code")):
        st.fout(None, "kop", "het blad hoort niet bij dit object of leidt niet naar de verankerde wortel")
        return {}
    kn, kh = int(delen[2]), delen[3]
    if kn < 1:
        st.fout(None, "kop", "het blad noemt geen gebeurtenis")
        return {}
    uit = {"n": kn, "vingerafdruk": kh, "verankerd": res.get("anchored_at") or res.get("created"), "registratie": res.get("registration_id")}
    if kn > len(geb):
        st.fout(len(geb) + 1, "kop", f"het verankerde koppenblad telt {kn} gebeurtenissen, deze lijn {len(geb)}: de laatste ontbreken")
    elif (geb[kn - 1] or {}).get("hash") != kh:
        st.fout(kn, "kop", f"de vingerafdruk van gebeurtenis {kn} is niet die in het verankerde koppenblad")
    else:
        st.regels["kop"] = True
        if kn < len(geb):
            st.niet.append(f"gebeurtenis {kn + 1} tot {len(geb)} staat nog in geen verankerd koppenblad")
    return uit


def _uitkomst(st: _Stand, totaal: int) -> dict:
    if st.fouten:
        eerste = sorted(st.fouten, key=lambda f: (not isinstance(f["n"], int), f["n"] if isinstance(f["n"], int) else 0))[0]
        woord = WOORDEN["gewijzigd"].replace("{n}", str(eerste["n"])) if isinstance(eerste["n"], int) else "gewijzigd"
        return {"sleutel": "gewijzigd", "woord": woord, "gebeurtenis": eerste["n"], "regel": eerste["regel"], "reden": eerste["reden"]}
    if not st.herkomst:
        return {"sleutel": "herkomst", "woord": WOORDEN["herkomst"], "gebeurtenis": None, "regel": None,
                "reden": "de certificaten in deze bundel leiden niet naar de gepubliceerde Vidimus-CA of het gepubliceerde platformcertificaat"}
    if st.regels["lijn_ondertekend"] is not True:
        st.niet.append("lijn.json is niet ondertekend (lijn.sig of platform-cert.pem ontbreekt)")
    if st.niet:
        return {"sleutel": "niet-volledig", "woord": WOORDEN["niet-volledig"], "gebeurtenis": None, "regel": None, "reden": "; ".join(st.niet)}
    woord = WOORDEN["ongewijzigd"]
    if st.inhoud_niet:
        woord += f" (van {st.inhoud_niet} van de {totaal} gebeurtenissen is de inhoud niet nagerekend)"
    if st.alleen_vingerafdruk:
        woord += f" (van {st.alleen_vingerafdruk} van de {totaal} gebeurtenissen alleen de vingerafdruk: niet leesbaar voor u; {PLAATS})"
    return {"sleutel": "ongewijzigd", "woord": woord, "gebeurtenis": None, "regel": None, "reden": "", "inhoud_niet": st.inhoud_niet,
            "alleen_vingerafdruk": st.alleen_vingerafdruk}


def _lijn_json(raw: bytes) -> dict:
    """lijn.json met de vorm die dit script verwacht; anders ValueError (afsluitcode 3, niet 'gewijzigd')."""
    l = json.loads(raw)
    geb = l.get("gebeurtenissen") if isinstance(l, dict) else None
    if not isinstance(geb, list) or not all(isinstance(g, dict) for g in geb) or not isinstance(l.get("object") or {}, dict) \
            or not isinstance(l.get("koppenbewijs") or {}, dict):
        raise ValueError("lijn.json is niet te lezen als de lijn van een object")
    return l


def _ondertekend(vb, bestanden: dict, raw: bytes, st: _Stand) -> str:
    """Regel 7. Een lijn.sig die er is maar niet past: gewijzigd. Geen lijn.sig of geen platformcertificaat: niet volledig."""
    pcert = bestanden.get("platform-cert.pem", b"").decode()
    sig = bestanden.get("lijn.sig")
    if not pcert or not sig:
        st.regels["lijn_ondertekend"] = None
        return pcert
    try: ok = vb._ed_verify(_pub(pcert), raw, sig)
    except Exception: ok = False
    if not ok: st.fout(None, "lijn_ondertekend", "lijn.sig is geen handtekening van Vidimus over deze lijn.json")
    return pcert


def _per_gebeurtenis(vb, bestanden, l: dict, adres: str, pcert: str, tmp, opties, st: _Stand) -> list:
    per, toestand, vorige = [], {}, None
    for i, g in enumerate(l["gebeurtenissen"]):
        if g.get("n") != i + 1: st.fout(i + 1, "volgorde", f"gebeurtenis {i + 1} ontbreekt of staat niet op haar plaats")
        g = {**g, "n": i + 1}   # vanaf hier telt de plaats: n uit lijn.json komt in geen bestandsnaam en geen uitkomst
        n = i + 1
        if (g.get("vorige") or None) != vorige: st.fout(n, "aansluiting", "'vorige' is niet de vingerafdruk van de gebeurtenis ervoor")
        r = {}
        if g.get("ankerbewijs"):   # gedeelde bundel, besluit 5: alleen de vingerafdruk, geen handtekening en geen certificaat
            _ankerbewijs(vb, bestanden, g, opties, st)
        elif g.get("bundel"):
            r = _registratie(vb, bestanden, g, tmp, opties, st, f"gebeurtenis-{i + 1}.zip")
            if r.get("payload") is not None: _inhoud_zegt_hetzelfde(r["payload"], g, adres, st)
            if r.get("platform") and pcert and r["platform"] != pcert:
                st.fout(n, "lijn_ondertekend", "lijn.json is ondertekend met een ander platformcertificaat dan deze registratie")
            if r: _regel_b_certificaat(vb, bestanden, g, r, st)
        else:
            st.niet.append(f"gebeurtenis {n} wordt nog verankerd")
        _houder(g, i, toestand, st, r.get("payload"))
        inhoud = (WOORDEN["alleen-vingerafdruk"] if g.get("ankerbewijs") else WOORDEN["nagerekend"] if r.get("payload") is not None
                  else WOORDEN["inhoud-niet"] if g.get("bundel") else WOORDEN["vastleggen"])
        if inhoud == WOORDEN["inhoud-niet"]: st.inhoud_niet += 1
        if inhoud == WOORDEN["alleen-vingerafdruk"]: st.alleen_vingerafdruk += 1
        per.append({"n": n, "soort": g.get("soort"), "registratie": g.get("registratie"), "inhoud": inhoud, "mandaat": _mandaat(r, g),
                    "registratie_kop": ((r.get("res") or {}).get("kop") or {}).get("woord"), "vastgelegd": g.get("vastgelegd")})
        vorige = g.get("hash")
    return per


def verify_lijn(path, vertrouwde_ca=(), vertrouwd_platform=(), blok=None) -> dict:
    """De lijn van een object. `vertrouwde_ca` / `vertrouwd_platform` gaan ongewijzigd naar verify_bundle.py (een deskundige laat ze leeg).
    Een bundel boven de grenzen geeft TeGroot, een onleesbare lijn.json ValueError: beide zijn 'niet volledig nagerekend', niet 'gewijzigd'."""
    vb = _verify_bundle()
    opties = {"vertrouwde_ca": vertrouwde_ca, "vertrouwd_platform": vertrouwd_platform, **({"blok": blok} if blok else {})}
    st = _Stand()
    bestanden = _zip(path)
    raw = bestanden.get("lijn.json")
    if raw is None: raise ValueError("lijn.json ontbreekt: dit is geen bundel van een object")
    l = _lijn_json(raw)
    pcert = _ondertekend(vb, bestanden, raw, st)
    obj = l.get("object") or {}
    adres = f"{HOST}/o/{obj.get('code')}"
    if obj.get("adres") != adres: st.fout(None, "aansluiting", "het adres van het object past niet bij zijn code")
    with tempfile.TemporaryDirectory() as tmp:
        per = _per_gebeurtenis(vb, bestanden, l, adres, pcert, tmp, opties, st)
        kop = _kop(vb, bestanden, l, tmp, opties, st)
    if not l["gebeurtenissen"]: st.fout(1, "volgorde", "de lijn heeft geen gebeurtenissen")
    return {"versie": VERSIE, "object": {"code": obj.get("code"), "adres": adres, "omschrijving": obj.get("omschrijving")},
            "uitkomst": _uitkomst(st, len(per)), "regels": dict(st.regels), "afwijkingen": st.fouten, "gebeurtenissen": per, "kop": kop,
            "voor": l.get("voor"), "notes": st.notes,
            "tijd": (f"bij {st.zonder_getuige} van {len(per)} gebeurtenissen is geen externe tijdsgetuige nagerekend (tijdstempel of "
                     "Bitcoin-blok): hun tijd is die van de server van Vidimus" if st.zonder_getuige else None)}


def cli_regels(r: dict) -> list:
    code = r["object"]["code"] or ""
    regels = [f"LIJN van object {' '.join(x for x in (code[:4], code[4:8], code[8:]) if x)} ({r['object']['adres']})", ""]
    for g in r["gebeurtenissen"]:
        regels.append(f"  {g['n']!s:>3}  {g['soort'] or '?':<12} {g['inhoud']:<28} {g['mandaat']}"
                      + (f" · registratie: {g['registratie_kop']}" if g.get("registratie_kop") else ""))
    regels += ["", "PER REGEL"]
    zonder_aanvaarding = not any(g.get("soort") == "aanvaard" for g in r["gebeurtenissen"])
    for k in REGELS:
        v = r["regels"].get(k)
        woord = 'stemt overeen' if v is True else ('wijkt af' if v is False else 'niet nagerekend')
        if k == "aanvaarding" and v is True and zonder_aanvaarding: woord = "niet van toepassing"   # eindreview L1: geen aanvaarding in de lijn
        regels.append(f"  {woord:<17} {_NAMEN[k]}")
    kop = r.get("kop") or {}
    regels.append("")
    regels.append(f"KOP: gebeurtenis {kop['n']} in een verankerd koppenblad (verankerd {kop.get('verankerd') or 'op een onbekend tijdstip'}, UTC)" if kop.get("n")
                  else "KOP: geen verankerd koppenblad nagerekend")
    for a in r["afwijkingen"]:
        regels.append(f"  – gebeurtenis {a['n'] if a['n'] else '–'}: {a['reden']}")
    u = r["uitkomst"]
    regels += ["", f"UITKOMST: {u['woord']}" + (f" · {u['reden']}" if u.get("reden") else "")]
    if r.get("tijd"): regels.append(f"  – tijd: {r['tijd']}")
    return regels


AFSLUITCODE = {"ongewijzigd": 0, "gewijzigd": 1}


def main(argv) -> int:
    args = [a for a in argv if a != "--json"]
    if len(args) != 1:
        print(__doc__)
        return 2
    try:
        uit = verify_lijn(args[0])
    except (OSError, ValueError, KeyError, TypeError, AttributeError, zipfile.BadZipFile) as e:
        # TeGroot is een ValueError. Een bundel die niet te lezen is, is niet nagerekend: nooit afsluitcode 1 ('gewijzigd').
        print(f"UITKOMST: {WOORDEN['niet-volledig']} · {str(e)[:300]}")
        return 3
    print(json.dumps(uit, indent=2, ensure_ascii=False) if "--json" in argv else "\n".join(cli_regels(uit)))
    return AFSLUITCODE.get(uit["uitkomst"]["sleutel"], 3)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
