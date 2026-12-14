# vidimus-verify

**Check a Vidimus proof yourself: offline, without an account, without Vidimus.**

[Vidimus](https://vidimus.be) gives business records cryptographic proof: deliveries, photos, documents, web pages and sensor readings. At the moment of recording, each record gets three things:

1. a **SHA-256 fingerprint**;
2. a **digital signature**;
3. an **external timestamp**, from a time-stamping authority outside the company (RFC 3161), plus an OpenTimestamps anchor in Bitcoin.

Anyone who receives the evidence bundle (a `.zip`) can check that the record has not changed since it was anchored, and when that happened.

The scripts in this repository do that check. They are byte-for-byte the files that `app.vidimus.be` serves, so you can compare the SHA-256 (see [Get the script you can trust](#get-the-script-you-can-trust)).

| File | What it checks |
|---|---|
| [`verify_bundle.py`](verify_bundle.py) | One evidence bundle, or a whole folder of bundles (`--map`). This is the main script. |
| [`verify_pq.py`](verify_pq.py) | The post-quantum co-signature (ML-DSA-65, FIPS 204) that Vidimus has added to new records since December 2026. It runs next to `verify_bundle.py`, not instead of it. |
| [`verify_lijn.py`](verify_lijn.py) | The line of an object: a chain of records, such as the owners of a product passport. It uses `verify_bundle.py` for each record. |

## Quick start

```bash
python3 -m pip install -r requirements.txt
python3 verify_bundle.py bundle.zip
```

You get a bundle from whoever shared the record with you. The owner downloads it from the Vidimus Console (**Evidence bundle**) or through the API (`GET /bundle/{id}`).

More commands:

```bash
python3 verify_bundle.py --map bundles/      # every bundle in a folder: one line each, then a count
python3 verify_pq.py bundle.zip              # post-quantum co-signature
python3 verify_lijn.py object-bundle.zip     # the line of an object
```

The only required library is `cryptography`. Without it, the script still checks what it can and marks signatures and timestamps as *not checked*, with the reason. With `rfc3161ng` and `pyasn1-modules` it also checks the RFC 3161 timestamps, and with `opentimestamps-client` the Bitcoin anchor.

## What `verify_bundle.py` checks

Each check is `true` (agrees), `false` (differs) or `null` (not checked, with the reason in `redenen` and `notes`). A bundle contains up to ten checks:

| Check | What it recomputes |
|---|---|
| `hash` | The record (canonical JSON) plus its attachments, recomputed, equals the fingerprint in the manifest. |
| `merkle` | Fingerprint plus Merkle path (sorted pairs) leads to the group root in the manifest. |
| `signature` | Ed25519 signature of the person or system that submitted the record, over the fingerprint. The certificate belongs to that key and was issued by the organisation's CA. |
| `platform` | Ed25519 signature of Vidimus over `manifest.json`. |
| `ledger` | The group root is in the included log record (the `tx_id` is recomputed from the record). |
| `tsa` | The RFC 3161 timestamp token is present and, with `rfc3161ng`, verified for the root. |
| `qualified_tsa` | If present: the batch root leads via a Merkle path to the qualified root, and the qualified eIDAS timestamp token (GLOBALTRUST) is verified. |
| `bitcoin` | If present: the OpenTimestamps proof, compared with the Bitcoin block from a public explorer. |
| `fabric`, `counter_signature` | If the bundle contains them. |
| `qualified_own` | If present: a qualified timestamp directly on this record's fingerprint, separate from the group. |

The script also always reports whether the bundle contains a counter-signature and a proof of place. These are not checks.

## The result

The output is JSON. The field names and status values are fixed, so programs can rely on them. The values are in Dutch, the language the script was written in:

| `status` | Meaning | Exit code |
|---|---|---|
| `GELDIG` | No check differs; the CA and the platform certificate are the published Vidimus ones (pinned below); and at least one external time witness was verified: an RFC 3161 token chaining to a pinned anchor, or a Bitcoin block compared with a public explorer. | `0` |
| `NIET GELDIG` | At least one check differs. | `1` |
| `ONVOLLEDIG` | Nothing differs, but origin or time could not be established independently. The reason is in `waarom`. | `3` |

Exit code `2` means wrong usage. The field `kop` is the one-line summary meant for people, and `afwijking` names what differs.

## Trust anchors

A bundle can only prove that it is internally consistent. Origin and time count only when they lead to anchors you did not get from the bundle itself. These anchors are pinned in the script:

- **Vidimus root CAs** (SHA-256 of the certificate):
  - `662ea695d3372181631c715eae8e6166bfbd89ae7c0533e0e529280ebb59f0ee`: Vidimus Hoofd-CA 2026, kept offline;
  - `af56ecef571ed578a449f488be0a4857f4f6af3bfa1507debf3e2f216a218af3`: the first CA, for certificates up to 6 October 2026.
- **Vidimus platform certificate:** `5461e374c0d2f304f9d8a084a2074701cf178530b363a758deaf81a77575b983`.
- **Time-stamping authorities:**
  - Sectigo Public Time Stamping Root R46;
  - GLOBALTRUST 2015 QUALIFIED TIMESTAMP 1, as listed on the Austrian EU trusted list.

The same fingerprints are in `VERIFICATIE.md`, which comes with every bundle. This repository is a second, independent place to compare them.

## Get the script you can trust

Every bundle contains a copy of `verify_bundle.py`. Don't rely on that copy: whoever forges a bundle can also replace the script inside it. Use the file from this repository or from `app.vidimus.be`, and compare:

```bash
curl -s https://app.vidimus.be/verify_bundle.py.sha256
shasum -a 256 verify_bundle.py
```

The two values should be the same. A daily job in this repository copies the live files and checks them against their published SHA-256.

## What a successful check shows, and what it doesn't

**It shows** that the record and its attachments are exactly what was anchored, who signed them (which certificate), and that they existed at the time of the external timestamp.

**It doesn't show** that the content was true when it was entered. A wrong temperature that is recorded stays a wrong temperature, but you can prove nobody changed it afterwards.

## Without Python

- **Qualified timestamp:** check it with [DSS](https://ec.europa.eu/digital-building-blocks/DSS/webapp-demo/validation), the validation software of the European Commission.
- **Bitcoin anchor:** check it with `ots verify` from [OpenTimestamps](https://opentimestamps.org).
- **Single record:** open its public verification page. Example: [demo record](https://app.vidimus.be/v/reg_18838643120d).

## Learn more

- [What cryptographic proof is, and its limits](https://vidimus.be/cryptographic-proof.html)
- [How it works, from record to proof](https://vidimus.be/how-it-works.html)
- [Tamper-evident records you can check yourself](https://vidimus.be/tamper-evident-records.html)
- [Questions](https://vidimus.be/questions.html)

## License

MIT. See [LICENSE](LICENSE). Vidimus is a product of VO Initiatives BV, Antwerp, Belgium.
