# Research archive: daily honeypot harvest

Every day at 00:20 UTC, core-arm packs the previous UTC day of honeypot data and uploads it, encrypted,
to **two independent clouds** (Oracle Object Storage and Backblaze B2). The archive is independent of
any SIEM, so the dataset stays the same while Elastic, Sentinel or Wazuh come and go.

## What is archived

| Object (in both clouds) | Contents | Encrypted on |
|---|---|---|
| `core/YYYY/MM/DAY.core.tar.age` | raw Cowrie JSON events (unmodified lines), threat-intel verdicts, alerts, reports, `manifest.json` | core-arm |
| `bulk/YYYY/MM/DAY.bulk.tar` | session recordings + **new** malware samples (each sample once, ever), each with `SHA256SUMS` taken on the honeypot | **the honeypot** |

`manifest.json` records counts, SHA-256 of every part, missing files, tool versions and method notes,
which makes the methodology section of a paper reproducible.

## Security design

- **Encrypted before upload** with an `age` public key. The private key exists only on the owner's Mac
  (passphrase-protected) and an offline backup. Neither cloud, nor any lab server, can read the archive.
- **Malware never exists unencrypted outside the honeypot.** A forced-command account (`archpack`) on the
  honeypot can only read recordings/samples and return them encrypted: no shell, no other command,
  names are validated (no path tricks).
- **Write-only uploads.** Oracle: core-arm's instance principal may only create and list objects in one
  bucket (no read, overwrite, delete, no key on disk). Backblaze: a key with **only** `writeFiles` on one
  bucket (created via the API, see `b2-mint-key.py`; the console's "Write Only" preset also allows deletes).
- **Immutable for 730 days per file.** Oracle: a locked retention rule (permanent, can only be extended).
  Backblaze: Object Lock in governance mode (the upload key can never delete; only the master key,
  used deliberately, could, e.g. for a legal data-removal request). `b2-lock.py` sets it.
- **Least privilege on core-arm.** User `socarchive` (no login, no sudo) reads the pulled logs, a read-only
  Elastic API key reads three indices (denied raw events), systemd sandbox, `Nice=19`, `CPUQuota=50%`,
  `MemoryMax=512M`.
- **Caps** keep both clouds in their free tier and leave Oracle space for other projects: Oracle 4 GB,
  Backblaze 9.5 GB; bulk stops 0.5 GB before the cap so the small core part always fits.

## Files

| File | Runs on | Purpose |
|---|---|---|
| `h1-measure.sh` | Mac | read-only sizing before building |
| `h4-setup.sh` | Mac | `honeypot`, `install`, `dry DAY`, `one DAY`, `enable`, `status`, `update` |
| `soc-harvest` | core-arm | the daily job (`run`, `dry`, `one`, `status`) |
| `es_export.py`, `b2_upload.py` | core-arm | Elastic export, Backblaze upload (stdlib only) |
| `hp-pack` | honeypot | the forced command that packs + encrypts |
| `b2-mint-key.py` | Mac | create the writeFiles-only Backblaze key |
| `b2-lock.py` | Mac | Backblaze Object Lock (governance, 730 days) for the bucket and existing files |
| `h4-safety-check.sh` | Mac | read-only proof that nothing else changed |
| `h5-restore-test.sh` | Mac | restore one day and verify every file |

Private settings (the Backblaze bucket name) live in `harvest/archive.local.conf`, which is git-ignored.

## Daily operation

```bash
bash harvest/h4-setup.sh status     # days archived, space used per cloud, last run
```

A failed upload stays queued on core-arm and is retried at the next run; a day is only marked done
when both clouds have it (or a cap was reached). Missed runs catch up automatically (`Persistent=true`).

## Restoring data

Download the day's objects from either cloud with your own account, then
`bash harvest/h5-restore-test.sh DAY`. Recordings are checked against the honeypot's checksums;
malware packages are never decrypted on a workstation (open them only in an isolated analysis VM).

## Research ethics

Attacker IP addresses are personal data under UK/EU GDPR. The raw archive stays private; published
datasets use pseudonymised IPs (keyed hash, key kept offline), keeping country/ASN for analysis.
Credentials tried by attackers are published only in aggregate; malware is shared by hash, never as binaries.
