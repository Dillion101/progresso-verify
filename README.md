# progresso-verify

The open-source checker for **Progresso records integrity**. A school's auditor uses it
to check, on their own computer and without relying on Progresso, that the school's
fees, published marks, report cards, attendance and audit log were never changed
behind the school's back.

Progresso seals each change to those records in its database, links the seals into a
chain per school, signs a checkpoint of every chain each hour and has independent
time-stamp authorities (and, optionally, Bitcoin through OpenTimestamps) witness it.
This program checks all of that from the files a school downloads.

This repository is the only source of the seal format: Progresso's servers build their
proofs with this same code.

## Install

Download a binary for your system from the
[releases](https://github.com/Dillion101/progresso-verify/releases) and check it
against `SHA256SUMS`, or build it from source with Go:

```
go install github.com/Dillion101/progresso-verify/cmd/progresso-verify@latest
```

## Use

The school's administrator downloads, from Settings, Records integrity:

- **Download proof for your auditor**: `records-proof-<n>.json`
- **Download records for your auditor**: `records-export.zip` (optional, every sealed
  record's values, so each seal can be recomputed)

The public key is published by Progresso at `/api/v1/public/records/key` on its
address. Keep a copy of the **first** key you are given and always check with it.

> **Release note:** checking key changes and declared restores (the next two
> paragraphs) comes in the next release; v0.1.1 checks everything else here.

If Progresso ever changes its key, the proof carries a *key change*: a statement signed
by both the old key and the new one and witnessed like a checkpoint. The checker follows
each key change from the key you gave and reports it. A key change that is a
**revocation** (the old key may have leaked) means checkpoints signed by the old key
count only if a time-stamp authority stamped them before the revocation. A different
key with no key change from yours is refused.

If Progresso ever restores a backup, the checkpoint after it **declares the restore**:
which checkpoints were lost and when. The checker says so in plain words
("DECLARED RESTORE") instead of reporting a rewritten history; a seal you hold from
the lost window still fails, so a restore can be declared but never hidden.

```
progresso-verify -key PUBLIC_KEY records-proof.json
progresso-verify -key PUBLIC_KEY -records records-export.zip records-proof.json
```

Useful extras:

| Flag | What it adds |
|---|---|
| `-expect "Seal 4812 · 3fa9c1d2e8b07a64"` | A seal printed on a receipt or report card, or the fingerprint on a termly statement. Proves the records up to it were never rewritten. Give it as often as you like. |
| `-previous old-proof.json` | Last year's proof: everything it showed must still be in the chain. |
| `-bucket URL` | Progresso's public seals bucket: the checkpoints and key changes are fetched from there and compared, so Progresso cannot show you a different history from everyone else, nor hide a key change. For newer checkpoints the published leaf list also shows every school has one leaf. Where the bucket lets anyone list object versions, each object must have one. |
| `-btc-headers headers.json` | Bitcoin block headers you looked up yourself (`{"871234": "MERKLE_ROOT_HEX"}`). Without them a Bitcoin proof is not counted. |
| `-roots roots.pem` | Time-stamp authority roots to trust instead of the system's. |
| `-min-witnesses N` | How many distinct witnesses the checkpoint needs (default 2). |

Exit codes: `0` everything checked out; `1` a check failed (the output says which);
`2` the command was wrong; `3` something could not be confirmed (for example a Bitcoin
proof without headers, or a gap in the history), which is not a failure but is not a
pass either.

## What it does and does not prove

It proves the records match seals that were witnessed by outside parties at the time,
and that the chain was never rewritten. It does not prove the records were right when
they were first entered: a wrong mark entered honestly is sealed as it was entered.

## Licence

Apache License 2.0.
