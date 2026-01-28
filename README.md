<p align="center">
  <img src="docs/banner.svg" alt="tamperlog: a chain of signed ledger blocks with one tampered block in red" width="100%">
</p>

<h1 align="center">tamperlog</h1>

<p align="center">
  A signed, hash-chained event ledger that shows exactly which record was changed, removed or moved.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-58c4a7" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/TypeScript-strict-3178c6" alt="TypeScript, strict mode">
  <img src="https://img.shields.io/badge/Node.js-%E2%89%A5%2022-5fa04e" alt="Node.js 22 or newer">
</p>

![tamperlog demo](docs/demo.gif)

On a plant floor, the log of who overrode a setpoint or acknowledged an alarm is usually a file or a table that an administrator can edit. tamperlog writes those events to an append-only JSONL file in which every entry is hashed, linked to the one before it and signed. Anyone with the public key can check the file offline and see which entry no longer holds.

## Features

- **Hash chain, Merkle tree and signatures.** SHA-256 links, RFC 6962 style Merkle roots and Ed25519 signatures, all from Node's built-in `node:crypto`. There are no runtime dependencies.
- **Exact findings.** The verifier tells edited, forged, deleted, moved, duplicated and cut-off entries apart, and names their index.
- **A schema for OT and compliance.** PLC setpoint overrides, alarm acknowledgements, PPE camera observations, operator logins and CI deployments. Unknown or misspelled fields are rejected before they are signed.
- **Anomaly rules.** Setpoint bursts, large jumps, values outside engineering limits, changes that bypassed the ledger, mass alarm acknowledgement, login guessing and unapproved deployments.
- **Signed exports.** JSON bundles carry an inclusion proof for every entry. CSV files come with a signed manifest.
- **Local dashboard.** A read-only page that draws the chain and lets you try out tampering on a copy in memory.
- **Python verifier.** One file, standard library only, for hosts without Node. It checks signatures too if `cryptography` is installed.

## Quick Start

You need Node.js 22 or newer.

```bash
git clone https://github.com/IlyaSukhanov04/tamperlog.git
cd tamperlog
npm install
npm run build
npm link        # makes the `tamperlog` command available
```

Generate a simulated shift with some suspicious behaviour in it, plus a copy in which entry 4 was edited:

```bash
tamperlog simulate --out demo-shift --incidents all --tamper edit@4

tamperlog verify demo-shift/shift.jsonl --pubkey demo-shift/demo.pub
tamperlog verify demo-shift/shift.tampered.jsonl --pubkey demo-shift/demo.pub
tamperlog audit-anomalies demo-shift/shift.jsonl
tamperlog serve demo-shift/shift.jsonl --pubkey demo-shift/demo.pub
```

The second `verify` exits with 1 and prints:

```text
✖ TAMPERED  demo-shift/shift.tampered.jsonl  72 entries  at #4
  ...
  error    #4       CONTENT_TAMPERED      content does not match the recorded hash
```

To start a ledger of your own:

```bash
tamperlog keygen --out keys
tamperlog init audit.jsonl --key keys/tamperlog.key --site "Plant 4"
tamperlog append audit.jsonl --key keys/tamperlog.key \
  --type plc.setpoint_override --actor op.reyes --source HMI-02 \
  --data '{"plc":"PLC-07","tag":"TIC-101.SP","unit":"°C","oldValue":72.5,"newValue":74,"lowLimit":40,"highLimit":95}'
tamperlog verify audit.jsonl --pubkey keys/tamperlog.pub
```

If your shell strips the quotes, put the payload in a file and pass `--data @payload.json`.

### From code

```ts
import { Ledger, loadPrivateKey } from 'tamperlog';

const ledger = Ledger.open('audit.jsonl', { privateKey: loadPrivateKey('keys/tamperlog.key') });

ledger.append({
  type: 'alarm.acknowledged',
  actor: 'op.reyes',
  source: 'SCADA-A',
  payload: {
    alarmId: 'ALM-2041',
    tag: 'PT-204.HI',
    severity: 'high',
    message: 'Discharge pressure high',
    raisedAt: '2025-12-22T06:04:10.000Z',
  },
});
```

### Without Node

```bash
python python/verify_ledger.py audit.jsonl --pubkey keys/tamperlog.pub
```

Without the `cryptography` package the script checks hashes, links, order and the checkpoint, and says that signatures were not checked. Add `--require-signatures` to make that an error.

## Architecture

```mermaid
flowchart LR
  subgraph host [Recording host]
    E[Event] --> V[Schema check]
    V --> S["Seal: hash, link, sign"]
    K[(Private key)] --> S
    S --> L[(audit.jsonl)]
    S --> C[(audit.jsonl.head.json)]
  end
  subgraph anywhere [Anywhere, offline]
    P[(Public key)] --> R[Verifier]
    L --> R
    C --> R
    R --> T[Tampered indices]
    R --> A[Anomaly rules]
    R --> B[Signed bundle]
    R --> D[Dashboard]
  end
```

Each line of the ledger is one entry in canonical JSON (sorted keys, no whitespace):

| Field | Meaning |
| --- | --- |
| `index`, `timestamp` | Position in the ledger and UTC time of recording |
| `type`, `actor`, `source`, `payload` | The event |
| `prevHash` | Hash of the entry before it, 64 zeros for the first |
| `keyId` | Fingerprint of the signing key |
| `hash` | SHA-256 over all fields above |
| `signature` | Ed25519 signature over `hash` |

After every append, the writer also signs a checkpoint with the number of entries and their Merkle root. A chain that lost its last entries is still a valid chain, so the checkpoint is what reveals a cut-off end.

### What it protects against

| Someone without the private key... | Finding |
| --- | --- |
| edits an entry | `CONTENT_TAMPERED` |
| edits an entry and recomputes its hash | `SIGNATURE_INVALID` |
| deletes, moves or replays entries | `ENTRY_DELETED`, `ENTRY_REORDERED`, `ENTRY_DUPLICATED` |
| cuts entries off the end | `LEDGER_TRUNCATED` |
| rewrites the whole ledger with another key | `KEY_MISMATCH`, if you pass `--pubkey` |

### What it does not protect against

- **A stolen private key.** Whoever holds it can write a new, valid history. Keep the key on the recording host, and copy checkpoints or entry hashes somewhere else regularly. `--checkpoint` and `--expect-hash` check a ledger against them.
- **An old ledger restored together with its old checkpoint.** Again, only a copy kept elsewhere reveals this.
- **False events.** A signature shows what was recorded, not that it was true.

There is one key per ledger and no key rotation yet. tamperlog is a building block for an audit trail and has not been certified against any standard.

### Dashboard

![Dashboard showing a tampered setpoint entry](docs/dashboard.png)

`tamperlog serve` listens on 127.0.0.1 only, answers nothing but `GET` requests and never writes to the ledger.

## CLI Reference

| Command | What it does |
| --- | --- |
| `keygen` | Create an Ed25519 key pair |
| `init` | Start a ledger with a signed genesis entry |
| `append` | Validate, sign and append one event, or a batch with `--stdin` |
| `verify` | Check a ledger, or an export with `--bundle` |
| `audit-anomalies` | Look for suspicious patterns in the verified entries |
| `export` | Write a signed JSON or CSV bundle, optionally filtered |
| `simulate` | Generate a realistic shift, with incidents and tampering on request |
| `serve` | Open the dashboard |

`tamperlog <command> --help` lists all options. The most useful ones:

```bash
# one {type, actor, source, payload} object per line
tamperlog append audit.jsonl --key keys/tamperlog.key --stdin < events.ndjson

# fail on warnings too, for scheduled checks
tamperlog verify audit.jsonl --pubkey keys/tamperlog.pub --strict --json

# tune the burst rule and fail when something serious turns up
tamperlog audit-anomalies audit.jsonl --burst-count 4 --burst-window 60 --fail-on high

# export one kind of event for a period, then check the result
tamperlog export audit.jsonl --key keys/tamperlog.key --out december.csv \
  --types plc.setpoint_override --from 2025-12-01 --to 2025-12-31T23:59:59Z
tamperlog verify --bundle december.csv --pubkey keys/tamperlog.pub
```

Exit codes: `0` fine, `1` check failed, `2` wrong usage or unreadable input.

## Testing

```bash
npm test               # Vitest
npm run test:python    # Python verifier
npm run typecheck
```

The suite damages ledgers at every position and checks that the verifier names the right entry. It also runs the TypeScript and Python verifiers on the same files and compares their reports. CI covers Linux and Windows.

`python scripts/render_demo.py` renders the animation above from real CLI output. It needs Pillow and a built project.

## License

[MIT](LICENSE) © 2025 Ilya Sukhanov
