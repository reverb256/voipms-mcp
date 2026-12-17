# voipms-mcp

A gated [Model Context Protocol](https://modelcontextprotocol.io) server
for the full VoIP.ms API: balance, DIDs, subaccounts, routing, IVR, ring
groups, queues, voicemail, SMS/MMS, fax, CDR, recordings, callback,
DISA, SIP URI, conference, e911, LNP, and reseller clients. 222
catalogued methods, one MCP tool each, plus method listing and audit
tail tools.

Open source, generic, and parameterized. Nothing operator-specific is
hardcoded: credentials, caps, enabled risk classes, audit location, and
base URL all come from configuration.

## Safety first

Telephony APIs spend money and message real people, so this server is
read-open and everything else gated:

- **Read** methods (balance, DID inventory, CDR, voicemail, recordings,
  searches) work once credentials are configured.
- **Write, spend, send, and delete** methods are denied by default.
  Each call needs the operator to enable that risk class, a signed
  approval bound to the exact method and parameters, and headroom under
  per-call and per-day caps.
- Approvals are HMAC-signed with a secret separate from the VoIP.ms API
  password, expire within an hour, and cannot be replayed onto
  different parameters.
- Every attempt lands in a hash-chained audit log with credentials,
  PINs, message bodies, and file payloads redacted.
- Credentials are injected from your secret store, or a `chmod 600`
  JSON secret file. They are sent by POST form, never in a URL.
- Post-quantum hybrid defaults where Astral controls the protocol:
  approvals carry `ML-DSA-65+Ed25519` and Astral-controlled key
  establishment defaults to `ML-KEM-768+X25519`, hybrid required by
  default. Classical-only, post-quantum-only, unknown, or missing
  approval algorithm identifiers deny. The VoIP.ms API, SIP trunk,
  and provider TLS are provider-controlled and are never relabelled
  hybrid. The passkey root remains classical. No quantum-proof claim.
  No personal information in tokens, schema, logs, or backups. This
  tool augments and empowers employees with extra hands, never
  replacement.

See [docs/safety-model.md](docs/safety-model.md) for the full model.

## Setup

Requirements: Python 3.11+, a VoIP.ms account with the API enabled in
the portal (Main Menu, SOAP & REST/JSON API), an API password distinct
from your portal password, and your egress IP whitelisted there.

```bash
git clone https://github.com/<owner>/voipms-mcp.git
cd voipms-mcp
pip install .
cp .env.example .env   # names only; inject real values from your secret store
```

Configuration (environment, or the same names in a secret file):

| Variable | Meaning |
| --- | --- |
| `VOIPMS_API_USERNAME` | VoIP.ms account email |
| `VOIPMS_API_PASSWORD` | API password from the portal, not the login password |
| `VOIPMS_APPROVAL_SECRET` | Signing secret for human approvals |
| `VOIPMS_SECRET_FILE` | Optional JSON secret file path, must be `chmod 600` |
| `VOIPMS_ENABLED_RISKS` | Comma list: `write,spend,send,delete` (default none) |
| `VOIPMS_MAX_SPEND_PER_CALL` / `_PER_DAY` | Declared-spend caps (default 0) |
| `VOIPMS_MAX_SENDS_PER_DAY` / `_DELETES_` / `_WRITES_` | Daily caps (default 0) |
| `VOIPMS_AUDIT_PATH` | Hash-chained audit JSONL path |
| `VOIPMS_DRY_RUN` | `1` exercises gating and audit with no network call |
| `VOIPMS_BASE_URL` | Override only for tests or a mock |
| `VOIPMS_REQUIRE_PQ_HYBRID` | Hybrid post-quantum approvals required (default `true`) |
| `VOIPMS_APPROVAL_SIGNATURE_ALGORITHM` | Approval algorithm (default `ML-DSA-65+Ed25519`) |
| `VOIPMS_KEM_ALGORITHM` | Astral-controlled key establishment (default `ML-KEM-768+X25519`) |

## Use with an MCP client

```json
{
  "mcpServers": {
    "voipms": {
      "command": "voipms-mcp",
      "args": ["serve"],
      "env": {
        "VOIPMS_API_USERNAME": "you@example.com",
        "VOIPMS_AUDIT_PATH": "/var/lib/voipms-mcp/audit.jsonl"
      }
    }
  }
}
```

Inject `VOIPMS_API_PASSWORD` and `VOIPMS_APPROVAL_SECRET` through your
secret store or MCP client's secret mechanism, not plaintext config
where you can avoid it.

Read example (tool `voipms_getBalance`):

```json
{"params": {"advanced": 1}}
```

Method parameters pass through exactly as documented in the VoIP.ms
portal API reference. This project catalogues methods and policy; it
does not invent parameter schemas the portal keeps behind login.
`voipms_list_methods` filters the catalogue by domain and risk.

## Approving a gated call (human side)

```bash
export VOIPMS_APPROVAL_SECRET=...   # from your secret store
voipms-mcp approve sendSMS \
  --params '{"did":"5550100","dst":"5550101","message":"hello"}' \
  --max-spend 0.01 --ttl-seconds 900
```

Paste the printed approval object into the tool call's `approval`
field, with byte-identical params. Any change invalidates it.

## Develop

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m voipms_mcp list --domain sms
```

Tests mock the transport. No test or CI job makes a live call, spends,
sends, or deletes anything.

## Notes and limits

- SMS/MMS application-to-person delivery needs VoIP.ms A2P
  verification, and carrier rules apply. This server does not bypass
  any provider verification, consent, or anti-spam requirement.
- Declared spend is checked against caps; reconcile actual charges
  with transaction history and CDR.
- e911 provisioning carries legal and safety duties. Validate
  addresses, keep them current, and follow VoIP.ms guidance.

## Licence and contributing

MIT, see [LICENSE](LICENSE). Contributions welcome, see
[CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
Not affiliated with VoIP.ms.
