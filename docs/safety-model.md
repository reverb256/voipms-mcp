# Safety model

| Risk | Examples | Default | Requirements |
| --- | --- | --- | --- |
| read | balance, DIDs, CDR, voicemail list | open | credentials configured |
| write | routing, IVR, ring group, queue, subaccount config | denied | enable `write`, signed approval, daily cap |
| spend | order DID/fax, back order, payment, charge, e911 provision | denied | enable `spend`, signed approval with declared `max_spend`, per-call and daily caps |
| send | SMS, MMS, fax, email copies | denied | enable `send`, signed approval, daily send and spend caps |
| delete | cancel DID/fax, delete SMS/voicemail/recording, remove routing objects | denied | enable `delete`, signed approval, daily cap |

Approvals expire within one hour and sign the exact method plus exact
parameters, so an approval for one number, message, or price cannot be
replayed onto another. Keep `VOIPMS_APPROVAL_SECRET` in a human-side
secret store when approvals must be a human step; the server only needs
it to verify, so a deployment that must not self-approve should inject
it through a path the calling agent cannot read or reuse for signing
elsewhere. Rotate it like any signing key.

Declared spend is an operator assertion checked against caps; VoIP.ms
does not quote every order in advance through this API, so set caps
conservatively and reconcile with `getTransactionHistory` and CDR.

Dry run (`VOIPMS_DRY_RUN=1`) exercises gating and audit without any
network call.

Post-quantum defaults: approvals sign as ML-DSA-65+Ed25519 and
Astral-controlled key establishment runs ML-KEM-768+X25519 by
default, hybrid required. Classical-only, post-quantum-only,
unknown, or missing approval algorithm identifiers deny before the
provider call, even when the approval signature would otherwise
verify. Provider API, SIP trunk, and TLS cryptography are
provider-controlled surfaces, stated honestly and never relabelled
hybrid or quantum-proof. The passkey root remains classical.
