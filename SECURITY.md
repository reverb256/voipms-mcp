# Security policy

Report vulnerabilities privately to the repository owner through GitHub
security advisories. Do not open a public issue with exploit detail or
any real credential, phone number, or account data.

Design invariants: credentials come only from the operator secret store
or a `chmod 600` secret file; approvals are HMAC-signed, expiring, and
bound to exact parameters; spend, send, write, and delete classes are
disabled by default with zero caps; audit logs redact secrets and
message bodies.

Post-quantum hybrid defaults fail closed where Astral controls the
protocol: ML-DSA-65+Ed25519 approvals, ML-KEM-768+X25519 key
establishment, classical-only, post-quantum-only, unknown, or missing
identifiers denied. Provider surfaces stay provider-controlled.
Passkey root remains classical. No quantum-proof claim.
