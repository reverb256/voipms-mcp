# Contributing

Thanks for helping. This project is generic and parameterized: no
operator-specific names, numbers, domains, or credentials in code, tests,
or examples. Use `example.com`, `555` numbers, and placeholder values.

## Ground rules

- Read methods stay open. Write, spend, send, and delete methods stay
  behind operator enablement, signed per-call approval, and caps.
- Never log credentials, approval secrets, message bodies, or file
  payloads. Audit entries stay redacted and hash-chained.
- No live-account calls in tests or CI. Mock the transport.
- New API methods go in `src/voipms_mcp/catalog.py` with a test proving
  domain and risk classification.
- Canadian spelling in docs. No em dashes.

## Develop

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m voipms_mcp list --risk spend
```

## Pull requests

Branch, keep the change scoped, include tests, and describe the risk
class impact. Security fixes: see SECURITY.md.
