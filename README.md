# pqready

A small scanner I built to learn about post-quantum migration. It finds crypto that quantum
computers will break (RSA, ECDSA, ECDH, Diffie-Hellman) in source code and on live TLS and SSH
servers, and ranks what to fix first.

## Why I built it

Every post-quantum migration guide says the first step is an inventory of all the crypto you
use. But a list of 300 RSA calls doesn't tell you where to start, so I wanted to see if I could
rank them. I also wanted to understand how you can tell whether a server supports ML-KEM
without implementing ML-KEM yourself.

## How it works

| File | What it does |
|---|---|
| `pqready/scanners/source.py` | Regex rules per language (Python, JS/TS, Java, Go). Skips comments, imports and docstrings first. |
| `pqready/scanners/tls.py` | Checks if a TLS server supports ML-KEM (see below). |
| `pqready/scanners/ssh.py` | Reads the list of algorithms an SSH server sends right after you connect. |
| `pqready/risk.py` | Ranks findings with Mosca's theorem. |
| `pqready/algorithms.py` | Every algorithm it knows: is it broken by quantum computers, broken already, what to use instead. |
| `pqready/output/cbom.py` | Writes a CycloneDX CBOM, the standard JSON format for a crypto inventory. |

**The TLS trick.** In TLS 1.3 the client lists the key exchange groups it supports and usually
sends a key for one of them. If you offer only one group and send *no* key, a server that
supports it has to reply with a HelloRetryRequest asking for that group. A server that doesn't
support it just ends the connection. So one small hand-built message per group (for example
X25519MLKEM768) is enough to tell.

**The ranking.** Mosca's theorem: if x + y > z you're already late, where x is how long the data
must stay secret, y is how long the migration takes, and z is how long until a quantum computer
can break RSA. That's because encrypted traffic can be recorded today and decrypted later.
Signatures are different, since you can't forge one in the past, so only y and z matter for
them. Things that are already broken today (MD5, SHA-1, DES, 1024-bit RSA) go to the top
regardless. The scores themselves are my own choice; what matters is the order.

## Try it

Needs Python 3.11 or newer.

```bash
git clone https://github.com/siwrid/pqready
cd pqready
pip install -e .

pqready scan demo/vulnerable-shop
pqready scan --tls cloudflare.com --ssh github.com
pqready scan demo/vulnerable-shop --cbom cbom.json --shelf-life 20
```

`demo/vulnerable-shop` is a small fake project with deliberately bad crypto. Output:

```text
SEV       SCORE  ALGORITHM        WHERE                          CONTEXT
critical    9.0  RSA-1024         legacy/export.js:4             RSA key generation
critical    9.0  MD5              legacy/export.js:12            MD5 hash
critical    8.5  X25519           internal/kex.go:11             X25519 key agreement
critical    8.5  RSA              payments/tokenize.py:12        RSA encryption
low         2.5  ECDSA            api/RequestSigner.java:7       elliptic-curve signature
low         2.5  RSA-SIGN         auth/tokens.py:9               JWT RSA signature
...
13 crypto usages | 8% quantum-safe | 9 critical, 0 high, 0 medium, 3 low, 1 safe
```

With the defaults (data secret for 10 years, 5 years to migrate, quantum computer in 2035)
key exchange is already late. Try `--shelf-life 1 --migration-years 2` and it drops.

## What I learned running it on real projects

I ran it on 10 open-source crypto libraries (paramiko, pyjwt, jose, go-jose and others, listed
in `bench/projects.txt`; `python bench/run.py` repeats it).

- **Most false alarms came from lines that only mention crypto:** comments, imports, docstrings,
  type hints, TypeScript type lists. Skipping those fixed most of them.
- **Correct findings aren't complete findings.** At one point every finding on two projects was
  correct, but it had missed all of their key agreement (ECDH), which is exactly what "harvest
  now, decrypt later" targets. The code used forms my rules didn't know, like `ECDH()` imported
  directly.
- **"RSA-OAEP-512" is not a 512-bit key.** The 512 means SHA-512. My key-size check got that
  wrong until I limited it to key generation settings.
- **A regex can't follow variables.** Code like `crypto.subtle.sign(algorithm, ...)` is
  invisible to it. That's the main limit of this approach.

## A small survey: Swedish websites

I used the TLS check on 60 Swedish websites in December 2026. 55% already use post-quantum key
exchange, but only 2 of 19 government agencies do, against 25 of 27 sites behind a big CDN like
Cloudflare or Akamai. Details in [survey/](survey/README.md).

## Limits, and better tools

- Regex, one line at a time, so it misses anything where the algorithm is in a variable.
- The year a quantum computer arrives is a guess. 2035 is the default because that's when NIST
  plans to disallow RSA and ECC. Change it with `--crqc-year` and see how the ranking moves.
- For real use there are more serious tools: [CBOMkit](https://github.com/PQCA/cbomkit) parses
  code properly, [ssh-audit](https://github.com/jtesta/ssh-audit) checks SSH servers, and
  [sslyze](https://github.com/nabla-c0d3/sslyze) or `openssl s_client -groups X25519MLKEM768`
  check TLS. pqready was a way for me to understand how these work.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The TLS test starts a local OpenSSL server with and without ML-KEM (needs OpenSSL 3.5+), and the
CBOM is checked against the official CycloneDX 1.6 schema.

## License

MIT
