# pqready

A scanner that finds cryptography quantum computers will eventually break (RSA, ECDSA,
Diffie-Hellman and friends) and tells you what to fix first.

It looks at three places:

- your source code (Python, JS/TS, Java, Go)
- your dependency files (requirements.txt, pyproject.toml, package.json, go.mod, pom.xml)
- live servers over TLS and SSH

and writes out a CycloneDX CBOM (a "bill of materials" for crypto), a SARIF file for GitHub
code scanning, and an HTML report.

## Why I built it

I've been studying post-quantum cryptography, and almost every migration guide says the same
first step: make an inventory of all the crypto you use. That's useful, but a list of 300 RSA
calls doesn't tell you where to start. I wanted something that ranks them.

## How the ranking works

It's based on Mosca's theorem. You ask three questions:

- **x**: how many years does this data need to stay secret?
- **y**: how many years will the migration take?
- **z**: how many years until a quantum computer can break RSA/ECC?

If x + y > z, you're already late, because someone can record your encrypted traffic today and
decrypt it once the quantum computer exists ("harvest now, decrypt later").

Signatures work differently. You can't forge a signature in the past, so they only matter once
the quantum computer actually exists. The scanner scores them lower unless the signatures need to
stay valid for a long time (firmware, root certificates).

Things that are already broken today (MD5, SHA-1, DES, RC4, ECB mode, 1024-bit RSA) go straight
to the top no matter what.

Different parts of a codebase protect different data, so you can set x and y per folder in a
`.pqready.toml` file:

```toml
[defaults]
shelf_life_years = 5
migration_years = 4
crqc_year = 2035

[[paths]]
glob = "payments/*"
label = "cardholder data"
shelf_life_years = 15
```

Every finding comes with a short explanation of its score, so if you disagree you can see which
number to change.

## Checking servers for post-quantum support

This is the part I had the most fun with. Browsers and big sites like Cloudflare and Google now
support hybrid post-quantum key exchange (X25519MLKEM768). I wanted to check whether a server
supports it without implementing ML-KEM myself.

The trick: in TLS 1.3, if the client says "I only support group X" but doesn't send a key for it,
a server that supports X has to reply with a HelloRetryRequest asking for that exact group. A
server that doesn't support it just ends the connection. So one small hand-built message per
group is enough to tell.

For SSH it's simpler: the server sends its list of supported algorithms in plain text right after
connecting, so the scanner just reads it and looks for `mlkem768x25519-sha256` or `sntrup761x25519`.

## Try it

Needs Python 3.11 or newer.

```bash
git clone https://github.com/siwrid/pqready
cd pqready
pip install -e .

pqready scan demo/vulnerable-shop
pqready scan demo/vulnerable-shop --tls cloudflare.com --ssh github.com --html report.html
```

`demo/vulnerable-shop` is a small fake project I wrote with deliberately bad crypto in it.
Output looks like this:

```text
SEV       SCORE  ALGORITHM        WHERE                          CONTEXT
critical    9.5  RSA              payments/tokenize.py:12        RSA encryption
critical    9.0  RSA-1024         legacy/export.js:4             RSA key generation
critical    9.0  3DES             legacy/export.js:7             Triple-DES cipher
medium      5.5  ECDH             internal/kex.go:11             elliptic-curve key agreement
low         2.5  RSA-SIGN         auth/tokens.py:9               JWT RSA signature
...
24 crypto usages | 17% quantum-safe | 8 critical, 0 high, 3 medium, 9 low, 4 safe
```

There's a sample HTML report in [docs/sample-report.html](docs/sample-report.html).

Other options:

```bash
pqready scan . --cbom cbom.json --sarif results.sarif
pqready scan . --json
pqready scan . --fail-on high          # exit code 1 if anything is high or critical
pqready scan . --shelf-life 20 --crqc-year 2032
```

## Using it in GitHub Actions

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v7
  - uses: siwrid/pqready@v0
    with:
      path: .
      fail-on: critical
```

Findings show up under Security > Code scanning, and the CBOM and HTML report are saved as a
build artifact.

## Limitations

- The code scanner uses regex, one line at a time. If the algorithm name comes from a variable or
  config file, it won't see it.
- A crypto library in your dependencies doesn't mean you actually use the weak parts, so those
  findings get a lower score.
- For TLS it only checks the server's own certificate, not the full chain.
- The year a quantum computer arrives is a guess. 2035 is the default because that's when NIST
  plans to disallow RSA and ECC, but you should change it and see how the ranking moves.

If you want deeper code analysis, look at [CBOMkit](https://github.com/PQCA/cbomkit). It does a
much better job on Java and Python source. pqready is more about the ranking and checking live
servers.

## Running the tests

```bash
pip install -e ".[dev]"
pytest
```

The tests check the CBOM against the official CycloneDX 1.6 schema and run the TLS probe against
a local OpenSSL server with and without ML-KEM (needs OpenSSL 3.5+).

I also wrote a short [threat model](docs/threat-model.md) for the scanner itself.

## Ideas for later

- Compare results with CBOMkit on a few real open-source projects
- Check the full certificate chain
- Connect it with SBOMs for the EU Cyber Resilience Act
- Smarter Python scanning using the AST instead of regex

## License

MIT
