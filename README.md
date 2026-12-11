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
critical   10.0  SHA-1            github.com:22                  host key signature hash
critical    9.5  RSA              payments/tokenize.py:12        RSA encryption
critical    9.0  RSA-1024         legacy/export.js:4             RSA key generation
critical    9.0  3DES             legacy/export.js:7             Triple-DES cipher
medium      5.5  ECDH             internal/kex.go:11             elliptic-curve key agreement
low         2.5  RSA-SIGN         auth/tokens.py:9               JWT RSA signature
...
25 crypto usages | 16% quantum-safe | 9 critical, 0 high, 3 medium, 9 low, 4 safe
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

## Tested on real projects

I ran pqready on 9 open-source projects that use a lot of crypto and checked every finding
by hand. A finding counts as correct if that line really uses, configures or names the
algorithm (a call, an algorithm setting like `"RS256"`, or a key file). Comments, imports and
type hints count as wrong.

**First run (5 projects): 221 findings, 41 wrong (81% correct).** Most of the wrong ones came
from paramiko. The ML-KEM rule matched comments and constants, imports split over several lines
counted as usage, and `load_pem_private_key` was labelled RSA even though it loads any key type.
It also missed `sha1()` and `md5()` when imported directly, and the python-ecdsa and python-rsa
libraries. I fixed all of that and added tests for it.

**Second round: the misses.** Searching by hand, I found what the first version missed, so I
added:

- SSH algorithm names like `'ssh-rsa'`, `'ecdsa-sha2-nistp256'` and `'curve25519-sha256'`
- `padding.PKCS1v15()`, and `ECDSA(...)` when imported directly
- key files in the generic formats (`BEGIN PRIVATE KEY`, `BEGIN PUBLIC KEY`, `BEGIN CERTIFICATE`,
  OpenSSH keys and `.pub` files). These don't say which algorithm they hold, so pqready decodes
  them and reads it from inside, including the RSA key size and whether a certificate is signed
  with SHA-1
- skipping Python docstrings

Since I tuned the rules on 5 of the projects, their score says nothing on its own. So 2 projects
(pyjwt and ssh2) were held out to measure on. To be fair about it: they're not completely clean
any more. The misses I fixed in the second round (SSH names, PKCS1v15, bare `ECDSA`) were found
in them. Adding a rule to catch something can only add false alarms, never hide them, so that
doesn't flatter the score. But skipping docstrings (added because of paramiko) also removed 4
false alarms in pyjwt. A fresh project would make a cleaner test.

| Project | Set | Findings | Wrong | Correct |
|---|---|---:|---:|---:|
| paramiko (Python, SSH) | tuning | 210 | 0 | 100% |
| python-jose (Python, JWT) | tuning | 52 | 7 | 87% |
| node-jsonwebtoken (JS) | tuning | 73 | 0 | 100% |
| jjwt (Java) | tuning | 55 | 0 | 100% |
| golang-jwt (Go) | tuning | 40 | 0 | 100% |
| **pyjwt (Python)** | **held-out** | **115** | **12** | **90%** |
| **ssh2 (JS, SSH)** | **held-out** | **164** | **4** | **98%** |
| **joserfc (Python, JOSE)** | **fresh** | **77** | **0** | **100%** |
| **go-jose (Go, JOSE)** | **fresh** | **82** | **0** | **100%** |

The held-out numbers are the honest ones: **94% of findings were correct (263 of 279)**. The
wrong ones are of two kinds:

- python-jose and pyjwt both keep a list of SSH key prefixes (`b"ssh-rsa"`, ...) only to *refuse*
  SSH keys as HMAC secrets. pqready can't tell a denylist from real use. I left this unfixed:
  any rule to hide it would be fitted to these exact files.
- ssh2 has algorithm names inside `/* ... */` comments. pqready only skips a block comment when
  each line starts with `*`. That's a real bug and the next thing I'll fix.

**Two fresh projects.** Because the held-out set wasn't fully clean, I added joserfc and go-jose
afterwards. I scanned each once and changed nothing. All 159 findings were correct.

**What it misses.** These numbers measure how many findings are right, not how many it finds.
When I searched the two fresh projects by hand for crypto pqready missed, the result was worse
than the precision suggests: **it found no key agreement (ECDH or X25519) at all in either
project.** That's the most important thing to find, because key agreement is what "harvest now,
decrypt later" attacks. The reasons:

- key agreement written as `exchange(ECDH(), ...)` or with Go's older `Curve.ScalarMult`
- verify calls in Go (`rsa.VerifyPSS`, `ecdsa.Verify`, `ed25519.Verify`). The signing side of the
  same code was found
- JWE algorithm names (`"RSA-OAEP"`, `"ECDH-ES"`) and `"EdDSA"`, which have no rule yet
- calls on a key whose type is only known at runtime, which a regex can't see. That also hides
  most of jjwt's actual crypto code

The full list is in [bench/misses.txt](bench/misses.txt). Fixing these is next.

**Compared with Semgrep.** I ran Semgrep's standard Python, JS, Java and Go rules on the first 7
projects. It found 10 issues in total: 6 SHA-1/MD5 uses (pqready finds all of them, but only
since the first round of fixes), 2 JWT "none" algorithm cases and 2 ciphers without an IV.
pqready doesn't look for those last two kinds of bug. Semgrep didn't flag any RSA, ECDSA or ECDH use, because its
rules aren't about quantum risk. That's the gap pqready is for.

**CBOMkit** needs Docker, so it's not in this table yet.

To rerun the numbers: `python bench/run.py` (clones each project at the exact commit I used).

## Running the tests

```bash
pip install -e ".[dev]"
pytest
```

The tests check the CBOM against the official CycloneDX 1.6 schema and run the TLS probe against
a local OpenSSL server with and without ML-KEM (needs OpenSSL 3.5+).

I also wrote a short [threat model](docs/threat-model.md) for the scanner itself.

## Ideas for later

- Add CBOMkit to the benchmark
- Find key agreement and the other misses in bench/misses.txt
- Skip `/* ... */` block comments properly
- Check the full certificate chain
- Connect it with SBOMs for the EU Cyber Resilience Act
- Smarter Python scanning using the AST instead of regex

## License

MIT
