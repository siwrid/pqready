# Threat model

This is about pqready itself, not the code it scans. A security tool that can be abused
isn't much use, so I went through what could go wrong.

## What needs protecting

- **The reports.** A CBOM is basically a list of your weakest crypto. You don't want that public.
- **The CI check.** If someone can make the scan pass when it shouldn't, weak crypto gets merged.
- **The machine running the scan.** In CI it might scan code from a pull request by a stranger.

## What could go wrong and what I did about it

**Scanning a malicious repo runs its code.**
pqready only reads files. It never imports, builds or runs anything from the repo.
Dependency files are parsed with `json` and `tomllib`, not executed. Key and certificate
files are base64-decoded and their ASN.1 parsed by my own small parser, so a hostile key file
is the one place that handles untrusted binary data. Any parse error just skips that file.
I fuzzed it with 30,000 corrupted keys and certificates: no crashes, no hangs. A smaller
version of that runs in the tests.

**Huge files or folders slow the scan to a crawl.**
Files over 2 MB are skipped, and so are folders like `node_modules`, `vendor` and `.venv`.

**One broken `package.json` stops the whole scan.**
Broken dependency files are skipped and the scan keeps going. (It should probably also
report which files it skipped. Not done yet.)

**A hostile server sends garbage or huge responses.**
Every network read has a timeout and a size limit (64 KB for SSH packets, 8 KB for the
banner). If parsing fails, it prints a warning instead of crashing.

**Someone puts HTML in a code line or SSH banner to attack whoever opens the report.**
Everything in the HTML report is escaped, and there's a test for it. The report doesn't
load any outside scripts.

**Someone hides their crypto from the scanner.**
Easy to do, since it's regex-based. I can't fix that without a much smarter scanner,
so it's listed under limitations in the README.

**Someone edits `.pqready.toml` to make the CI check pass** (for example `crqc_year = 2100`).
Partly handled: MD5, SHA-1, DES and similar always score 9 no matter what the config says.
Otherwise, protect the config file with CODEOWNERS so changes need review.

**Reports leak.**
The GitHub Action uploads them as build artifacts and to code scanning, which follow the
repo's permissions. Don't paste them into public issues.

**Scanning servers you don't own.**
The probe is just a normal TLS or SSH connection attempt, nothing like an exploit. Still,
only scan servers you're allowed to test.

**A compromised dependency in pqready.**
pqready has no runtime dependencies. pytest and the CycloneDX library are only used for tests.

**Injecting shell commands through the Action inputs.**
Inputs are passed as environment variables and quoted, never pasted into the script.

## Not covered

- Whether 2035 is the right guess for when quantum computers arrive. That's a setting.
- Whether a server's ML-KEM implementation is actually correct. The probe only checks that
  the server accepts it.
