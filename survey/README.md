# Are Swedish websites ready for quantum computers?

I used pqready's TLS check on 60 well-known Swedish websites to see which of them already use
post-quantum key exchange (ML-KEM). Checked on 2026-12-14.

**33 of 60 (55%) do.** But it depends a lot on who runs the site:

| Group | Post-quantum |
|---|---:|
| Media (svt.se, dn.se, aftonbladet.se...) | 6 / 6 |
| Companies (Spotify, IKEA, Ericsson, Volvo Cars...) | 10 / 11 |
| Banks and payments | 12 / 15 |
| Universities | 3 / 9 |
| Government agencies | 2 / 19 |

The full list is in [results.csv](results.csv) and the sites are in [sites.txt](sites.txt).

## Why the big difference

It looks like it mostly comes down to the CDN, the company that sits in front of a website to
make it fast. Cloudflare, Akamai, Fastly, Google and Amazon CloudFront have turned on
X25519MLKEM768 for their customers, so a site behind them gets it without doing anything.

| | Post-quantum |
|---|---:|
| Behind a big CDN | 25 / 27 |
| No CDN visible | 8 / 33 |

Most government agencies and universities run their own servers, and those haven't been updated
yet. Three sites (Länsförsäkringar, Arbetsförmedlingen and Transportstyrelsen) don't even
support TLS 1.3, which is required for post-quantum key exchange in browsers today.

So for most organisations, being "post-quantum ready" on their website was not a migration
project. Somebody else did it for them. The harder part is everything a CDN doesn't touch:
internal systems, VPNs, APIs between servers, and stored data.

## Why it matters

Traffic to a classical site can be recorded today and decrypted once a quantum computer exists
("harvest now, decrypt later"). For a news site that matters little. For a tax agency, a
health service like 1177 or the social insurance agency, the data stays sensitive for decades,
and those are exactly the sites that aren't protected yet.

## How it was checked

`python survey/run.py > survey/results.csv`

- For each site it first opens the homepage like a browser and follows redirects, because
  `example.se` often sends you to `www.example.se`, which can be a different server. My first
  version skipped this and got three sites wrong.
- Then it uses the same probe as `pqready scan --tls`: offer one group with no key, and see if
  the server asks for that group back. I compared a few results with
  `openssl s_client -groups X25519MLKEM768` and they matched.
- The CDN is guessed from response headers like `cf-ray`. Many sites hide this, so some sites in
  "no CDN visible" may still use one.

## Limits

- 60 sites I picked myself, not a random sample. Only the homepage, not login pages or apps.
- "Supports ML-KEM" means the server accepts it. Old browsers will still get classical
  encryption.
- The results change over time, and big sites can answer differently from different servers.
