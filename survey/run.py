"""Check which sites in sites.txt support post-quantum key exchange.

    python survey/run.py > survey/results.csv

For each site it first opens https://site/ like a browser would and follows redirects, because
"example.se" often sends you to "www.example.se", which can be on a different server. Then it
checks that final host with the same probe as `pqready scan --tls`: one TLS hello per group,
closed after the first reply.
"""
import datetime
import socket
import ssl
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

from pqready.scanners.tls import PQ_GROUPS, X25519, probe_group


# Header hints that a CDN sits in front of the site. Only a guess: many sites hide this.
CDNS = {"Cloudflare": ["cf-ray"], "Akamai": ["akamai"], "CloudFront": ["cloudfront"],
        "Fastly": ["fastly", "x-served-by=cache"], "Google": ["server=gws", "via=1.1 google"],
        "Azure Front Door": ["x-azure-ref"], "Imperva": ["incap", "x-iinfo"]}


def final_host_and_cdn(host):
    """Open the site like a browser: where do we end up after redirects, and is there a CDN?"""
    req = urllib.request.Request(f"https://{host}/", headers={"User-Agent": "Mozilla/5.0 pqready-survey"})
    for attempt in range(2):                  # one retry, slow sites sometimes time out
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                url, headers = r.url, r.headers
            break
        except urllib.error.HTTPError as e:   # a 403 page still tells us where we are and who served it
            url, headers = e.url, e.headers
            break
        except Exception:
            if attempt:
                return host, ""
    text = " ".join(f"{k}={v}" for k, v in headers.items()).lower()
    cdn = next((name for name, hints in CDNS.items() if any(h in text for h in hints)), "")
    return urlparse(url).hostname or host, cdn


def tls_version(host):
    try:
        with socket.create_connection((host, 443), timeout=5) as s:
            with ssl.create_default_context().wrap_socket(s, server_hostname=host) as t:
                return t.version()
    except Exception:
        return None


def check(site):
    host, cdn = final_host_and_cdn(site)
    pq = [name for gid, name in PQ_GROUPS.items() if probe_group(host, 443, gid, timeout=5)]
    if pq:
        return host, cdn, "post-quantum", " ".join(pq)
    if probe_group(host, 443, X25519, timeout=5) or probe_group(host, 443, 0x0017, timeout=5):
        return host, cdn, "classical", ""
    version = tls_version(host)
    return host, cdn, f"{version} only" if version else "no answer", ""


group, sites = "", []
for line in (Path(__file__).parent / "sites.txt").read_text().splitlines():
    if line.startswith("["):
        group = line.strip("[]")
    elif line.strip() and not line.startswith("#"):
        sites.append((group, line.strip()))

with ThreadPoolExecutor(16) as pool:
    results = list(pool.map(check, [s for _, s in sites]))

print(f"# checked {datetime.date.today()}")
print("group,site,final_host,cdn,result,pq_groups")
for (group, site), (host, cdn, result, pq) in zip(sites, results):
    print(f"{group},{site},{host},{cdn},{result},{pq}")
