<div align="center">

# 🌊 BlockTide

**A self-pruning domain & IP blocklist for firewalls and DNS resolvers.**

BlockTide merges curated threat feeds with your own incident entries, drops dead domains on its own, trims the result to fit firewall memory, and refuses to publish a build that looks wrong. Every firewall you point at it updates itself.

[![build](https://github.com/DKadji/blocktide/actions/workflows/build.yml/badge.svg)](https://github.com/DKadji/blocktide/actions/workflows/build.yml)
[![domains](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2FDKadji%2Fblocktide%2Fdist%2Freport.json&query=%24.counts%5B%27domains-full.txt%27%5D&label=domains&color=0b7285)](https://raw.githubusercontent.com/DKadji/blocktide/dist/domains-full.txt)
[![ips](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2FDKadji%2Fblocktide%2Fdist%2Freport.json&query=%24.counts%5B%27ips.txt%27%5D&label=IP%20ranges&color=1971c2)](https://raw.githubusercontent.com/DKadji/blocktide/dist/ips.txt)
[![last build](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2FDKadji%2Fblocktide%2Fdist%2Freport.json&query=%24.built_at&label=last%20build&color=495057)](https://github.com/DKadji/blocktide/blob/dist/CHANGES.md)
[![license](https://img.shields.io/badge/license-MIT-2b8a3e)](LICENSE)

[Feeds](#-feeds) · [How it works](#-how-it-works) · [Integrations](#-integrations) · [Run your own](#-run-your-own) · [Safety rails](#-safety-rails) · [FAQ](#-faq)

</div>

---

## 📡 Feeds

Rebuilt every 6 hours. Base URL: `https://raw.githubusercontent.com/DKadji/blocktide/dist/`

| File | Entries | Format | Use it for |
|---|---|---|---|
| [`domains-full.txt`](https://raw.githubusercontent.com/DKadji/blocktide/dist/domains-full.txt) | ≤ 100k | one domain per line, `*.suffix` wildcards | FortiGate, Palo Alto (mid/large models) |
| [`domains-lite.txt`](https://raw.githubusercontent.com/DKadji/blocktide/dist/domains-lite.txt) | ≤ 25k | same, highest-priority and newest only | Small firewalls (FortiGate 40F/60F class) |
| [`domains-full-plain.txt`](https://raw.githubusercontent.com/DKadji/blocktide/dist/domains-full-plain.txt) · [`-lite-plain`](https://raw.githubusercontent.com/DKadji/blocktide/dist/domains-lite-plain.txt) | ≤ 100k / 25k | no wildcard lines | Cisco, Sophos, anything that rejects `*` |
| [`ips.txt`](https://raw.githubusercontent.com/DKadji/blocktide/dist/ips.txt) | ~2k | IPs and CIDRs, collapsed | Any firewall's address/IP feed |
| [`hosts-full.txt`](https://raw.githubusercontent.com/DKadji/blocktide/dist/hosts-full.txt) | ≤ 100k | `0.0.0.0 domain` | Pi-hole, pfBlockerNG, OPNsense Unbound |
| [`adblock-full.txt`](https://raw.githubusercontent.com/DKadji/blocktide/dist/adblock-full.txt) | ≤ 100k | `\|\|domain^` | AdGuard Home, Pi-hole v6 |
| [`rpz-full.zone`](https://raw.githubusercontent.com/DKadji/blocktide/dist/rpz-full.zone) | ≤ 100k | DNS Response Policy Zone | BIND, Unbound, PowerDNS, Knot |
| [`dnsmasq-full.conf`](https://raw.githubusercontent.com/DKadji/blocktide/dist/dnsmasq-full.conf) | ≤ 100k | `address=/domain/0.0.0.0` | dnsmasq, OpenWrt |
| [`ips-mikrotik.rsc`](https://raw.githubusercontent.com/DKadji/blocktide/dist/ips-mikrotik.rsc) | ~2k | RouterOS import script | MikroTik |

What changed in the last build: [`CHANGES.md`](https://github.com/DKadji/blocktide/blob/dist/CHANGES.md) · full stats: [`report.json`](https://raw.githubusercontent.com/DKadji/blocktide/dist/report.json)

> **Start in monitor mode.** Every integration guide below begins by logging matches for a week before blocking anything.

## ⚙️ How it works

```mermaid
flowchart LR
    subgraph Sources
        A[destroylist<br/>phishing]
        B[URLhaus / ThreatFox<br/>malware]
        C[Spamhaus DROP / Feodo<br/>IP ranges]
        D[custom-domains.txt<br/>your incidents]
    end
    Sources --> N[normalize<br/>dedupe]
    N --> P{never-block<br/>public + private}
    P --> W[fold into<br/>wildcards]
    W --> L[DNS liveness<br/>3 strikes]
    L --> R[rank & trim<br/>full / lite]
    R --> S{safety<br/>checks}
    S -- pass --> O[(dist branch)]
    S -- fail --> X[keep last good<br/>+ email owner]
    O --> F1[FortiGate]
    O --> F2[Palo Alto]
    O --> F3[Pi-hole / AdGuard]
    O --> F4[...]
```

1. **Collect.** Pull every source in [`config/sources.json`](config/sources.json).
2. **Clean.** Normalize, dedupe, punycode IDNs, drop bare public suffixes (`com.br`, `co.uk`).
3. **Protect.** Remove anything matched by [`never-block.txt`](config/never-block.txt) or the private `BT_NEVER_BLOCK` secret.
4. **Compress.** Fold entries covered by [`wildcards.txt`](config/wildcards.txt) into a single line (`*.top` replaces thousands).
5. **Prune.** Re-check every domain against unfiltered resolvers at most once a day. A domain is excluded after **3 consecutive failures** and returns automatically if it resolves again. Domains that vanish from their source stay for a **7-day grace period**.
6. **Rank & trim.** Your custom entries first, then source priority, then newest first, cut to each tier's size.
7. **Verify, then publish.** Run the [safety rails](#-safety-rails). Publish only if every check passes.

## 🔌 Integrations

| Platform | Domains | IPs | Guide |
|---|:---:|:---:|---|
| **Fortinet FortiGate** | ✅ threat feed → DNS filter | ✅ threat feed → policy | [fortigate.md](docs/integrations/fortigate.md) |
| **Palo Alto Networks** | ✅ EDL → anti-spyware sinkhole | ✅ EDL → security rule | [palo-alto.md](docs/integrations/palo-alto.md) |
| **Sophos Firewall** (v21+) | ✅ third-party threat feed | ✅ third-party threat feed | [sophos.md](docs/integrations/sophos.md) |
| **Cisco Secure Firewall** (FMC/cdFMC) | ✅ Security Intelligence DNS feed | ✅ Network feed | [cisco.md](docs/integrations/cisco.md) |
| **SonicWall** | ⚠️ not practical | ✅ Dynamic External Address Group | [sonicwall.md](docs/integrations/sonicwall.md) |
| **pfSense / OPNsense** | ✅ pfBlockerNG / Unbound blocklist | ✅ URL Table alias | [pfsense-opnsense.md](docs/integrations/pfsense-opnsense.md) |
| **MikroTik RouterOS** | ➖ use a DNS resolver | ✅ scheduled import script | [mikrotik.md](docs/integrations/mikrotik.md) |
| **Ubiquiti UniFi** | ⚠️ via a DNS resolver | ⚠️ no native feed import | [unifi.md](docs/integrations/unifi.md) |
| **Pi-hole · AdGuard Home · BIND · Unbound · dnsmasq** | ✅ | ➖ | [dns-resolvers.md](docs/integrations/dns-resolvers.md) |

## 🛠 Run your own

BlockTide is built to be forked. Your fork builds its own feeds with your own private lists.

1. **Fork** this repo (keep it public if your firewalls should pull without credentials).
2. **Add your private lists** as repository secrets (*Settings → Secrets and variables → Actions*). They are merged at build time and never written anywhere:

   | Secret | One per line |
   |---|---|
   | `BT_NEVER_BLOCK` | Your own and your customers' domains, websites, mail domains and Microsoft 365 tenant names (`contoso.onmicrosoft.com`, `contoso.sharepoint.com`, `contoso-my.sharepoint.com`). `*.example.com` protects every subdomain too. |
   | `BT_NEVER_BLOCK_IPS` | Your own and your customers' WAN IPs, your RMM/PSA servers |

3. **Tune** the public config:

   | File | What it does |
   |---|---|
   | [`sources.json`](config/sources.json) | Feeds to pull, their format and priority |
   | [`settings.json`](config/settings.json) | Tier sizes, DNS-check cadence, safety thresholds |
   | [`custom-domains.txt`](config/custom-domains.txt) · [`custom-ips.txt`](config/custom-ips.txt) | Your own blocks. Always published, never pruned. Keep notes generic: this file is public. |
   | [`wildcards.txt`](config/wildcards.txt) | Whole-suffix blocks (`*.top`). Check your logs for legitimate traffic first. |
   | [`never-block.txt`](config/never-block.txt) · [`never-block-ips.txt`](config/never-block-ips.txt) | Public, vendor-level protections (Microsoft, Google, security vendors…) |

4. **Run it.** Open *Actions → blocktide → Run workflow*, or push a config change. Your feeds appear at `https://raw.githubusercontent.com/<you>/blocktide/dist/`.

Run it locally:

```bash
python3 scripts/build.py --out out --no-dns                      # quick build, no liveness check
python3 scripts/build.py --out out --prev <last-dist-dir> \
        --state-in state.json.gz --state-out state.json.gz       # full build (needs dnsx on PATH)
```

The build script uses only the Python standard library. The DNS check uses [dnsx](https://github.com/projectdiscovery/dnsx).

## 🛡 Safety rails

A bad build is worse than no build, because it reaches every firewall at once. If any of these checks fail, nothing is published, the last good files stay live, and GitHub emails the repo owner:

- A wildcard would match a protected domain (for example `*.com` with `microsoft.com` protected).
- An IP entry overlaps a protected IP, is private or reserved, or is broader than `/8`.
- An output's size changed by more than **20%**, or its churn is abnormal, compared with the last build.
- Every source failed, or an output fell below its minimum size.
- A firewall file exceeds the FortiGate per-feed limit (131,072 entries or 10 MB).
- Under 10% of domains resolved, which points to a resolver outage, not mass expiry. The DNS results are discarded for that run.

After reviewing the failed run's `report.json` (it's attached to the run), re-run with **force** to accept a large legitimate change.

**Privacy:** anything matched by a private secret entry is never counted, logged, reported or kept in the build state. A public BlockTide repo does not reveal who you protect.

## ❓ FAQ

<details>
<summary><b>Why protect clean domains at all?</b></summary>

Feeds sometimes list legitimate domains: a compromised mailbox sends phishing, a hacked website hosts a phishing page, a lookalike gets confused with the real one, or someone files a false report. Without protection, one bad feed entry could cut a business off from its own website and Microsoft 365 tenant on every firewall at once.
</details>

<details>
<summary><b>Why is <code>*.blob.core.windows.net</code> not protected?</b></summary>

Azure Blob storage, `azureedge.net`, `github.io` and similar platforms host a lot of phishing. The platform domains themselves are protected (they can never be blocked as a whole), but individual malicious subdomains on them stay blockable. Protect a specific tenant or storage account in your private list if you depend on it.
</details>

<details>
<summary><b>Why "lite" and "full"?</b></summary>

Firewalls hold threat feeds in memory. Small models can enter conserve mode under large feeds. Start small models on `lite`, measure memory before and after, then move up if there's headroom.
</details>

<details>
<summary><b>A legitimate site is blocked. What do I do?</b></summary>

If it's yours or a customer's, add it to your private `BT_NEVER_BLOCK` secret. If it's a public site wrongly listed, [open a false-positive issue](../../issues/new?template=false-positive.yml).
</details>

## 📚 Data sources

| Source | Data | Terms |
|---|---|---|
| [phishdestroy/destroylist](https://github.com/phishdestroy/destroylist) | Phishing and scam domains | MIT |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | Hijacked and criminal IP ranges | See Spamhaus terms |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/) | Botnet C2 IPs | See abuse.ch terms |
| [abuse.ch URLhaus](https://urlhaus.abuse.ch/) · [ThreatFox](https://threatfox.abuse.ch/) | Malware distribution and C2 domains | Free Auth-Key required (currently disabled) |

Check each source's terms before commercial use. BlockTide republishes derived lists. It does not change the sources' licenses.

## 🤝 Contributing

Bug reports, new source suggestions and integration guides for more platforms are welcome. Never put customer names, domains or IPs in issues, pull requests or public config.

---

<div align="center">

<sub>MIT licensed · Built on GitHub Actions · No credentials on your firewalls</sub>

<br/>

*A phishing domain walks into a bar.*<br/>
*The bartender says, "Sorry, we don't serve your kind here."*<br/>
*The domain shrugs: "No worries. Give it three days and I won't resolve anyway."*

<br/>

**If you liked this repo, give it a ⭐ … it's free, you geek ❤️**

</div>
