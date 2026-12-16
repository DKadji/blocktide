# BlockTide

**A self-pruning domain + IP blocklist for FortiGate threat feeds.**
BlockTide merges curated threat sources with your own entries, drops dead domains on its own, trims the result to fit firewall memory, and refuses to publish anything that looks wrong. Fork it, add your private lists as secrets, and point every firewall you manage at it. Edit config, commit, and every firewall picks up the change within about an hour.

```
main branch     config/ + scripts/ + workflow   <- you edit this
dist branch     domains-full.txt                <- firewalls pull these (raw URLs)
                domains-lite.txt
                ips.txt
                report.json / CHANGES.md        <- what changed in the last build
state branch    state.json.gz                   <- first-seen dates + DNS fail counters (managed by the Action)
```

## How a build works (every 6 h, and on every config push)

1. Pull the sources in `config/sources.json` (URLhaus, ThreatFox, destroylist Primary Active; Spamhaus DROP + Feodo for IPs).
2. Normalize, remove duplicates, drop public suffixes (`com.br`, `co.uk`…).
3. Drop anything protected by `never-block.txt`, and anything already covered by `wildcards.txt`.
4. **DNS liveness** with `dnsx` against *unfiltered* resolvers. Each domain is checked at most once a day. It's excluded after **3 consecutive failures** and comes back automatically if it resolves again.
5. A domain that drops out of its source stays for a **7-day grace period**, so an outage at the source doesn't empty your list.
6. Rank: wildcards and custom entries first, then source priority, then newest first. Trim to tiers: **full = 100k**, **lite = 25k**.
7. **Safety checks.** If any of these fail, nothing is published, the last good files stay live, and GitHub emails you about the failed run:
   - a wildcard would match a never-block domain
   - an IP entry overlaps `never-block-ips.txt`, or is private or broader than /8
   - an output changes size by more than 20%, or has abnormal churn
   - every source failed, or the output is below the minimum entries
   - an output exceeds the FortiGate cap (131,072 entries or 10 MB)

   After reviewing `report.json` (it's attached to the failed run), re-run with **Actions > build-blocklist > Run workflow > force**.

## Day-to-day

| To… | Edit |
|---|---|
| Block a domain from an incident | `config/custom-domains.txt` (always published, never removed by the DNS check) |
| Block an IP/CIDR | `config/custom-ips.txt` |
| Block a whole TLD or suffix | `config/wildcards.txt` (e.g. `*.top`). Run a message trace and FortiGate log search first |
| Unblock / protect a domain | `config/never-block.txt` (`*.x.com` protects subdomains too; plain `x.com` protects only the name itself) |
| Add/remove a source or change tier sizes | `config/sources.json`, `config/settings.json` |

## Private lists (keep your clients out of the public repo)

Your own and your clients' domains and IPs must **never** go in the public config files. Add them as repository secrets (**Settings > Secrets and variables > Actions**), one entry per line, using the same syntax as the files:

| Secret | Contents |
|---|---|
| `BT_NEVER_BLOCK` | your and your clients' website/mail domains, M365 tenant names (`contoso.onmicrosoft.com`, `contoso.sharepoint.com`, `contoso-my.sharepoint.com`). Use `*.domain` to protect all subdomains. |
| `BT_NEVER_BLOCK_IPS` | WAN IPs of your clients, your office and your RMM server |

They're merged at build time and work exactly like the public lists. Anything a private entry matches is redacted as `[private entry]` in Actions logs, errors and `report.json`, because all three are publicly visible on a public repo.

**Why protect clean domains at all?** Feeds sometimes list legitimate domains: a client's mailbox gets compromised and sends phishing, their website gets hacked and hosts a phishing page, a lookalike gets confused with the real one, or someone files a false report. Without protection, one bad feed entry would cut that client off from their own website and tenant on every firewall you manage.

## FortiGate setup (per firewall)

Pick the tier per model. Start with **lite on 40F/60E/60F** and measure memory before and after the feed loads.

```
config system external-resource
    edit "BlockTide-Domains"
        set type domain
        set resource "https://raw.githubusercontent.com/<OWNER>/blocktide/dist/domains-lite.txt"
        set refresh-rate 60
    next
    edit "BlockTide-IPs"
        set type address
        set resource "https://raw.githubusercontent.com/<OWNER>/blocktide/dist/ips.txt"
        set refresh-rate 60
    next
end
```

- **Domains:** Security Profiles > DNS Filter > your profile > *Remote Categories* > `BlockTide-Domains` → **Monitor** for a week, then **Block**. Attach the profile to the LAN→WAN policy. If clients resolve through a DC, the DC's outbound DNS policy is the one that needs the profile, and logs will show the DC's IP.
- **IPs:** Create a deny policy **above** LAN→WAN allow with destination `BlockTide-IPs`. If the site has VIPs or port forwards, also add a deny policy WAN→LAN with source `BlockTide-IPs`.
- **Verify:** `diagnose sys external-resource stats` shows entry counts. Security Fabric > External Connectors > *View Entries*.
- **Licensing:** test the DNS-filter remote category on a box with expired FortiGuard before relying on it there. The IP feed in a policy needs no license.

## Run locally

```
python3 scripts/build.py --out out --no-dns          # quick build, no liveness
python3 scripts/build.py --out out --prev <dir-with-last-dist-files> --state-in state.json.gz --state-out state.json.gz
```

Standard-library Python only. Install `dnsx` (`go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest`) to run the DNS check.
