# pfSense / OPNsense

Both use the same building blocks: **URL Table aliases** for IPs, and the built-in DNS resolver (Unbound) for domains.

| Use | URL |
|---|---|
| IP alias | `https://raw.githubusercontent.com/DKadji/blocktide/dist/ips.txt` |
| DNS blocklist | `https://raw.githubusercontent.com/DKadji/blocktide/dist/hosts-full.txt` |

## IPs → URL Table alias (both)

1. **Firewall → Aliases → Add**
   - Name: `BlockTide_IPs`
   - Type: **URL Table (IPs)**
   - Content / URL: the IP URL above
   - Refresh frequency: 1 day (pfSense, in days) / 6 hours (OPNsense, in hours)
2. Add a **block** rule with destination `BlockTide_IPs`. Put it on LAN, or as a floating rule matching outbound traffic. Add a WAN rule with source `BlockTide_IPs` if you publish services.

On OPNsense, raise **Firewall → Settings → Advanced → Firewall Maximum Table Entries** if large aliases fail to load.

## Domains

**OPNsense:** go to **Services → Unbound DNS → Blocklist**, switch to *advanced mode*, add the `hosts-full.txt` URL under URLs of blocklists, and apply. Custom URLs refresh together with the built-in lists.

**pfSense:** install **pfBlockerNG**. Under **Firewall → pfBlockerNG → DNSBL → DNSBL Groups → Add**, add the `hosts-full.txt` URL with state **ON** and action **Unbound**. Set the update frequency (*Update → Cron settings*) to every 6 hours or slower. Run **Force Update → Reload** once.

## Notes

- `hosts-full.txt` blocks exact names only. Wildcard suffix blocks (`*.top`) can't be expressed in hosts format. If you rely on wildcards, use Unbound's RPZ support with `rpz-full.zone` (see [dns-resolvers.md](dns-resolvers.md)).
- For the DNS block to apply, clients must use the firewall as their resolver. Block outbound port 53/853 from everything else.
