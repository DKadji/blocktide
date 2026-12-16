# Sophos Firewall (SFOS v21+)

SFOS v21 added **third-party threat feeds** to Active Threat Response. A feed is a plain-text list of one indicator type (IP, domain or URL). Matches are blocked across the firewall's engines without extra firewall rules.

**Requirements:** SFOS v21 or later, with the Xstream Protection bundle.

| Indicator type | URL |
|---|---|
| Domain | `https://raw.githubusercontent.com/DKadji/blocktide/dist/domains-lite-plain.txt` |
| IP address | `https://raw.githubusercontent.com/DKadji/blocktide/dist/ips.txt` |

Use the **`-plain`** domain file. It has no `*.` wildcard lines.

## Setup

1. Go to **Active threat response → Third-party threat feeds → Add**.
2. Create one feed per type:

   | Field | Domains | IPs |
   |---|---|---|
   | Name | BlockTide-Domains | BlockTide-IPs |
   | Indicator type | Domain | IP address |
   | External URL | domain URL above | IP URL above |
   | Authorization | None | None |
   | Action | Log only first, then Block | Log only first, then Block |
   | Polling interval | hourly or slower | hourly or slower |

3. Click **Test connection**, then **Save**.

## Notes

- The URL must return the file directly. A redirect shows as a connection error. GitHub raw URLs return the file directly.
- Feeds also apply to traffic the firewall itself generates.
- Start with `lite` and move to `full` once you've checked resource usage.
