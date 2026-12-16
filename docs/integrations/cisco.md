# Cisco Secure Firewall (FMC / cdFMC / FTD)

Cisco uses **Security Intelligence feeds**: Network feeds (IPs) in the access control policy, and DNS feeds in the DNS policy.

**Requirements:** IPS license (Threat Defense devices) or Protection license (other device types).

| Feed type | URL |
|---|---|
| DNS Lists and Feeds | `https://raw.githubusercontent.com/DKadji/blocktide/dist/domains-full-plain.txt` |
| Network Lists and Feeds | `https://raw.githubusercontent.com/DKadji/blocktide/dist/ips.txt` |

Use the **`-plain`** file. Cisco DNS lists don't use `*` wildcards: an entry like `example.com` already matches `www.example.com` and every other subdomain.

## 1. Create the feeds

1. Go to **Objects → Object Management → Security Intelligence**.
2. Choose **DNS Lists and Feeds → Add**, set *Type* to **Feed**, enter the domain URL, and set an hourly or daily update frequency. Leave *MD5 URL* empty.
3. Repeat under **Network Lists and Feeds** with the IP URL.

## 2. Use them

- **IPs:** Access Control Policy → **Security Intelligence** tab → add `BlockTide-IPs` to the **Block** list. Start with *Monitor-only*.
- **Domains:** DNS Policy → add a rule with `BlockTide-Domains` → action **Monitor** first, then **Domain Not Found** or **Sinkhole**.

Deploy the policies to the devices.

## Notes

- Lines starting with `#` are treated as comments.
- If a feed wrongly blocks something you need, add it to a custom **Do Not Block** list instead of removing the whole feed. Better yet, add it to BlockTide's `never-block`.
