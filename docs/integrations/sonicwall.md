# SonicWall (SonicOS 7/8)

SonicWall imports external lists as **Dynamic External Address Groups (DEAG)**. They work well for **IPs**. For **domains** they're not practical at BlockTide's scale (see below).

| Feed | URL |
|---|---|
| IPs | `https://raw.githubusercontent.com/DKadji/blocktide/dist/ips.txt` |

## IPs → DEAG

1. Go to **Object → Match Objects → Dynamic Group → Add**.
2. Name it `BlockTide` (SonicOS prepends `DEAG_`). Pick the **WAN** zone. Leave **FQDN** off.
3. Enable **Periodic Download**, set it to **1 hour**, protocol **HTTPS**, and enter the IP URL.
4. Save. A green circle in *Comments* means the download worked.
5. Use `DEAG_BlockTide` as the destination in a **deny** access rule (LAN → WAN) above your allow rules, and as the source in a WAN → LAN deny if you publish services.

The number of IP entries a DEAG can hold is about 25% of your model's *Max Address Objects Base* (it's in the Tech Support Report). `ips.txt` is around 2k entries, which fits most models.

## Why not domains?

A FQDN-type DEAG can't contain `*` wildcards, and each FQDN becomes an address object. The per-model limit is about 50% of *Max Address Objects Base*: thousands, not the 25k–100k in BlockTide's domain lists. For domain blocking, point your network's DNS at a resolver that uses BlockTide (see [dns-resolvers.md](dns-resolvers.md)), or use SonicWall's own DNS filtering and Content Filtering services.
