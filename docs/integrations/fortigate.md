# Fortinet FortiGate

FortiGate pulls BlockTide natively through **External Connectors → Threat Feeds**. Domain feeds plug into a DNS Filter profile, and IP feeds become address objects you use in firewall policies.

| Feed | URL |
|---|---|
| Domains (40F/60F class) | `https://raw.githubusercontent.com/DKadji/blocktide/dist/domains-lite.txt` |
| Domains (larger models) | `https://raw.githubusercontent.com/DKadji/blocktide/dist/domains-full.txt` |
| IPs | `https://raw.githubusercontent.com/DKadji/blocktide/dist/ips.txt` |

FortiGate supports `*.suffix` wildcards in domain feeds, so use the native files, not `-plain`. Each feed is limited to **131,072 entries or 10 MB**. BlockTide's build refuses to publish anything larger.

## 1. Create the feeds

```
config system external-resource
    edit "BlockTide-Domains"
        set type domain
        set resource "https://raw.githubusercontent.com/DKadji/blocktide/dist/domains-lite.txt"
        set refresh-rate 60
    next
    edit "BlockTide-IPs"
        set type address
        set resource "https://raw.githubusercontent.com/DKadji/blocktide/dist/ips.txt"
        set refresh-rate 60
    next
end
```

`refresh-rate` is in minutes. BlockTide rebuilds every 6 hours, so 60 is plenty.

## 2. Domains → DNS Filter

1. Go to **Security Profiles → DNS Filter** and edit your profile.
2. Under **Remote Categories**, set `BlockTide-Domains` to **Monitor** for a week, then **Block**.
3. Attach the profile to the outbound policy that carries DNS traffic.

> **If clients resolve through a domain controller,** the DC's own outbound DNS is what the FortiGate sees. Attach the profile to the policy for the DC's traffic. Block logs will show the DC's IP, not the workstation's.

> **Licensing:** domain feeds live inside DNS Filter. Test on a unit without an active FortiGuard Web Filtering subscription before relying on it there.

## 3. IPs → policy

1. Create a **deny** policy above your LAN → WAN allow rule with destination `BlockTide-IPs`.
2. If the site publishes services (VIPs/port forwards), add a WAN → LAN deny with source `BlockTide-IPs`.

IP feeds used in policies need no extra license.

## 4. Verify

```
diagnose sys external-resource stats
```

Also check **Security Fabric → External Connectors → (feed) → View Entries**. Watch memory (`get system performance status`) on small models after the first load.
