# Palo Alto Networks (PAN-OS)

PAN-OS consumes BlockTide as **External Dynamic Lists (EDLs)**: an IP list for security rules and a domain list for the Anti-Spyware DNS sinkhole.

| EDL type | URL |
|---|---|
| Domain List | `https://raw.githubusercontent.com/DKadji/blocktide/dist/domains-full.txt` (or `domains-lite.txt`) |
| IP List | `https://raw.githubusercontent.com/DKadji/blocktide/dist/ips.txt` |

PAN-OS domain lists accept a leading `*` wildcard, so the native files work as-is. Each EDL holds one type only: never mix IPs and domains.

## 1. Create the EDLs

**Objects → External Dynamic Lists → Add**

| Field | Domains | IPs |
|---|---|---|
| Name | `BlockTide-Domains` | `BlockTide-IPs` |
| Type | Domain List | IP List |
| Source | domain URL above | IP URL above |
| Repeat | Hourly | Hourly |

Click **Test Source URL**, then **OK** and commit.

## 2. Domains → DNS sinkhole

1. **Objects → Security Profiles → Anti-Spyware →** your profile **→ DNS Policies**.
2. Add `BlockTide-Domains` with action **alert** for a week, then **sinkhole**.
3. Make sure the profile is attached to the rules that carry DNS traffic.

## 3. IPs → security rule

Create a **deny** rule above your outbound allow rules with destination `BlockTide-IPs`. Add an inbound deny with source `BlockTide-IPs` if you publish services.

## 4. Capacity

EDL entries count against model-specific limits only when the EDL is used in policy. Check **Objects → External Dynamic Lists → List Capacities**. If you're near the limit, switch to `domains-lite.txt`.
