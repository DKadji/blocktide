# Ubiquiti UniFi (UDM / UCG / UXG)

**UniFi Network has no native way to subscribe to an external IP or domain list.** Its firewall groups and content filtering are managed by hand or by Ubiquiti's own threat intelligence. There are three workable options, from best to worst.

## Option 1 — DNS layer (recommended)

Run a resolver that uses BlockTide, and hand it out as the DNS server:

1. Deploy **AdGuard Home** or **Pi-hole** (a small VM, container or Raspberry Pi) and add `adblock-full.txt` or `hosts-full.txt` (see [dns-resolvers.md](dns-resolvers.md)).
2. In **Settings → Networks → (network) → DHCP**, set the DHCP DNS server to that resolver.
3. Create a firewall policy that **blocks outbound DNS (TCP/UDP 53, TCP 853)** from all clients except the resolver, so devices can't bypass it.

This covers domains, which is where most phishing and malware delivery happens.

## Option 2 — Firewall group updated through the API

Community tools call the UniFi Network API on a schedule to rewrite an *IP group* that a block policy references. This is unofficial, can break with UniFi updates, and needs a local admin account with API access. Keep it off production gear unless you can monitor it.

## Option 3 — Scripts on the gateway (not recommended)

People run `ipset`/`iptables` scripts over SSH on the gateway. They are unsupported, invisible in the UniFi UI, and usually wiped by firmware updates.

## Bottom line

For UniFi sites, use **Option 1** for domains and keep IP blocking to Ubiquiti's built-in threat management, unless you can support Option 2.
