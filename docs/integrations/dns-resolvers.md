# DNS resolvers

DNS-level blocking covers every device on the network, including phones, IoT and unmanaged laptops, and works with any firewall. Pick the format your resolver understands:

| Resolver | File | Subdomains blocked? | Wildcards (`*.top`)? |
|---|---|:---:|:---:|
| AdGuard Home | `adblock-full.txt` | ✅ | ✅ |
| Pi-hole (v6) | `adblock-full.txt` or `hosts-full.txt` | ✅ / ❌ | ✅ / ❌ |
| BIND · Unbound · PowerDNS · Knot | `rpz-full.zone` | ✅ | ✅ |
| dnsmasq · OpenWrt | `dnsmasq-full.conf` | ✅ | ✅ |
| Windows hosts file | `hosts-full.txt` | ❌ | ❌ |

Base URL: `https://raw.githubusercontent.com/DKadji/blocktide/dist/`

## AdGuard Home

**Filters → DNS blocklists → Add blocklist → Add a custom list.** Name it `BlockTide` and use the `adblock-full.txt` URL. Set **Settings → General → Filters update interval** to 12 or 24 hours.

## Pi-hole

**Lists (Adlists) → Add**, using the `adblock-full.txt` URL (Pi-hole v6) or `hosts-full.txt`. Then run **Tools → Update Gravity**. Gravity refreshes weekly by default. Shorten it by changing the gravity cron entry if you want daily updates.

## BIND (RPZ)

```
// named.conf
options {
    response-policy { zone "rpz.blocktide"; };
};
zone "rpz.blocktide" {
    type primary;
    file "/var/named/rpz-full.zone";
};
```

```bash
# cron, every 6 hours
curl -fsS -o /var/named/rpz-full.zone.new https://raw.githubusercontent.com/DKadji/blocktide/dist/rpz-full.zone \
  && named-checkzone rpz.blocktide /var/named/rpz-full.zone.new \
  && mv /var/named/rpz-full.zone.new /var/named/rpz-full.zone && rndc reload rpz.blocktide
```

## Unbound (RPZ)

Unbound can fetch the zone itself:

```
server:
    module-config: "respip validator iterator"
rpz:
    name: rpz.blocktide
    url: https://raw.githubusercontent.com/DKadji/blocktide/dist/rpz-full.zone
    rpz-log: yes
```

## dnsmasq / OpenWrt

```bash
curl -fsS -o /etc/dnsmasq.d/blocktide.conf https://raw.githubusercontent.com/DKadji/blocktide/dist/dnsmasq-full.conf \
  && systemctl restart dnsmasq      # OpenWrt: /etc/init.d/dnsmasq restart
```

## Windows DNS Server

Windows DNS has no efficient way to load 100k blocked names. Creating one zone per domain doesn't scale to this size. Forward Windows DNS to a resolver above (AdGuard Home or Unbound) instead, and keep the DC as the clients' resolver.

## Don't forget

Clients must not be able to bypass the resolver. Block outbound DNS (53/853) on the firewall for everything except the resolver, and disable DNS-over-HTTPS in browsers through policy.
