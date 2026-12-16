# MikroTik RouterOS (v7)

BlockTide publishes a ready-made RouterOS import script, `ips-mikrotik.rsc`. It clears and refills a firewall address list called `blocktide`. A scheduled script downloads it and runs `/import`.

| Feed | URL |
|---|---|
| IPs (RouterOS script) | `https://raw.githubusercontent.com/DKadji/blocktide/dist/ips-mikrotik.rsc` |

## 1. Updater script and schedule

```
/system script add name=blocktide-update policy=read,write,test source={
    /tool fetch url="https://raw.githubusercontent.com/DKadji/blocktide/dist/ips-mikrotik.rsc" \
        dst-path=blocktide.rsc mode=https check-certificate=yes-without-crl
    :delay 2s
    /import file-name=blocktide.rsc
    /file remove blocktide.rsc
}
/system scheduler add name=blocktide interval=6h start-time=startup on-event=blocktide-update
/system script run blocktide-update
```

If `check-certificate` fails, import the system CA bundle (or a recent RouterOS version's built-in trust store) rather than turning verification off.

## 2. Firewall rules

```
/ip firewall filter
add chain=forward action=drop dst-address-list=blocktide comment="BlockTide outbound"
add chain=forward action=drop src-address-list=blocktide in-interface-list=WAN comment="BlockTide inbound"
add chain=input   action=drop src-address-list=blocktide in-interface-list=WAN comment="BlockTide to router"
```

Move these rules above your accept rules (drag them in WinBox, or add `place-before=<n>`). Use `action=passthrough` with `log=yes` for a week first if you want to see matches before dropping.

## Domains

RouterOS can't use a domain feed of this size. Point clients at a resolver that uses BlockTide (see [dns-resolvers.md](dns-resolvers.md)).
