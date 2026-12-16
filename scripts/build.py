#!/usr/bin/env python3
"""BlockTide builder - a self-pruning domain/IP blocklist for FortiGate threat feeds.

Pulls domain/IP sources, merges with your own lists, removes protected and
dead domains, trims to firewall-sized tiers, runs safety checks, and writes:

  out/domains-full.txt   out/domains-lite.txt   out/ips.txt
  out/report.json        out/CHANGES.md          (state file, see --state-out)

Exit code 0 = outputs safe to publish. Non-zero = do NOT publish (the last good
files stay live on the firewalls).

Standard library only. DNS liveness uses `dnsx` if it is on PATH.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

UA = "BlockTide/1.0"
REDACTED = "[private entry]"
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
DAY = 86400
# second-level labels used as public suffixes (com.br, co.uk, ...) - never publish these bare
PUBLIC_SLD = {"com", "net", "org", "co", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil", "nic", "info", "biz"}


class BuildError(Exception):
    pass


def log(msg: str) -> None:
    print(msg, flush=True)


# ---------------------------------------------------------------- config io

def read_list(path: Path) -> list[str]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def env_list(name: str) -> list[str]:
    """Private list from an environment variable / Actions secret (one entry per line)."""
    out = []
    for line in os.environ.get(name, "").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def norm_domain(raw: str) -> str | None:
    d = raw.strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    if not d:
        return None
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return d if DOMAIN_RE.match(d) else None


def is_public_suffix(d: str) -> bool:
    labels = d.split(".")
    return len(labels) == 2 and labels[0] in PUBLIC_SLD and len(labels[1]) == 2


def fetch(url: str, timeout: int = 90) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
    return data.decode("utf-8", errors="replace")


def parse_domains(text: str, fmt: str) -> set[str]:
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        token = parts[1] if fmt == "hosts" and len(parts) >= 2 else parts[0]
        d = norm_domain(token)
        if d and d != "localhost" and not is_public_suffix(d):
            out.add(d)
    return out


def parse_ips(text: str, fmt: str) -> list[ipaddress._BaseNetwork]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if fmt == "spamhaus_ndjson":
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            token = obj.get("cidr")
            if not token:
                continue
        else:
            token = line.split("#", 1)[0].split(";", 1)[0].split()[0]
        try:
            out.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return out


# ---------------------------------------------------------------- protection

class Protection:
    """never-block semantics (see comments in config/never-block.txt).

    Private entries (from the BT_NEVER_BLOCK secret) are never printed: anything
    they match is redacted in logs, errors and report.json, because Actions logs
    and the dist branch of a public repo are public.
    """

    def __init__(self, entries: list[str], private_entries: list[str] = ()):
        self.exact: set[str] = set()
        self.subtree: set[str] = set()
        self.private: set[str] = set()
        for e, is_private in [(x, False) for x in entries] + [(x, True) for x in private_entries]:
            d = norm_domain(e)
            if not d:
                raise BuildError("never-block: invalid entry " + (REDACTED if is_private else repr(e)))
            (self.subtree if e.strip().startswith("*.") else self.exact).add(d)
            if is_private:
                self.private.add(d)
        protected = self.exact | self.subtree
        # every parent suffix of a protected domain (blocking 'com.br' or
        # 'microsoft.com' would take out a protected name)
        self.parents: set[str] = set()
        for p in protected:
            labels = p.split(".")
            for i in range(1, len(labels)):
                self.parents.add(".".join(labels[i:]))
        self.protected = protected

    def blocks(self, d: str) -> str | None:
        """Return the reason d must not be published, or None."""
        if d in self.protected:
            return "protected"
        if d in self.parents:
            return "parent-of-protected"
        labels = d.split(".")
        for i in range(1, len(labels) - 1):
            if ".".join(labels[i:]) in self.subtree:
                return "inside-protected-subtree"
        return None

    def involves_private(self, d: str) -> bool:
        """True if d is, contains, or sits under a private entry."""
        return any(d == p or d.endswith("." + p) or p.endswith("." + d) for p in self.private)

    def show(self, d: str) -> str:
        return REDACTED if self.involves_private(d) else d

    def wildcard_violation(self, suffix: str) -> str | None:
        """Wildcard *.suffix must not match anything protected."""
        for p in self.protected:
            if p == suffix or p.endswith("." + suffix):
                return p
        labels = suffix.split(".")
        for i in range(1, len(labels) - 1):
            if ".".join(labels[i:]) in self.subtree:
                return "*." + ".".join(labels[i:])
        return None


# ---------------------------------------------------------------- dns

def dns_check(domains: list[str], s: dict) -> set[str] | None:
    """Return the set of domains that resolved, or None if the check could not run."""
    exe = shutil.which("dnsx")
    if not exe:
        log("  dnsx not found on PATH - skipping liveness check")
        return None
    with tempfile.TemporaryDirectory() as td:
        inp, outp = Path(td, "in.txt"), Path(td, "out.txt")
        inp.write_text("\n".join(domains) + "\n")
        cmd = [exe, "-l", str(inp), "-o", str(outp), "-silent", "-a", "-aaaa",
               "-r", ",".join(s["dns_resolvers"]), "-t", str(s["dns_threads"]),
               "-rl", str(s["dns_rate_limit"]), "-retry", "2"]
        try:
            subprocess.run(cmd, check=True, timeout=3 * 3600,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        except (subprocess.SubprocessError, OSError) as e:
            log(f"  dnsx failed ({e}) - skipping liveness results this run")
            return None
        if not outp.exists():
            return set()
        alive = set()
        for line in outp.read_text().splitlines():
            d = line.strip().split()[0].lower().rstrip(".") if line.strip() else ""
            if d:
                alive.add(d)
        return alive


# ---------------------------------------------------------------- state

def load_state(path: Path | None) -> dict:
    if path and path.exists():
        with gzip.open(path, "rt", encoding="utf-8") as f:
            st = json.load(f)
        if st.get("version") == 1:
            return st
    return {"version": 1, "domains": {}}


def save_state(st: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8", compresslevel=9) as f:
        json.dump(st, f, separators=(",", ":"))


# ---------------------------------------------------------------- vendor formats

def derive_formats(tiers: dict, ip_lines: list[str], built_at: str) -> dict[str, str]:
    """Extra formats for products that can't read the native lists.

    The native domain lists contain '*.suffix' wildcard lines (FortiGate, Palo Alto).
    Derived files are built from the same, already safety-checked data.
    """
    out: dict[str, str] = {}
    hdr = f"BlockTide {built_at} - https://github.com/DKadji/blocktide"
    for tier, lines in tiers.items():
        # no wildcard lines: Cisco, SonicWall, Sophos, anything that rejects '*'
        out[f"domains-{tier}-plain.txt"] = "\n".join(l for l in lines if not l.startswith("*.")) + "\n"
    full = tiers["full"]
    names = [l for l in full if not l.startswith("*.")]
    wild = [l[2:] for l in full if l.startswith("*.")]
    # hosts file: Pi-hole, Windows hosts, pfBlockerNG, OPNsense Unbound (wildcards can't be expressed)
    out["hosts-full.txt"] = f"# {hdr}\n" + "".join(f"0.0.0.0 {d}\n" for d in names)
    # Adblock syntax: AdGuard Home, Pi-hole v6. ||x^ also blocks every subdomain of x
    out["adblock-full.txt"] = f"! {hdr}\n" + "".join(f"||{d}^\n" for d in wild + names)
    # dnsmasq: address=/x/ also matches subdomains
    out["dnsmasq-full.conf"] = f"# {hdr}\n" + "".join(f"address=/{d}/0.0.0.0\n" for d in wild + names)
    # RPZ zone: BIND, Unbound, PowerDNS, Knot. CNAME . = NXDOMAIN
    serial = built_at[:10].replace("-", "") + built_at[11:13]
    rpz = [f"; {hdr}", "$TTL 300",
           f"@ IN SOA localhost. hostmaster.localhost. {serial} 3600 600 604800 300", "@ IN NS localhost."]
    rpz += [f"*.{d} CNAME ." for d in wild]
    for d in names:
        rpz += [f"{d} CNAME .", f"*.{d} CNAME ."]
    out["rpz-full.zone"] = "\n".join(rpz) + "\n"
    # MikroTik RouterOS import script: /tool fetch + /import
    rsc = [f"# {hdr}", "/ip firewall address-list remove [find list=blocktide]", "/ip firewall address-list"]
    rsc += [f"add list=blocktide address={ip}" for ip in ip_lines if ":" not in ip]
    out["ips-mikrotik.rsc"] = "\n".join(rsc) + "\n"
    return out


# ---------------------------------------------------------------- main build

def build(args) -> int:
    cfg = Path(args.config)
    s = json.loads((cfg / "settings.json").read_text())
    src = json.loads((cfg / "sources.json").read_text())
    now = int(time.time())
    force = args.force or os.environ.get("FORCE") == "1"
    report: dict = {"built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                    "sources": {}, "dropped": {}, "warnings": []}
    warn = lambda m: (report["warnings"].append(m), log("  WARNING: " + m))

    prot = Protection(read_list(cfg / "never-block.txt"), env_list("BT_NEVER_BLOCK"))

    # wildcards
    wildcards = []
    for w in read_list(cfg / "wildcards.txt"):
        if not w.startswith("*."):
            raise BuildError(f"wildcards.txt: {w!r} must start with '*.'")
        suf = norm_domain(w)
        if not suf and re.fullmatch(r"\*\.[a-z]{2,63}", w.strip().lower()):
            suf = w.strip().lower()[2:]  # bare TLD wildcard like *.top
        if not suf:
            raise BuildError(f"wildcards.txt: invalid entry {w!r}")
        hit = prot.wildcard_violation(suf)
        if hit:
            raise BuildError(f"wildcard *.{suf} would block protected domain {prot.show(hit.lstrip('*.'))}")
        wildcards.append(suf)
    wildcard_lines = sorted("*." + w for w in set(wildcards))

    # custom domains
    custom = set()
    for c in read_list(cfg / "custom-domains.txt"):
        d = norm_domain(c)
        if not d:
            raise BuildError(f"custom-domains.txt: invalid entry {c!r}")
        why = prot.blocks(d)
        if why:
            raise BuildError(f"custom-domains.txt: {prot.show(d)} conflicts with never-block ({why})")
        custom.add(d)

    # ---- domain sources
    log("Fetching domain sources")
    st = load_state(Path(args.state_in) if args.state_in else None)
    sd: dict = st["domains"]  # d -> [first_seen, last_listed, last_checked, fails, priority]
    ok_sources = 0
    for so in src["domain_sources"]:
        if not so.get("enabled", True):
            continue
        name = so["name"]
        try:
            text = fetch(so["url"])
            doms = parse_domains(text, so.get("format", "plain"))
            if not doms:
                raise ValueError("source returned 0 domains")
        except Exception as e:  # noqa: BLE001
            warn(f"source {name} failed: {e} (its domains are kept for up to {s['source_grace_days']} days)")
            report["sources"][name] = {"ok": False, "error": str(e)[:200]}
            continue
        ok_sources += 1
        pr = so.get("priority", 5)
        for d in doms:
            e = sd.get(d)
            if e is None:
                sd[d] = [now, now, 0, 0, pr]
            else:
                e[1] = now
                e[4] = min(e[4], pr)
        report["sources"][name] = {"ok": True, "entries": len(doms)}
        log(f"  {name}: {len(doms):,}")
    if ok_sources == 0:
        raise BuildError("every domain source failed")

    # expire entries not listed by any source within the grace period
    grace = s["source_grace_days"] * DAY
    for d in [d for d, e in sd.items() if now - e[1] > grace]:
        del sd[d]

    # ---- filter
    drop = {"protected": 0, "parent-of-protected": 0, "inside-protected-subtree": 0,
            "covered-by-wildcard": 0, "dead": 0, "custom-duplicate": 0}
    examples: dict[str, list] = {}
    wild_suffixes = tuple("." + w for w in wildcards)
    candidates = []
    purge = []
    for d in sd:
        why = prot.blocks(d)
        if not why and wild_suffixes and d.endswith(wild_suffixes):
            why = "covered-by-wildcard"
        if not why and d in custom:
            why = "custom-duplicate"
        if why:
            if why in ("protected", "parent-of-protected", "inside-protected-subtree"):
                purge.append(d)  # never keep protected names in the (public) state branch
                if prot.involves_private(d):
                    continue     # private matches leave no trace at all: no count, no example
            drop[why] += 1
            ex = examples.setdefault(why, [])
            if why != "custom-duplicate" and len(ex) < 25:
                ex.append(d)
            continue
        candidates.append(d)
    for d in purge:
        del sd[d]

    # ---- dns liveness
    if s.get("dns_enabled", True) and not args.no_dns:
        interval = s["dns_check_interval_hours"] * 3600
        due = [d for d in candidates if now - sd[d][2] >= interval]
        log(f"DNS check: {len(due):,} of {len(candidates):,} due")
        if due:
            alive = dns_check(due, s)
            if alive is not None:
                ratio = len(alive & set(due)) / len(due)
                report["dns"] = {"checked": len(due), "alive": len(alive), "alive_ratio": round(ratio, 3)}
                if len(due) >= 500 and ratio < 0.10:
                    warn(f"only {ratio:.1%} of domains resolved - looks like a resolver problem, ignoring DNS results")
                else:
                    for d in due:
                        e = sd[d]
                        e[2] = now
                        e[3] = 0 if d in alive else e[3] + 1
    else:
        log("DNS check disabled")
    dead_after = s["dns_dead_after_fails"]
    live = []
    for d in candidates:
        if sd[d][3] >= dead_after:
            drop["dead"] += 1
        else:
            live.append(d)

    # ---- rank and tier: custom first, then priority, then newest first_seen
    # (hash tie-break so a first run doesn't favour alphabetically-early names)
    live.sort(key=lambda d: (sd[d][4], -sd[d][0], hashlib.md5(b"rank:" + d.encode()).hexdigest()))
    fixed = wildcard_lines + sorted(custom)
    tiers = {}
    for tier, limit in s["tiers"].items():
        limit = min(limit, s["hard_cap_entries"])
        room = limit - len(fixed)
        if room < 0:
            raise BuildError(f"tier {tier}: wildcards+custom ({len(fixed)}) exceed limit {limit}")
        tiers[tier] = fixed + sorted(live[:room])

    # ---- IPs
    log("Fetching IP sources")
    nets: list = []
    ip_ok = 0
    for so in src["ip_sources"]:
        if not so.get("enabled", True):
            continue
        try:
            got = parse_ips(fetch(so["url"]), so.get("format", "plain"))
            if not got:
                raise ValueError("source returned 0 entries")
            nets += got
            ip_ok += 1
            report["sources"][so["name"]] = {"ok": True, "entries": len(got)}
            log(f"  {so['name']}: {len(got):,}")
        except Exception as e:  # noqa: BLE001
            warn(f"IP source {so['name']} failed: {e}")
            report["sources"][so["name"]] = {"ok": False, "error": str(e)[:200]}
    for c in read_list(cfg / "custom-ips.txt"):
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            raise BuildError(f"custom-ips.txt: invalid entry {c!r}")
    nb_ips = []  # (network, is_private)
    for c, priv in [(x, False) for x in read_list(cfg / "never-block-ips.txt")] + [(x, True) for x in env_list("BT_NEVER_BLOCK_IPS")]:
        try:
            nb_ips.append((ipaddress.ip_network(c, strict=False), priv))
        except ValueError:
            raise BuildError("never-block IPs: invalid entry " + (REDACTED if priv else repr(c)))
    v4 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 4))
    v6 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 6))
    ip_list = v4 + v6
    for n in ip_list:
        for p, priv in nb_ips:
            if n.version == p.version and n.overlaps(p):
                raise BuildError(f"IP feed entry {REDACTED if priv else n} overlaps never-block {REDACTED if priv else p}")
        if n.is_private or n.is_loopback or n.is_reserved or n.prefixlen < 8:
            raise BuildError(f"IP feed entry {n} is private/reserved or too broad")
    ip_lines = [str(n) if n.num_addresses > 1 else str(n.network_address) for n in ip_list]
    if len(ip_lines) > s["max_ip_entries"]:
        raise BuildError(f"ips.txt has {len(ip_lines)} entries, max {s['max_ip_entries']}")

    # ---- safety checks vs previous published output
    outputs = {f"domains-{t}.txt": lines for t, lines in tiers.items()}
    outputs["ips.txt"] = ip_lines
    prev_dir = Path(args.prev) if args.prev else None
    changes = {}
    for fname, lines in outputs.items():
        body = "\n".join(lines) + "\n"
        if len(body.encode()) > s["hard_cap_bytes"]:
            raise BuildError(f"{fname} exceeds {s['hard_cap_bytes']} bytes")
        minimum = s["min_ip_entries"] if fname == "ips.txt" else s["min_domain_entries"]
        if len(lines) < minimum and not force:
            raise BuildError(f"{fname} has only {len(lines)} entries (min {minimum})")
        prev = prev_dir / fname if prev_dir else None
        if prev and prev.exists():
            old = set(read_list(prev))
            new = set(lines)
            added, removed = sorted(new - old), sorted(old - new)
            changes[fname] = {"previous": len(old), "current": len(new),
                              "added": len(added), "removed": len(removed),
                              "added_sample": added[:50], "removed_sample": removed[:50]}
            if old:
                pct = abs(len(new) - len(old)) / len(old) * 100
                churn = (len(added) + len(removed)) / len(old) * 100
                changes[fname]["size_change_pct"] = round(pct, 1)
                if pct > s["max_change_pct"] and not force:
                    raise BuildError(f"{fname} size changed {pct:.1f}% (> {s['max_change_pct']}%). Review, then re-run with FORCE=1")
                if churn > 3 * s["max_change_pct"] and not force:
                    raise BuildError(f"{fname} churn {churn:.1f}% is abnormal. Review, then re-run with FORCE=1")
    if ip_ok == 0 and not force:
        raise BuildError("every IP source failed")

    # ---- write
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for fname, lines in outputs.items():
        tmp = out / (fname + ".tmp")
        tmp.write_text("\n".join(lines) + "\n", encoding="ascii")
        tmp.replace(out / fname)
    derived = derive_formats(tiers, ip_lines, report["built_at"])
    for fname, body in derived.items():
        tmp = out / (fname + ".tmp")
        tmp.write_text(body, encoding="ascii")
        tmp.replace(out / fname)
    report["counts"] = {f: len(l) for f, l in outputs.items()}
    report["derived_files"] = sorted(derived)
    report["counts"]["wildcards"] = len(wildcard_lines)
    report["counts"]["custom_domains"] = len(custom)
    report["counts"]["tracked_domains"] = len(sd)
    report["counts"]["live_candidates"] = len(live)
    report["dropped"] = drop
    report["dropped_examples"] = examples
    report["changes"] = changes
    (out / "report.json").write_text(json.dumps(report, indent=2))
    md = [f"# Build {report['built_at']}", ""]
    md += [f"- **{f}**: {n:,} entries" for f, n in report["counts"].items() if f.endswith(".txt")]
    md += ["", "| file | prev | now | added | removed |", "|---|---|---|---|---|"]
    md += [f"| {f} | {c['previous']:,} | {c['current']:,} | {c['added']:,} | {c['removed']:,} |" for f, c in changes.items()]
    if report["warnings"]:
        md += ["", "## Warnings", *[f"- {w}" for w in report["warnings"]]]
    (out / "CHANGES.md").write_text("\n".join(md) + "\n")
    if args.state_out:
        save_state(st, Path(args.state_out))
    log("Done: " + ", ".join(f"{f}={n:,}" for f, n in report["counts"].items()))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default="config")
    ap.add_argument("--out", default="out")
    ap.add_argument("--prev", help="directory holding the previously published files (for change checks)")
    ap.add_argument("--state-in", help="previous state.json.gz")
    ap.add_argument("--state-out", help="where to write the updated state.json.gz")
    ap.add_argument("--no-dns", action="store_true", help="skip the DNS liveness check")
    ap.add_argument("--force", action="store_true", help="bypass size/change safety checks (same as FORCE=1)")
    args = ap.parse_args()
    try:
        return build(args)
    except BuildError as e:
        log(f"BUILD FAILED: {e}")
        Path(args.out).mkdir(parents=True, exist_ok=True)
        Path(args.out, "FAILED.txt").write_text(f"{e}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
