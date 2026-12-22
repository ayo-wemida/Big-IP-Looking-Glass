"""
Read-only F5 BIG-IP VIP, self IP, node and pool member inventory with a local web GUI.

  python f5_vips.py collect --hosts f5_hosts.txt --out-dir output
  python f5_vips.py serve --data output/f5_vips.json --port 8080

collect: sends GET requests only. Writes output/f5_vips.json only when VIPs, self IPs or pool members are
         added, changed, or removed. Add --serve to start the GUI right after collecting.
         Recognizes HA pairs and publishes each pair's VIPs, pools and nodes once, from the active node.
         Each host gets one login attempt: a rejected login is not retried and the host is skipped.
         Failures are listed in the run summary and in output/f5_run_report.json, which the GUI shows.
         Saved data for a host is only replaced or removed by a successful login to that host; a host that
         fails (or isn't listed) keeps its last collected VIPs, self IPs, nodes and pool members.
serve:   local web page to search an IP or name and see which F5 owns it as a VIP, self IP, node or pool member.

Credentials: always logs in as admin (no option to change it). The password is prompted at runtime
             with a hidden prompt, held only in memory,
             and never written to disk, environment variables, or command-line arguments.
Requires: pip install requests
"""

import argparse
import getpass
import hashlib
import json
import os
import re
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime
from urllib.parse import quote
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests
import urllib3
from requests.auth import HTTPBasicAuth

EXCLUDED_PARTITIONS = set()
# Fixed on purpose: there is no command-line option to log in as a different account.
DEFAULT_USER = "admin"
HA_FIELDS = ("ha_state", "ha_peer", "ha_note", "os_version", "ha_peer_os")
TRACKED_FIELDS = ("device", "hostname", "mgmt_ip", "destination_ip", "port", "pool", "pool_source", "status",
                  "last_changed") + HA_FIELDS


def read_hosts(path):
    """Read one host per line. Blank lines, comments and repeated hosts are ignored, so no host is tried twice."""
    try:
        with open(path, encoding="utf-8") as fh:
            lines = [line.strip() for line in fh if line.strip() and not line.strip().startswith("#")]
    except OSError as exc:
        sys.exit(f"Cannot read hosts file: {exc}")
    hosts = list(dict.fromkeys(lines))
    if len(hosts) < len(lines):
        print(f"Ignored {len(lines) - len(hosts)} repeated host line(s) in {path}.")
    return hosts


def parse_destination(destination):
    """
    Split a TMOS destination such as '/Prod/10.1.1.10:443', '/Prod/10.1.1.10%2:443'
    or '/Prod/2001:db8::1.443' into (ip, port). Route-domain suffixes are removed.
    """
    addr = destination.split("/", 2)[-1] if destination.startswith("/") else destination
    match = re.match(r"^(.+)[:.]([^:.]+)$", addr)
    if not match:
        return addr, ""
    ip, port = match.groups()
    return re.sub(r"%\d+$", "", ip), port


class AuthFailed(Exception):
    """The device rejected the login (HTTP 401) or won't let the account use its REST API (HTTP 403)."""

    def __init__(self, status):
        super().__init__("authentication failed (HTTP 401)" if status == 401
                         else "access denied (HTTP 403): the account may not use the REST API")
        self.status = status


def f5_get_json(session, host, path, timeout):
    """
    The only HTTP call this script makes against a device: a GET.
    A 401 means the credentials were rejected, so it stops everything for this device at once:
    the login is never retried and no further request is sent.
    """
    resp = session.get(f"https://{host}/mgmt/tm/{path}", timeout=timeout)
    if resp.status_code == 401:
        raise AuthFailed(401)
    resp.raise_for_status()
    return resp.json()


def f5_get(session, host, path, timeout):
    return f5_get_json(session, host, path, timeout).get("items", [])


def to_iso(micros):
    """Convert BIG-IP lastUpdateMicros (epoch microseconds) to an ISO timestamp."""
    return datetime.fromtimestamp(micros / 1_000_000).isoformat(timespec="seconds") if micros else None


def optional_get(session, host, path, timeout, default):
    """
    GET for data that is nice to have. If the device refuses or lacks it (for example a 403 because the
    account can't read that object), the default is used and the device is still collected.
    """
    try:
        return f5_get_json(session, host, path, timeout)
    except requests.HTTPError:
        return default
    except ValueError:
        return default


# iRule commands that name a pool: pool <name>, [active_members <name>], [members -list <name>].
# "set pool ..." assigns a variable, so it is skipped.
IRULE_POOL_CMD = re.compile(
    r"(?:^|[\s\[{;])(?<!\bset )(?<!\bunset )(?:pool|active_members|members)\s+(?:-list\s+)?(\S+)", re.M)


def pools_in_irule(text):
    """Return (literal pool names, True if a pool is chosen from a variable or command at runtime)."""
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    pools, dynamic = [], False
    for match in IRULE_POOL_CMD.finditer(code):
        token = match.group(1).strip('"]};')
        if not token:
            continue
        if token[0] in "$[":
            dynamic = True
        elif token not in pools:
            pools.append(token)
    return pools, dynamic


class PoolFinder:
    """
    Finds pools for VIPs that have no default pool, by reading attached iRules and LTM policies.
    Device-wide iRule and policy lists are fetched once, and only if a VIP needs them.
    """

    def __init__(self, session, host, timeout):
        self.session, self.host, self.timeout = session, host, timeout
        self._irules = None
        self._policies = None

    def _get(self, path, default):
        return optional_get(self.session, self.host, path, self.timeout, default)

    def irules(self):
        if self._irules is None:
            items = self._get("ltm/rule", {}).get("items", [])
            self._irules = {r.get("fullPath"): pools_in_irule(r.get("apiAnonymous", "")) for r in items}
        return self._irules

    def policies(self):
        if self._policies is None:
            self._policies = {}
            for pol in self._get("ltm/policy?expandSubcollections=true", {}).get("items", []):
                pools = []
                for rule in pol.get("rulesReference", {}).get("items", []):
                    for action in rule.get("actionsReference", {}).get("items", []):
                        if action.get("pool") and action["pool"] not in pools:
                            pools.append(action["pool"])
                self._policies[pol.get("fullPath")] = pools
        return self._policies

    def vip_policies(self, item):
        full_path = item.get("fullPath") or f"/{item.get('partition', '')}/{item.get('name', '')}"
        path = "ltm/virtual/" + quote(full_path.replace("/", "~"), safe="~") + "/policies"
        return [p.get("fullPath") or f"/{p.get('partition')}/{p.get('name')}"
                for p in self._get(path, {}).get("items", [])]

    def resolve(self, item):
        """Return (pool text, source text) for one virtual server."""
        if item.get("pool"):
            return item["pool"], "default pool"
        pools, sources = [], []
        for rule in item.get("rules", []):
            found, dynamic = self.irules().get(rule, ([], False))
            pools += [p for p in found if p not in pools]
            if found:
                sources.append(f"iRule {rule}")
            if dynamic:
                sources.append(f"iRule {rule} (pool chosen at runtime)")
            if not found and not dynamic:
                sources.append(f"iRule {rule} (no pool command)")
        for policy in self.vip_policies(item):
            found = self.policies().get(policy, [])
            pools += [p for p in found if p not in pools]
            if found:
                sources.append(f"LTM policy {policy}")
        return ", ".join(pools), "; ".join(sources) or "none"


def collect_device(host, user, password, verify_ssl, timeout):
    session = requests.Session()
    session.auth = HTTPBasicAuth(user, password)
    session.verify = verify_ssl
    session.headers["Accept"] = "application/json"
    try:
        # The first request is the login attempt. If the device rejects it, the device is skipped here:
        # the password is never tried a second time and nothing else is requested from it.
        try:
            mgmt_items = f5_get(session, host, "sys/management-ip", timeout)
            mgmt_ip = mgmt_items[0]["name"].split("/")[0] if mgmt_items else host
        except requests.HTTPError as exc:
            if exc.response is not None and exc.response.status_code == 403:
                raise AuthFailed(403) from None
            mgmt_ip = host
        except (KeyError, IndexError, ValueError):
            mgmt_ip = host
        try:
            hostname = f5_get_json(session, host, "sys/global-settings", timeout).get("hostname") or host
        except requests.HTTPError:
            hostname = host
        except ValueError:
            hostname = host

        ha = discover_ha(session, host, timeout)

        vips = []
        partitions = Counter()
        finder = PoolFinder(session, host, timeout)
        all_virtuals = f5_get(session, host, "ltm/virtual", timeout)
        for item in all_virtuals:
            partition = item.get("partition", "")
            partitions[partition or "(unknown)"] += 1
            if partition in EXCLUDED_PARTITIONS:
                continue
            ip, port = parse_destination(item.get("destination", ""))
            pool, pool_source = finder.resolve(item)
            vips.append({
                "partition": partition,
                "vip_name": item.get("name", ""),
                "destination_ip": ip,
                "port": port,
                "pool": pool,
                "pool_source": pool_source,
                "status": "disabled" if item.get("disabled") else "enabled",
                "last_changed": to_iso(item.get("lastUpdateMicros")),
            })
        self_ips = [parse_self_ip(item) for item in f5_get(session, host, "net/self", timeout)
                    if item.get("partition", "") not in EXCLUDED_PARTITIONS]
        pool_members = collect_pool_members(session, host, timeout)
        return {"host": host, "hostname": hostname, "mgmt_ip": mgmt_ip, "ha": ha, "vips": vips,
                "self_ips": self_ips, "pool_members": pool_members or [],
                "members_read": pool_members is not None, "error": None, "auth_failed": False,
                "total_virtuals": len(all_virtuals), "partitions": dict(partitions)}
    except AuthFailed as exc:
        return failed_result(host, str(exc), auth_failed=True)
    except (requests.RequestException, ValueError, KeyError) as exc:
        return failed_result(host, str(exc), auth_failed=False)
    except Exception as exc:  # noqa: BLE001 - one device's unexpected reply must never stop the other devices
        return failed_result(host, f"unexpected reply from device ({type(exc).__name__}: {exc})", auth_failed=False)
    finally:
        session.close()


def failed_result(host, error, auth_failed):
    return {"host": host, "hostname": host, "mgmt_ip": host,
            "ha": {"state": "unknown", "cluster": None, "peers": [], "name": "", "os_version": ""},
            "vips": [], "self_ips": [], "pool_members": [], "members_read": False,
            "error": error, "auth_failed": auth_failed, "total_virtuals": 0, "partitions": {}}


def split_port(name):
    """Split '10.1.1.5:80', 'web01:80' or '2001:db8::1.80' into (node name, port)."""
    match = re.match(r"^(.+)[:.]([^:.]+)$", name or "")
    return (match.group(1), match.group(2)) if match else (name or "", "")


def config_status(*objects):
    """enabled / disabled / forced offline, from administrator-set state only (not live health, which flaps)."""
    if any(o.get("state") == "user-down" for o in objects):
        return "forced offline"
    if any(o.get("session") == "user-disabled" for o in objects):
        return "disabled"
    return "enabled"


def clean_address(address):
    address = re.sub(r"%\d+$", "", address or "")
    return "" if address in ("any", "any6") else address


def collect_pool_members(session, host, timeout):
    """
    One row per pool member (pool, node, address, port), plus one row for each node that is in no pool,
    so a node can be found even when nothing uses it. Returns None if this device's pools or nodes can't
    be read (for example the account lacks access), which keeps whatever was saved for them.
    """
    pools = optional_get(session, host, "ltm/pool?expandSubcollections=true", timeout, None)
    nodes = optional_get(session, host, "ltm/node", timeout, None)
    if pools is None or nodes is None:
        return None
    try:
        node_items = {n.get("fullPath") or f"/{n.get('partition', '')}/{n.get('name', '')}": n
                      for n in nodes.get("items", [])}
        rows, used = [], set()
        for pool in pools.get("items", []):
            pool_path = pool.get("fullPath") or f"/{pool.get('partition', '')}/{pool.get('name', '')}"
            for member in pool.get("membersReference", {}).get("items", []):
                member_path = member.get("fullPath") or f"/{member.get('partition', '')}/{member.get('name', '')}"
                node_path, port = split_port(member_path)
                used.add(node_path)
                node = node_items.get(node_path, {})
                rows.append({
                    "partition": pool.get("partition", ""),
                    "pool": pool_path,
                    "member": member.get("name", ""),
                    "node": node_path,
                    "address": clean_address(member.get("address")) or clean_address(node.get("address")),
                    "port": port,
                    "status": config_status(member, node),
                })
        for path, node in node_items.items():
            if path not in used:
                rows.append({
                    "partition": node.get("partition", ""),
                    "pool": "",
                    "member": node.get("name", ""),
                    "node": path,
                    "address": clean_address(node.get("address")),
                    "port": "",
                    "status": config_status(node),
                })
        return [r for r in rows if r["partition"] not in EXCLUDED_PARTITIONS]
    except (AttributeError, TypeError):
        return None  # unexpected shape: skip this data for the device rather than failing the whole device


def device_os(device):
    version = device.get("version")
    build = device.get("build")
    if not version:
        return ""
    return f"BIG-IP {version}" + (f" (build {build})" if build else "")


def discover_ha(session, host, timeout):
    """
    Read the device's software version and failover state and, for a sync-failover device group (an HA pair),
    an ID that every member computes identically and the peers' reported versions. An unreadable role is unknown,
    which is treated like a standalone device so that no data is ever hidden by mistake.
    """
    unknown = {"state": "unknown", "cluster": None, "peers": [], "name": "", "os_version": ""}
    state = ""
    status = optional_get(session, host, "cm/failover-status", timeout, {})
    for entry in status.get("entries", {}).values():
        state = entry.get("nestedStats", {}).get("entries", {}).get("status", {}).get("description", "")
        break

    devices = optional_get(session, host, "cm/device", timeout, {}).get("items", [])
    me = next((d for d in devices if str(d.get("selfDevice")).lower() == "true"), None)
    if me is None:
        return unknown
    state = state or me.get("failoverState", "")
    by_name = {d.get("name"): d for d in devices}
    local = {**unknown, "name": me.get("name", ""), "os_version": device_os(me)}

    groups = optional_get(session, host, "cm/device-group?expandSubcollections=true", timeout, {}).get("items", [])
    for group in groups:
        if group.get("type") != "sync-failover":
            continue
        names = [m.get("name") for m in group.get("devicesReference", {}).get("items", [])]
        if me.get("name") not in names or len(names) < 2:
            continue
        ids = sorted(str(by_name.get(n, {}).get("chassisId") or n) for n in names)
        cluster = "ha-" + hashlib.sha1("|".join(ids).encode("utf-8")).hexdigest()[:10]
        peers = []
        for name in names:
            if name == me.get("name"):
                continue
            peer = by_name.get(name, {})
            peers.append({"name": name, "hostname": peer.get("hostname") or name,
                          "mgmt_ip": peer.get("managementIp") or "",
                          "state": peer.get("failoverState") or "unknown", "os_version": device_os(peer)})
        return {**local, "state": re.sub(r"[\s_]+", "-", state.strip().lower()) or "unknown",
                "cluster": cluster, "peers": peers}
    return {**local, "state": "standalone"}


def apply_ha(results):
    """
    Decide which records each device publishes. Both nodes of an HA pair hold the same VIPs and floating
    self IPs, so only one node per pair (the active one) publishes them. Non-floating self IPs are
    different on every node, so each node publishes its own. A VIP that exists on a standby but not on
    its active peer (for example in a partition that isn't synced) is published too, so nothing is lost.
    Sets dev["publish"] = {"vips": [...], "self_ips": [...], "pool_members": [...]} plus the counts of
    duplicates left out. Pools, nodes and pool members are synced between the nodes of a pair like VIPs.
    """
    ok = [d for d in results if not d["error"]]
    groups = {}
    for dev in ok:
        groups.setdefault(dev["ha"]["cluster"] or dev["host"], []).append(dev)

    rank = {"active": 0, "standby": 1}
    for cluster, devs in groups.items():
        rep = min(devs, key=lambda d: rank.get(d["ha"]["state"], 2))  # ties keep hosts-file order
        # Pool data is read separately and can be unreadable on one node, so it gets its own reference node.
        member_rep = rep if rep["members_read"] else next((d for d in devs if d["members_read"]), None)
        members = [d["host"] for d in devs]
        rep_sigs = {vip_signature(v) for v in rep["vips"]}
        member_sigs = {member_signature(m) for m in member_rep["pool_members"]} if member_rep else set()
        observed = {d["ha"]["name"]: d["ha"] for d in devs if d["ha"]["name"]}
        for dev in devs:
            info = dev["ha"]
            ha_state = info["state"]
            note = ""
            if dev is rep and info["cluster"] and ha_state != "active":
                note = "no active node among the monitored devices"
            peer_os = []
            for peer in info["peers"]:
                direct = observed.get(peer["name"], {})
                direct_os = direct.get("os_version")
                peer_os.append({"hostname": peer["hostname"], "state": direct.get("state") or peer["state"],
                                "os_version": direct_os or peer["os_version"],
                                "peer_reported": bool(not direct_os and peer["os_version"])})
            ha = {"ha_state": ha_state, "ha_peer": ", ".join(p["hostname"] for p in info["peers"]),
                  "ha_note": note, "os_version": info["os_version"], "ha_peer_os": peer_os}
            unsynced = {**ha, "ha_note": "not on the active peer (partition not synced?)"}

            vips, hidden = [], 0
            for v in dev["vips"]:
                if dev is rep:
                    vips.append({**v, "cluster": cluster, "members": members, **ha})
                elif vip_signature(v) in rep_sigs:
                    hidden += 1
                else:
                    vips.append({**v, "cluster": dev["host"], "members": [dev["host"]], **unsynced})

            pool_members, hidden_members = [], 0
            for m in dev["pool_members"]:
                if dev is member_rep:
                    pool_members.append({**m, "cluster": cluster, "members": members, **ha})
                elif member_signature(m) in member_sigs:
                    hidden_members += 1
                else:
                    pool_members.append({**m, "cluster": dev["host"], "members": [dev["host"]], **unsynced})

            self_ips = []
            for s in dev["self_ips"]:
                if s["floating"] == "floating":
                    if dev is rep:
                        self_ips.append({**s, "cluster": cluster, "members": members, **ha})
                else:
                    self_ips.append({**s, "cluster": dev["host"], "members": [dev["host"]], **ha})
            dev["publish"] = {"vips": vips, "self_ips": self_ips, "pool_members": pool_members}
            dev["hidden_vips"] = hidden
            dev["hidden_members"] = hidden_members
            dev["is_rep"] = dev is rep


def normalize_state(state):
    return re.sub(r"[\s_]+", "-", (state or "").strip().lower()) or "unknown"


def node_records(results):
    """
    One record per BIG-IP node (not per VIP): every monitored device, plus each HA peer that is not in the
    hosts file, using the version its partner reports. Both nodes of a pair are listed so the running
    software of the active and the standby node can be compared. Versions come from the devices' own
    configuration (cm/device), never from the internet.
    """
    nodes = {}
    ok = [d for d in results if not d["error"]]
    for dev in ok:
        info = dev["ha"]
        cluster = info["cluster"] or dev["host"]
        peer_names = ", ".join(p["hostname"] for p in info["peers"])
        nodes[(cluster, info["name"] or dev["host"])] = {
            "cluster": cluster, "device": dev["host"], "hostname": dev["hostname"], "mgmt_ip": dev["mgmt_ip"],
            "ha_state": info["state"], "ha_peer": peer_names, "os_version": info["os_version"],
            "source": "collected"}
    for dev in ok:
        info = dev["ha"]
        if not info["cluster"]:
            continue
        for peer in info["peers"]:
            key = (info["cluster"], peer["name"])
            if key not in nodes:
                others = [p["hostname"] for p in info["peers"] if p is not peer] + [dev["hostname"]]
                nodes[key] = {
                    "cluster": info["cluster"], "device": "", "hostname": peer["hostname"],
                    "mgmt_ip": peer["mgmt_ip"], "ha_state": normalize_state(peer["state"]),
                    "ha_peer": ", ".join(others), "os_version": peer["os_version"], "source": "peer-reported"}
    return nodes


NODE_TRACKED = ("device", "hostname", "mgmt_ip", "ha_state", "ha_peer", "os_version", "source")
NODE_RANK = {"active": 0, "standby": 1}


def merge_nodes(previous, results, today):
    """
    Merge this run's node records with the saved ones. A pair that logged in at least once this run is
    described fully by it (a node that disappeared from the pair is removed); a pair or device that
    wasn't reached keeps its saved records.
    """
    fresh = node_records(results)
    refreshed = {key[0] for key in fresh}
    prev = {(r["cluster"], r["name"]): r for r in previous if "name" in r}
    records, changes = {}, {"added": 0, "changed": 0, "removed": 0}
    for key, rec in fresh.items():
        old = prev.get(key)
        rec = {**rec, "name": key[1]}
        if old is None:
            rec["first_seen"] = today
            changes["added"] += 1
        else:
            rec["first_seen"] = old.get("first_seen", today)
            if any(old.get(f) != rec.get(f) for f in NODE_TRACKED):
                changes["changed"] += 1
        records[key] = rec
    for key, old in prev.items():
        if key in records:
            continue
        if old["cluster"] in refreshed:
            changes["removed"] += 1
        else:
            records[key] = old
    out = sorted(records.values(), key=lambda r: (r["cluster"], NODE_RANK.get(r["ha_state"], 2), r["hostname"]))
    return out, changes


def vip_signature(vip):
    return (vip["partition"], vip["vip_name"], vip["destination_ip"], vip["port"])


def member_signature(member):
    return (member["partition"], member["pool"], member["member"])


def parse_self_ip(item):
    """Turn a net/self item (address like '10.1.1.5%2/24') into a flat record."""
    address, _, prefix = item.get("address", "").partition("/")
    traffic_group = item.get("trafficGroup", "")
    return {
        "partition": item.get("partition", ""),
        "name": item.get("name", ""),
        "address": re.sub(r"%\d+$", "", address),
        "prefix": prefix,
        "vlan": item.get("vlan", ""),
        "traffic_group": traffic_group,
        "floating": "floating" if item.get("floating") == "enabled" else "non-floating",
    }


def load_previous(json_path):
    empty = {"vips": [], "self_ips": [], "pool_members": [], "devices": []}
    if not os.path.exists(json_path):
        return empty
    try:
        with open(json_path, encoding="utf-8-sig") as fh:
            text = fh.read()
        if not text.strip():
            return empty
        data = json.loads(text)
        return {"vips": data["vips"], "self_ips": data.get("self_ips", []),
                "pool_members": data.get("pool_members", []), "devices": data.get("devices", [])}
    except (ValueError, KeyError) as exc:
        sys.exit(f"{json_path} exists but could not be read ({exc}). Fix or move it, then rerun.")


# Per record type: the fields that identify a record within its cluster, and the fields compared between runs.
RECORD_TYPES = {
    "vips": (("partition", "vip_name"), TRACKED_FIELDS),
    "self_ips": (("partition", "name"),
                 ("device", "hostname", "mgmt_ip", "address", "prefix", "vlan", "traffic_group", "floating")
                 + HA_FIELDS),
    "pool_members": (("partition", "pool", "member"),
                     ("device", "hostname", "mgmt_ip", "node", "address", "port", "status") + HA_FIELDS),
}


def merge_inventory(previous, results, today, kind="vips"):
    """
    Combine this run with the saved inventory for one record type.
    Returns (records, change counts, number of records kept without being refreshed).

    Saved data is only replaced or removed by a successful login to the device that owns it:
      - a device that logged in this run replaces its records with what it reported (new records are
        added, differing ones are overwritten, ones it no longer has are removed);
      - a record whose device failed to log in, errored, or wasn't in this run's hosts list is kept
        exactly as last saved. A surviving HA partner can overwrite a record it also reports, but it
        can't delete records that only the unreachable node reported.

    Records are keyed by cluster (an HA pair's ID, or the device itself when standalone or per-device),
    not by whichever node published them, so a failover changes the owner instead of removing and
    re-adding every record. Files saved before HA support have no cluster field; their device is used.
    """
    key_fields, tracked = RECORD_TYPES[kind]
    ident = lambda r: tuple(r[f] for f in key_fields)
    prev = {(r.get("cluster", r["device"]), *ident(r)): r for r in previous}
    ok = [d for d in results if not d["error"]]
    # A device whose pools/nodes couldn't be read this run did not refresh them, so it must not remove any.
    refreshed_hosts = {d["host"] for d in ok if kind != "pool_members" or d["members_read"]}
    records, consumed = {}, set()
    changes = {"added": 0, "changed": 0, "removed": 0}
    kept = 0

    for dev in ok:
        for item in dev["publish"][kind]:
            key = (item["cluster"], *ident(item))
            # Also look under the member devices, to carry over records saved before they were keyed by pair.
            old_key = next((k for k in [key] + [(h, *ident(item)) for h in item["members"]] if k in prev), None)
            old = prev.get(old_key)
            rec = {"device": dev["host"], "hostname": dev["hostname"], "mgmt_ip": dev["mgmt_ip"], **item}
            if old is None:
                rec["first_seen"] = today
                changes["added"] += 1
            else:
                consumed.add(old_key)
                rec["first_seen"] = old.get("first_seen", today)
                if any(old.get(f) != rec.get(f) for f in tracked):
                    changes["changed"] += 1
            records[key] = rec

    for key, old in prev.items():
        if key in records or key in consumed:
            continue
        if old["device"] in refreshed_hosts:
            changes["removed"] += 1
        else:
            records[key] = old
            kept += 1
    return list(records.values()), changes, kept


def write_outputs(results, out_dir):
    """
    Write the JSON only when VIPs, self IPs, pool members or F5 nodes (OS versions) were added, changed, or removed.
    Returns (path or None, {"vips": changes, "self_ips": changes, "pool_members": changes, "devices": changes,
                            "kept": {"vips": n, "self_ips": n, "pool_members": n}}).
    """
    json_path = os.path.join(out_dir, "f5_vips.json")
    previous = load_previous(json_path)
    today = date.today().isoformat()
    vips, vip_changes, vips_kept = merge_inventory(previous["vips"], results, today, "vips")
    self_ips, self_changes, selfs_kept = merge_inventory(previous["self_ips"], results, today, "self_ips")
    members, member_changes, members_kept = merge_inventory(
        previous["pool_members"], results, today, "pool_members")
    devices, device_changes = merge_nodes(previous["devices"], results, today)
    changes = {"vips": vip_changes, "self_ips": self_changes, "pool_members": member_changes,
               "devices": device_changes,
               "kept": {"vips": vips_kept, "self_ips": selfs_kept, "pool_members": members_kept}}
    if (sum(vip_changes.values()) + sum(self_changes.values()) + sum(member_changes.values())
            + sum(device_changes.values())) == 0:
        return None, changes

    vips.sort(key=lambda r: (r["partition"], r["device"], r["destination_ip"], r["port"]))
    self_ips.sort(key=lambda r: (r["device"], r["address"]))
    members.sort(key=lambda r: (r["device"], r["pool"], r["member"]))
    os.makedirs(out_dir, exist_ok=True)
    payload = {"last_updated": datetime.now().isoformat(timespec="seconds"), "vips": vips, "self_ips": self_ips,
               "pool_members": members, "devices": devices}
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    return json_path, changes



def describe_ha(dev):
    """One-line summary of a device's HA role and what was kept or hidden because of it."""
    ha = dev["ha"]
    pair = f" with {', '.join(p['hostname'] for p in ha['peers'])}" if ha["peers"] else ""
    if ha["state"] == "standalone":
        return "standalone"
    if ha["state"] == "unknown":
        return "unknown (HA state could not be read, nothing hidden)"
    published = len(dev["publish"]["vips"])
    if not dev["is_rep"]:
        extra = f", {published} VIP(s) only on this node shown" if published else ""
        return f"{ha['state']} node of a pair{pair}; {dev['hidden_vips']} duplicate VIP(s) not shown{extra}"
    if ha["state"] == "active":
        return f"active node of a pair{pair}; shows the pair's VIPs"
    return f"{ha['state']} node of a pair{pair}; shows the pair's VIPs (no active node monitored)"


def cmd_collect(args):
    hosts = read_hosts(args.hosts)
    if not hosts:
        sys.exit(f"No hosts found in {args.hosts}")

    user = DEFAULT_USER
    password = getpass.getpass(f"Password for {user}: ")
    if not user or not password:
        sys.exit("Username and password are required.")
    if not args.verify_ssl:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(
            lambda h: collect_device(h, user, password, args.verify_ssl, args.timeout), hosts))
    password = None
    apply_ha(results)

    for dev in results:
        if dev["error"]:
            print(f"{dev['host']} ({dev['mgmt_ip']}): ERROR: {dev['error']}")
            continue
        parts = ", ".join(f"{p}={n}" for p, n in sorted(dev["partitions"].items())) or "none"
        disabled = sum(v["status"] == "disabled" for v in dev["vips"])
        no_pool = sum(not v["pool"] for v in dev["vips"])
        indirect = sum(bool(v["pool"]) and v["pool_source"] != "default pool" for v in dev["vips"])
        member_text = (f"{len(dev['pool_members'])} node/pool member row(s)" if dev["members_read"]
                       else "pool members and nodes could not be read (saved data kept)")
        print(f"{dev['host']} [{dev['hostname']}] ({dev['mgmt_ip']}): {dev['total_virtuals']} virtual server(s) on device, "
              f"{len(dev['vips'])} collected ({disabled} disabled, {indirect} pooled via iRule/policy, "
              f"{no_pool} with no pool found), {len(dev['self_ips'])} self IP(s), {member_text}. Partitions: {parts}")
        print(f"    HA: {describe_ha(dev)}")
        peers = "; ".join(f"{p['hostname']} {p['os_version'] or 'unavailable'}" for p in dev["ha"]["peers"])
        print(f"    Running OS: {dev['ha']['os_version'] or 'unavailable (not returned by the device list)'}"
              + (f". Peer: {peers}" if peers else ""))

    json_path, changes = write_outputs(results, args.out_dir)
    write_report(args.out_dir, results)
    ok = [d for d in results if not d["error"]]
    total = sum(len(d["publish"]["vips"]) for d in ok)
    total_self = sum(len(d["publish"]["self_ips"]) for d in ok)
    total_members = sum(len(d["publish"]["pool_members"]) for d in ok)
    pairs = {d["ha"]["cluster"] for d in ok if d["ha"]["cluster"]}
    hidden = sum(d["hidden_vips"] for d in ok)
    hidden_members = sum(d["hidden_members"] for d in ok)
    print()
    if pairs:
        print(f"HA pairs found: {len(pairs)}. Duplicates from standby nodes not shown: "
              f"{hidden} VIP(s), {hidden_members} node/pool member row(s).")
    for label, count, ch in (("VIP(s)", total, changes["vips"]), ("self IP(s)", total_self, changes["self_ips"]),
                             ("node/pool member row(s)", total_members, changes["pool_members"]),
                             ("F5 node(s) with OS version", len(node_records(results)), changes["devices"])):
        print(f"This run: {count} {label}. Added {ch['added']}, "
              f"changed {ch['changed']}, removed {ch['removed']}.")
    if total + total_self + total_members == 0 and json_path is None:
        print("No VIPs, self IPs or pool members were returned by any reachable device. f5_vips.json was not "
              "created. Check the partition list above and the account's read permissions.")
    elif json_path is None:
        print("No new or changed VIPs, self IPs or pool members, so f5_vips.json was not written.")
    else:
        print(f"Saved to {json_path}")
    print_run_summary(results, changes["kept"])
    if args.serve:
        run_server(os.path.join(args.out_dir, "f5_vips.json"), "127.0.0.1", args.port)


REPORT_NAME = "f5_run_report.json"


def write_report(out_dir, results):
    """
    Save a short status of this run, rewritten every time, so failed logins show on the page even when
    the inventory itself did not change. It remembers when each host last logged in successfully, which
    tells how old the data kept for a failed host is. It never contains the password.
    """
    path = os.path.join(out_dir, REPORT_NAME)
    last_success = {}
    try:
        with open(path, encoding="utf-8") as fh:
            last_success = json.load(fh).get("last_success", {})
    except (OSError, ValueError, AttributeError):
        pass
    now = datetime.now().isoformat(timespec="seconds")
    for d in results:
        if not d["error"]:
            last_success[d["host"]] = now
    failures = [{"host": d["host"], "kind": "auth" if d["auth_failed"] else "error", "reason": d["error"][:300],
                 "last_success": last_success.get(d["host"])}
                for d in results if d["error"]]
    report = {"run_at": now, "hosts_total": len(results),
              "hosts_ok": len(results) - len(failures), "failures": failures, "last_success": last_success}
    os.makedirs(out_dir, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)


def print_run_summary(results, kept):
    failed = [d for d in results if d["error"]]
    auth = [d for d in failed if d["auth_failed"]]
    other = [d for d in failed if not d["auth_failed"]]
    print(f"\nRun summary: {len(results)} host(s) listed, {len(results) - len(failed)} collected, "
          f"{len(auth)} authentication failure(s), {len(other)} other error(s).")
    if auth:
        print("Authentication failed (each host was tried once, then skipped):")
        for d in auth:
            print(f"  {d['host']}: {d['error']}")
    if other:
        print("Other errors (host skipped):")
        for d in other:
            print(f"  {d['host']}: {d['error']}")
    if any(kept.values()):
        print(f"Kept from earlier runs, not refreshed this time: {kept['vips']} VIP(s), "
              f"{kept['self_ips']} self IP(s), {kept['pool_members']} node/pool member row(s). "
              f"They are replaced the next time their F5 logs in successfully.")


INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>F5 VIP Lookup</title>
<style>
  :root {
    --bg: #eaf0fb; --panel: #ffffff; --panel-2: #eef2fb; --line: #d3d9e6; --line-2: #b8c1d4;
    --text: #14161b; --muted: #3a3f4b; --faint: #565c6a;
    --accent: #0b57d0; --accent-hi: #0842a0; --accent-lo: #7aa7ee;
    --accent-tint: rgba(11,87,208,.13); --f5red: #e4002b;

    /* Solid fallback: used when backdrop blur is unsupported or the user asks for less transparency. */
    --surface: var(--panel); --surface-2: var(--panel-2); --edge: var(--line);
    --field: #fff; --field-edge: var(--line-2); --th-bg: #e4ebfa; --hover-bg: #e3ecfd;
    --blur: none;
    --shadow: 0 1px 2px rgba(31,38,60,.14), 0 6px 16px rgba(31,38,60,.10);
    --shadow-lift: 0 2px 4px rgba(31,38,60,.16), 0 10px 24px rgba(31,38,60,.16);
    --radius: 28px; --radius-sm: 16px;
    --ease: cubic-bezier(.2,.7,.2,1);
  }
  @supports ((-webkit-backdrop-filter: blur(1px)) or (backdrop-filter: blur(1px))) {
    :root {
      --surface: rgba(255,255,255,.62); --surface-2: rgba(255,255,255,.78);
      --edge: rgba(255,255,255,.85); --field: rgba(255,255,255,.75); --field-edge: rgba(60,72,110,.32);
      --th-bg: rgba(240,244,254,.92); --hover-bg: rgba(11,87,208,.10);
      --blur: blur(24px) saturate(180%);
      --shadow: inset 0 1px 0 rgba(255,255,255,.95), 0 1px 2px rgba(31,38,60,.08),
                0 8px 24px rgba(31,38,60,.10), 0 24px 56px rgba(31,38,60,.12);
      --shadow-lift: inset 0 1px 0 rgba(255,255,255,1), 0 2px 4px rgba(31,38,60,.10),
                     0 14px 32px rgba(31,38,60,.16), 0 32px 64px rgba(31,38,60,.16);
    }
  }
  @media (prefers-reduced-transparency: reduce), (prefers-contrast: more) {
    :root {
      --surface: var(--panel); --surface-2: var(--panel-2); --edge: var(--line);
      --field: #fff; --field-edge: var(--line-2); --th-bg: #e4ebfa; --hover-bg: #e3ecfd;
      --blur: none;
      --shadow: 0 1px 2px rgba(31,38,60,.14), 0 6px 16px rgba(31,38,60,.10);
      --shadow-lift: 0 2px 4px rgba(31,38,60,.16), 0 10px 24px rgba(31,38,60,.16);
    }
  }
  * { box-sizing: border-box; }
  html { min-height: 100%; background: var(--bg); }
  body {
    margin: 0; min-height: 100vh; color: var(--text); font-weight: 500;
    font-family: "Google Sans Text", "Google Sans", Roboto, "Segoe UI", "Helvetica Neue", Arial, sans-serif; font-size: 14px;
    background:
      radial-gradient(900px 650px at 5% -5%, rgba(66,133,244,.55), transparent 62%),
      radial-gradient(800px 650px at 100% 0%, rgba(171,71,188,.34), transparent 62%),
      radial-gradient(900px 700px at 85% 105%, rgba(251,188,4,.36), transparent 62%),
      radial-gradient(800px 650px at -5% 100%, rgba(52,168,83,.34), transparent 62%),
      var(--bg);
    background-attachment: fixed;
  }
  header {
    position: sticky; top: 12px; z-index: 5;
    display: flex; align-items: center; gap: 14px; height: 68px; padding: 0 26px;
    margin: 12px 24px 0;
    background: var(--surface); border: 1px solid var(--edge); border-radius: var(--radius);
    -webkit-backdrop-filter: var(--blur); backdrop-filter: var(--blur); box-shadow: var(--shadow);
  }
  .logo {
    width: 42px; height: 42px; border-radius: 50%; flex: none;
    display: grid; place-items: center; line-height: 0;
    box-shadow: 0 4px 12px rgba(228,0,43,.40);
    transition: transform .25s var(--ease);
  }
  .logo:hover { transform: rotate(-8deg) scale(1.06); }
  .brand { display: flex; align-items: baseline; gap: 12px; }
  h1 { margin: 0; font-size: 20px; font-weight: 700; color: var(--text); letter-spacing: 0; white-space: nowrap; }
  .sub { font-size: 13px; font-weight: 600; color: var(--muted); padding-left: 12px; border-left: 1px solid var(--field-edge); }
  .status { margin-left: auto; font-size: 13px; font-weight: 600; color: var(--muted); text-align: right; line-height: 1.4; }
  @media (max-width: 900px) { .sub { display: none; } header { padding: 0 16px; margin: 8px 12px 0; } }
  main { padding: 24px 24px 40px; max-width: 1600px; margin: 0 auto; }

  .stats {
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 16px; margin-bottom: 20px;
  }
  .stat {
    padding: 16px 22px; background: var(--surface); border: 1px solid var(--edge);
    border-radius: var(--radius); box-shadow: var(--shadow);
    -webkit-backdrop-filter: var(--blur); backdrop-filter: var(--blur);
    transition: transform .25s var(--ease), box-shadow .25s var(--ease);
  }
  .stat:hover { transform: translateY(-2px); box-shadow: var(--shadow-lift); }
  .stat .label { font-size: 12px; font-weight: 700; color: var(--muted); text-transform: uppercase; letter-spacing: .8px; }
  .stat .value { margin-top: 4px; font-size: 28px; font-weight: 700; color: var(--accent); }
  .stat .value.small { font-size: 15px; font-weight: 700; color: var(--text); padding-top: 10px; }
  @media (max-width: 900px) { .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 640px) { .stats { grid-template-columns: 1fr; } }

  .panel {
    background: var(--surface); border: 1px solid var(--edge); border-radius: var(--radius);
    box-shadow: var(--shadow); -webkit-backdrop-filter: var(--blur); backdrop-filter: var(--blur);
  }
  .tabs { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
  .tab {
    background: var(--surface); color: var(--text); border: 1px solid var(--edge);
    border-radius: 999px; padding: 10px 20px; font: inherit; font-size: 14px; font-weight: 700; cursor: pointer;
    -webkit-backdrop-filter: var(--blur); backdrop-filter: var(--blur);
    transition: transform .18s var(--ease), box-shadow .18s var(--ease), background-color .18s, color .18s, border-color .18s;
  }
  .tab:hover { color: var(--text); background: var(--surface-2); transform: translateY(-1px); box-shadow: var(--shadow); }
  .tab:active { transform: translateY(0) scale(.97); box-shadow: none; }
  .tab.active { background: var(--accent); color: #fff; border-color: var(--accent);
                box-shadow: 0 1px 2px rgba(11,87,208,.35), 0 8px 20px rgba(11,87,208,.30); }
  .tab-n { display: inline-block; min-width: 24px; margin-left: 6px; padding: 0 8px; border-radius: 999px;
           background: rgba(20,22,27,.12); color: var(--text); font-size: 12px; font-weight: 700; text-align: center; }
  .tab.active .tab-n { background: #fff; color: var(--accent-hi); }
  .kind { font-size: 13px; font-weight: 600; color: var(--muted); }
  .kind.float { color: var(--accent-hi); font-weight: 700; }
  .controls { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; padding: 14px 18px; margin-bottom: 16px; }
  .search { position: relative; flex: 1 1 320px; max-width: 460px; }
  .search svg { position: absolute; left: 14px; top: 50%; transform: translateY(-50%); width: 15px; height: 15px; stroke: var(--muted); }
  input[type=text], select {
    background: var(--field); color: var(--text); border: 1px solid var(--field-edge); border-radius: var(--radius-sm);
    font: inherit; font-size: 14px; font-weight: 600; outline: none;
    transition: border-color .18s, box-shadow .18s, background-color .18s;
  }
  input[type=text] { width: 100%; padding: 10px 14px 10px 38px; }
  input[type=text]::placeholder { color: var(--faint); }
  select { padding: 9px 12px; min-width: 180px; cursor: pointer; }
  select option { background: var(--panel); color: var(--text); }
  input[type=text]:hover, select:hover { border-color: var(--accent); }
  input[type=text]:focus, select:focus { border-color: var(--accent); box-shadow: 0 0 0 4px rgba(11,87,208,.22); }
  button:focus-visible, select:focus-visible, input:focus-visible {
    outline: 2px solid var(--accent); outline-offset: 2px;
  }
  button.action {
    background: var(--surface-2); color: var(--text); border: 1px solid var(--field-edge);
    border-radius: var(--radius-sm); padding: 9px 16px; cursor: pointer; font: inherit; font-size: 13px; font-weight: 700;
    box-shadow: var(--shadow);
    transition: transform .18s var(--ease), box-shadow .18s var(--ease), border-color .18s, background-color .18s;
  }
  button.action:hover:not(:disabled) { transform: translateY(-1px);   border-color: var(--accent); box-shadow: var(--shadow-lift); }
  button.action:active:not(:disabled) { transform: translateY(0) scale(.97); box-shadow: none; }
    button.action[aria-pressed=true] { border-color: var(--accent); background: var(--accent-tint); color: var(--accent-hi); }
    button.action:disabled { opacity: .55; cursor: default; box-shadow: none; }
    .count { margin-left: auto; font-size: 13px; font-weight: 600; color: var(--muted); }
    .count b { color: var(--text); font-weight: 700; }
  .pagination { display: flex; align-items: center; gap: 10px; margin-left: auto;
                  padding: 4px 0; color: var(--muted); font-size: 13px; font-weight: 600; }
  .details-column { display: none; }
  main.show-details .details-column { display: table-cell; }

  .table-wrap { overflow: auto; max-height: max(240px, calc(100vh - 320px)); }
  table { border-collapse: collapse; width: 100%; }
  th, td { padding: 12px 16px; text-align: left; white-space: nowrap; border-bottom: 1px solid rgba(60,72,110,.16); }
  td { font-weight: 600; }
  th {
    position: sticky; top: 0; z-index: 1; background: var(--th-bg); color: var(--text);
    font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: .8px;
    border-bottom: 2px solid var(--accent-lo);
  }
  tbody tr:last-child td { border-bottom: 0; }
  tbody td { transition: background-color .15s; }
  tbody tr:hover td { background: var(--hover-bg); }
  td.ip { font-family: Consolas, "Cascadia Mono", monospace; font-size: 13px; font-weight: 700; }
  td.mgmt { color: var(--accent-hi); }
  td.muted { color: var(--muted); }
  td.empty { text-align: center; color: var(--muted); padding: 36px; }
  .badge {
    display: inline-block; padding: 2px 12px; border-radius: 999px; font-size: 12px; font-weight: 700;
    color: var(--accent-hi); border: 1px solid var(--accent-lo); background: var(--accent-tint);
  }
  mark { background: #fde293; color: #14161b; padding: 0 2px; border-radius: 4px; }
  .state { font-size: 13px; font-weight: 700; text-transform: capitalize; }
  .state::before { content: ""; display: inline-block; width: 8px; height: 8px; border-radius: 50%;
                   margin-right: 7px; vertical-align: 1px; }
  .state.on { color: #0d652d; }
  .state.on::before { background: #1e8e3e; box-shadow: 0 0 0 3px rgba(30,142,62,.22); }
  .state.off { color: var(--muted); }
  .state.off::before { background: #80868b; }
  .none { color: var(--faint); font-style: italic; }
  .ha { margin-left: 8px; padding: 1px 9px; border: 1px solid var(--field-edge); border-radius: 999px;
        font-size: 10px; font-weight: 700; letter-spacing: .6px; text-transform: uppercase; vertical-align: 1px; }
  .ha.active { color: #0d652d; border-color: #5bb974; background: rgba(30,142,62,.12); }
  .ha.standby { color: var(--muted); }
  .via { margin-top: 2px; font-size: 12px; font-weight: 600; color: var(--accent-hi); max-width: 360px;
         overflow: hidden; text-overflow: ellipsis; }
  .err { color: #8c1d18; background: rgba(217,48,37,.12); border: 1px solid rgba(217,48,37,.45);
         border-radius: var(--radius); padding: 14px 20px; margin-bottom: 16px; font-size: 14px; font-weight: 600;
         box-shadow: var(--shadow); -webkit-backdrop-filter: var(--blur); backdrop-filter: var(--blur); }
  .err b { color: #5f1410; font-weight: 700; }
  .err button.action { margin-left: 10px; padding: 3px 14px; font-size: 12px; }
  .err table { width: auto; margin-top: 10px; }
  .err th { position: static; background: transparent; color: #5f1410; border-bottom-color: rgba(217,48,37,.45); }
  .err td { border-bottom-color: rgba(217,48,37,.25); white-space: normal; }
  .err td.reason { color: #6e1a15; max-width: 640px; word-break: break-word; }
  #run-note { margin-right: 14px; }
  #run-note.bad { color: #a3261d; font-weight: 700; }
  ::-webkit-scrollbar { width: 10px; height: 10px; }
  ::-webkit-scrollbar-track { background: transparent; }
  ::-webkit-scrollbar-thumb { background: rgba(60,72,110,.38); border-radius: 999px; }
  ::-webkit-scrollbar-thumb:hover { background: rgba(60,72,110,.58); }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { transition: none !important; animation: none !important; }
    .stat:hover, .tab:hover, button.action:hover:not(:disabled), .logo:hover { transform: none; }
  }
</style>
</head>
<body>
<header>
  <div class="logo" role="img" aria-label="F5">
    <svg viewBox="0 0 48 48" width="42" height="42" aria-hidden="true">
      <defs>
        <linearGradient id="f5g" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stop-color="#ff3b5c"/><stop offset="1" stop-color="#c8001f"/>
        </linearGradient>
      </defs>
      <circle cx="24" cy="24" r="22.5" fill="url(#f5g)"/>
      <circle cx="24" cy="24" r="20" fill="none" stroke="rgba(255,255,255,.35)" stroke-width="1"/>
      <text x="24" y="31.5" text-anchor="middle" fill="#fff" font-family="'Segoe UI',Arial,sans-serif"
            font-size="22" font-weight="800" letter-spacing="-1">F5</text>
    </svg>
  </div>
  <div class="brand">
    <h1>VIP Lookup</h1>
    <span class="sub">BIG-IP Virtual Server &amp; Self IP Inventory</span>
  </div>
  <div class="status"><span id="run-note"></span><span id="meta">Loading...</span></div>
</header>
<main>
  <div class="err" id="run-banner" role="alert" hidden>
    <div>
      <b id="run-summary"></b>
      <span id="run-kept"></span>
      <button class="action" id="run-toggle" type="button" aria-expanded="false">Show details</button>
    </div>
    <table id="run-table" hidden>
      <thead><tr><th>Host</th><th>Problem</th><th>Detail</th><th>Last collected OK</th></tr></thead>
      <tbody id="run-details"></tbody>
    </table>
  </div>
  <section class="stats">
    <div class="stat"><div class="label">F5 Devices</div><div class="value" id="s-dev">-</div></div>
    <div class="stat"><div class="label">Virtual Servers</div><div class="value" id="s-vip">-</div></div>
    <div class="stat"><div class="label">Self IPs</div><div class="value" id="s-self">-</div></div>
    <div class="stat"><div class="label">Last Updated</div><div class="value small" id="s-upd">-</div></div>
  </section>
  <div class="panel controls">
    <div class="search">
      <svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
      <input type="text" id="q" aria-label="Search inventory" placeholder="Search IP or name (VIP, node, pool member)" autofocus>
    </div>
    <select id="scope" aria-label="Search field">
      <option value="default">IP or name (VIP, node, member)</option>
      <option value="member">Node or pool member only</option>
      <option value="device">Device, management IP or HA peer</option>
      <option value="pool">Pool name</option>
    </select>
    <select id="partition" aria-label="Filter by partition"><option value="">All partitions</option></select>
    <button class="action" id="clear" type="button">Clear filters</button>
    <button class="action" id="details" type="button" aria-pressed="false">Show details</button>
    <button class="action" id="peer-os" type="button" aria-pressed="false">Show HA peer OS</button>
    <span class="count" id="count" aria-live="polite"></span>
  </div>
  <div id="errors"></div>
  <nav class="tabs">
    <button class="tab active" data-tab="vips">Virtual Servers <span class="tab-n" id="n-vips">0</span></button>
    <button class="tab" data-tab="self">Self IPs <span class="tab-n" id="n-self">0</span></button>
    <button class="tab" data-tab="members">Nodes &amp; Pool Members <span class="tab-n" id="n-members">0</span></button>
    <button class="tab" data-tab="devices">F5 Devices &amp; OS <span class="tab-n" id="n-devices">0</span></button>
    <div class="pagination" aria-label="Result pages">
      <button class="action" id="previous" type="button">Previous</button>
      <span id="page-info" aria-live="polite"></span>
      <button class="action" id="next" type="button">Next</button>
    </div>
  </nav>
  <div class="panel table-wrap" id="pane-vips">
    <table>
      <thead>
        <tr><th>F5 Mgmt IP</th><th>Device</th><th>Partition</th><th>VIP Name</th>
            <th>VIP IP</th><th>Port</th><th>Status</th><th>Pool</th><th class="details-column">First seen</th><th class="details-column">Last changed</th></tr>
      </thead>
      <tbody id="rows"></tbody>
    </table>
  </div>
  <div class="panel table-wrap" id="pane-self" hidden>
    <table>
      <thead>
        <tr><th>F5 Mgmt IP</th><th>Device</th><th>Partition</th><th>Self IP Name</th>
            <th>Self IP</th><th class="details-column">Prefix</th><th>VLAN</th><th>Type</th><th class="details-column">Traffic Group</th><th class="details-column">First seen</th></tr>
      </thead>
      <tbody id="self-rows"></tbody>
    </table>
  </div>
  <div class="panel table-wrap" id="pane-members" hidden>
    <table>
      <thead>
        <tr><th>F5 Mgmt IP</th><th>Device</th><th>Partition</th><th>Node / Member</th>
            <th>Address</th><th>Port</th><th>Status</th><th>Pool</th><th>Used by VIPs</th><th class="details-column">First seen</th></tr>
      </thead>
      <tbody id="member-rows"></tbody>
    </table>
  </div>
  <div class="panel table-wrap" id="pane-devices" hidden>
    <table>
      <thead>
        <tr><th>F5 Mgmt IP</th><th>Device</th><th>Role</th><th>Running OS</th><th>HA Peer</th>
            <th class="details-column">OS source</th><th class="details-column">First seen</th></tr>
      </thead>
      <tbody id="device-rows"></tbody>
    </table>
  </div>
</main>
<script>
let vips = [], selfIps = [], poolMembers = [], devices = [], activeTab = "vips", page = 0, showPeerOs = false;
const poolUsers = new Map();
const pageSize = 50;
const el = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

function highlight(value, q) {
  const text = String(value ?? "");
  const s = esc(text);
  if (!q) return s;
  const i = text.toLowerCase().indexOf(q);
  if (i < 0) return s;
  return esc(text.slice(0, i)) + "<mark>" + esc(text.slice(i, i + q.length)) + "</mark>" +
         esc(text.slice(i + q.length));
}

function poolCell(v, q) {
  const src = v.pool_source || "default pool";
  const pool = v.pool ? highlight(v.pool, q) : '<span class="none">(no pool found)</span>';
  if (src === "default pool") return pool;
  return `${pool}<div class="via" title="${esc(src)}">via ${esc(src)}</div>`;
}

const deviceCells = (r, q) => {
  const state = r.ha_state;
  const badge = state === "active" ? '<span class="ha active">Active</span>'
    : state && !["standalone", "unknown"].includes(state)
      ? `<span class="ha standby">${esc(state.replace(/-/g, " "))}</span>` : "";
  const lines = [`OS: ${esc(r.os_version || "Unavailable")}`];
  if (showPeerOs && r.ha_peer) {
    const peers = r.ha_peer_os || [];
    if (!peers.length) lines.push(`HA peer (${esc(r.ha_peer)}) OS: Unavailable`);
    for (const peer of peers) {
      const role = peer.state && peer.state !== "unknown" ? ` (${esc(peer.state)})` : "";
      const source = peer.peer_reported ? " (peer-reported)" : "";
      lines.push(`HA peer ${esc(peer.hostname)}${role} OS: ${esc(peer.os_version || "Unavailable")}${source}`);
    }
  }
  if (r.ha_note) lines.push(esc(r.ha_note));
  if (q && r.ha_peer && String(r.ha_peer).toLowerCase().includes(q)) lines.push("HA peer: " + highlight(r.ha_peer, q));
  if (q && String(r.device ?? "").toLowerCase().includes(q) &&
      !String(r.hostname || r.device).toLowerCase().includes(q) &&
      !String(r.mgmt_ip ?? "").toLowerCase().includes(q)) lines.push(highlight(r.device, q));
  const tip = [`Queried as ${r.device}`, r.ha_peer ? `HA pair with ${r.ha_peer}` : ""].filter(Boolean).join(" - ");
  return `
      <td class="mgmt ip">${highlight(r.mgmt_ip, q)}</td>
      <td class="host" title="${esc(tip)}">${highlight(r.hostname || r.device, q)}${badge}${
        lines.map(l => `<div class="via">${l}</div>`).join("")}</td>
      <td><span class="badge">${esc(r.partition)}</span></td>`;
};

function filtered(list, fields, q, part) {
  return list.filter(r => (!part || r.partition === part) &&
                          (!q || fields.some(f => String(r[f] ?? "").toLowerCase().includes(q))));
}

const TABS = ["vips", "self", "members", "devices"];

function showTab(tab) {
  activeTab = tab;
  page = 0;
  document.querySelectorAll(".tab").forEach(b => b.classList.toggle("active", b.dataset.tab === tab));
  TABS.forEach(t => { el("pane-" + t).hidden = t !== tab; });
  render();
}

// The member name already shows the node (for example "web02:80"); only show the node path when it adds something.
function extraNode(m) {
  const base = m.port ? String(m.member).replace(/[:.][0-9]+$/, "") : String(m.member);
  return m.node && m.node.split("/").pop() !== base;
}

function usedByCell(m) {
  const names = poolUsers.get((m.cluster || m.device) + "|" + m.pool) || [];
  if (!names.length) return '<span class="none">-</span>';
  const shown = names.slice(0, 2).map(esc).join(", ");
  return `<span title="${esc(names.join(", "))}">${shown}${names.length > 2 ? ` +${names.length - 2} more` : ""}</span>`;
}

function render(fromSearch) {
  const q = el("q").value.trim().toLowerCase();
  const part = el("partition").value;
  const scope = el("scope").value;
  const deviceFields = ["device", "hostname", "mgmt_ip", "ha_peer"];
  const nodeFields = ["device", "hostname", "mgmt_ip", "ha_peer", "os_version"];
  const fields = {
    vips: {default: ["destination_ip", "vip_name"], member: null, device: deviceFields, pool: ["pool"]},
    self: {default: ["address"], member: null, device: deviceFields, pool: null},
    members: {default: ["address", "node", "member"], member: ["address", "node", "member"],
              device: deviceFields, pool: ["pool"]},
    devices: {default: nodeFields, member: null, device: nodeFields, pool: null},
  };
  const lists = {vips, self: selfIps, members: poolMembers, devices};
  const found = {};
  // Devices have no partition, so the partition filter doesn't apply to them.
  TABS.forEach(t => { found[t] = fields[t][scope] ? filtered(lists[t], fields[t][scope], q, t === "devices" ? "" : part) : []; });
  el("n-vips").textContent = found.vips.length;
  el("n-self").textContent = found.self.length;
  el("n-members").textContent = found.members.length;
  el("n-devices").textContent = found.devices.length;
  // While typing, jump to the first tab that has matches if the current one has none.
  if (fromSearch && q && !found[activeTab].length) {
    const next = TABS.find(t => found[t].length);
    if (next) return showTab(next);
  }
  const labels = {vips: "VIP(s)", self: "self IP(s)", members: "node/pool member row(s)", devices: "F5 node(s)"};
  el("count").innerHTML = `<b>${found[activeTab].length}</b> of ${lists[activeTab].length} ${labels[activeTab]}`;
  const matches = found[activeTab];
  const pages = Math.ceil(matches.length / pageSize);
  page = Math.min(page, Math.max(0, pages - 1));
  el("page-info").textContent = pages ? `Page ${page + 1} of ${pages}` : "No results";
  el("previous").disabled = page === 0;
  el("next").disabled = page + 1 >= pages;
  const slice = list => list.slice(page * pageSize, (page + 1) * pageSize);
  const vpage = activeTab === "vips" ? slice(found.vips) : [];
  const spage = activeTab === "self" ? slice(found.self) : [];
  const mpage = activeTab === "members" ? slice(found.members) : [];
  const dq = scope === "device" ? q : "";
  el("rows").innerHTML = vpage.map(v => `
    <tr>${deviceCells(v, dq)}
      <td>${highlight(v.vip_name, scope === "default" ? q : "")}</td>
      <td class="ip">${highlight(v.destination_ip, scope === "default" ? q : "")}</td>
      <td>${esc(v.port)}</td>
      <td><span class="state ${v.status === "disabled" ? "off" : "on"}">${esc(v.status || "unknown")}</span></td>
      <td class="muted">${poolCell(v, scope === "pool" ? q : "")}</td>
      <td class="muted details-column">${esc(v.first_seen)}</td>
      <td class="muted details-column">${esc(v.last_changed ?? "n/a")}</td>
    </tr>`).join("") || `<tr><td colspan="10" class="empty">No matching VIPs</td></tr>`;
  el("self-rows").innerHTML = spage.map(s => `
    <tr>${deviceCells(s, dq)}
      <td>${esc(s.name)}</td>
      <td class="ip">${highlight(s.address, scope === "default" ? q : "")}</td>
      <td class="ip details-column">${s.prefix ? "/" + esc(s.prefix) : ""}</td>
      <td>${esc(s.vlan)}</td>
      <td><span class="kind ${s.floating === "floating" ? "float" : ""}">${esc(s.floating)}</span></td>
      <td class="muted details-column">${esc(s.traffic_group)}</td>
      <td class="muted details-column">${esc(s.first_seen)}</td>
    </tr>`).join("") || `<tr><td colspan="10" class="empty">No matching self IPs</td></tr>`;
  const nq = scope === "default" || scope === "member" ? q : "";
  el("member-rows").innerHTML = mpage.map(m => `
    <tr>${deviceCells(m, dq)}
      <td>${highlight(m.member, nq)}${extraNode(m) ? `<div class="via">${highlight(m.node, nq)}</div>` : ""}</td>
      <td class="ip">${m.address ? highlight(m.address, nq) : '<span class="none">-</span>'}</td>
      <td>${esc(m.port)}</td>
      <td><span class="state ${m.status === "enabled" ? "on" : "off"}">${esc(m.status || "unknown")}</span></td>
      <td class="muted">${m.pool ? highlight(m.pool, scope === "pool" ? q : "") : '<span class="none">(not in any pool)</span>'}</td>
      <td class="muted">${m.pool ? usedByCell(m) : '<span class="none">-</span>'}</td>
      <td class="muted details-column">${esc(m.first_seen)}</td>
    </tr>`).join("") || `<tr><td colspan="10" class="empty">No matching nodes or pool members</td></tr>`;
  const dpage = activeTab === "devices" ? slice(found.devices) : [];
  const osq = scope === "default" || scope === "device" ? q : "";
  el("device-rows").innerHTML = dpage.map(d => {
    const state = d.ha_state;
    const badge = state === "active" ? '<span class="ha active">Active</span>'
      : state && !["standalone", "unknown"].includes(state)
        ? `<span class="ha standby">${esc(state.replace(/-/g, " "))}</span>`
        : `<span class="muted">${esc(state || "unknown")}</span>`;
    return `
    <tr>
      <td class="mgmt ip">${d.mgmt_ip ? highlight(d.mgmt_ip, osq) : '<span class="none">-</span>'}</td>
      <td class="host">${highlight(d.hostname || d.device, osq)}</td>
      <td>${badge}</td>
      <td>${d.os_version ? highlight(d.os_version, osq) : '<span class="none">Unavailable</span>'}</td>
      <td class="muted">${d.ha_peer ? highlight(d.ha_peer, osq) : '<span class="none">-</span>'}</td>
      <td class="muted details-column">${d.source === "peer-reported" ? "reported by HA peer" : "collected from this device"}</td>
      <td class="muted details-column">${esc(d.first_seen)}</td>
    </tr>`;
  }).join("") || `<tr><td colspan="10" class="empty">No matching F5 devices</td></tr>`;
}

fetch("/api/vips").then(r => r.json()).then(data => {
  if (data.error) { el("meta").textContent = data.error; return; }
  vips = data.vips || [];
  selfIps = data.self_ips || [];
  poolMembers = data.pool_members || [];
  devices = data.devices || [];
  for (const v of vips) {
    for (const p of String(v.pool || "").split(", ").filter(Boolean)) {
      const key = (v.cluster || v.device) + "|" + p;
      if (!poolUsers.has(key)) poolUsers.set(key, []);
      poolUsers.get(key).push(v.vip_name);
    }
  }
  const all = vips.concat(selfIps, poolMembers);
  const partitions = [...new Set(all.map(v => v.partition))].sort();
  el("s-dev").textContent = devices.length || new Set(all.map(v => v.device)).size;
  el("s-vip").textContent = vips.length;
  el("s-self").textContent = selfIps.length;
  el("s-upd").textContent = String(data.last_updated).replace("T", " ");
  el("meta").textContent = "Read-only view";
  el("partition").insertAdjacentHTML("beforeend",
    partitions.map(p => `<option value="${esc(p)}">${esc(p)}</option>`).join(""));
  render();
}).catch(() => { el("meta").textContent = "Could not load data. Run the collect command first."; });

// Notes from the last collection run: shown only as a quiet line unless some host failed.
fetch("/api/report").then(r => r.ok ? r.json() : null).then(rep => {
  if (!rep) return;
  const failures = rep.failures || [];
  el("run-note").textContent =
    `Last collection ${String(rep.run_at).replace("T", " ")}: ${rep.hosts_ok} of ${rep.hosts_total} hosts`;
  if (!failures.length) return;
  el("run-note").classList.add("bad");
  const auth = failures.filter(f => f.kind === "auth").length;
  el("run-summary").textContent =
    `${failures.length} of ${rep.hosts_total} hosts could not be collected` +
    (auth ? ` (${auth} authentication failure${auth > 1 ? "s" : ""})` : "") + ".";
  el("run-kept").textContent = "Each was tried once and skipped. Data last collected from them is kept until they log in successfully.";
  el("run-details").innerHTML = failures.map(f => `
    <tr><td class="ip">${esc(f.host)}</td>
        <td>${f.kind === "auth" ? "Authentication failed" : "Error"}</td>
        <td class="reason">${esc(f.reason)}</td>
        <td>${f.last_success ? esc(String(f.last_success).replace("T", " ")) : "not recorded"}</td></tr>`).join("");
  el("run-banner").hidden = false;
}).catch(() => {});

el("run-toggle").addEventListener("click", () => {
  const open = el("run-table").hidden;
  el("run-table").hidden = !open;
  el("run-toggle").textContent = open ? "Hide details" : "Show details";
  el("run-toggle").setAttribute("aria-expanded", String(open));
});

function filtersChanged() {
  page = 0;
  render(true);
}
el("q").addEventListener("input", filtersChanged);
el("scope").addEventListener("change", () => {
  const scope = el("scope").value;
  // Switch away from a tab the chosen search field can't search.
  if (scope === "member" && activeTab !== "members") showTab("members");
  else if (scope === "pool" && (activeTab === "self" || activeTab === "devices")) showTab("vips");
  filtersChanged();
});
el("partition").addEventListener("change", filtersChanged);
el("clear").addEventListener("click", () => {
  el("q").value = "";
  el("scope").value = "default";
  el("partition").value = "";
  filtersChanged();
  el("q").focus();
});
el("details").addEventListener("click", () => {
  const shown = document.querySelector("main").classList.toggle("show-details");
  el("details").textContent = shown ? "Hide details" : "Show details";
  el("details").setAttribute("aria-pressed", String(shown));
});
el("peer-os").addEventListener("click", () => {
  showPeerOs = !showPeerOs;
  el("peer-os").textContent = showPeerOs ? "Hide HA peer OS" : "Show HA peer OS";
  el("peer-os").setAttribute("aria-pressed", String(showPeerOs));
  render();
});
el("previous").addEventListener("click", () => { page--; render(); });
el("next").addEventListener("click", () => { page++; render(); });
document.querySelectorAll(".tab").forEach(b => b.addEventListener("click", () => showTab(b.dataset.tab)));
</script>
</body>
</html>
"""


class LookupHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, "text/html; charset=utf-8", INDEX_HTML.encode("utf-8"))
        elif self.path == "/api/vips":
            try:
                with open(self.server.data_path, "rb") as fh:
                    self._send(200, "application/json", fh.read())
            except FileNotFoundError:
                body = json.dumps({"error": f"{self.server.data_path} not found. Run collect first."})
                self._send(404, "application/json", body.encode("utf-8"))
        elif self.path == "/api/report":
            try:
                with open(self.server.report_path, "rb") as fh:
                    self._send(200, "application/json", fh.read())
            except FileNotFoundError:
                self._send(404, "application/json", b'{"error": "No run report yet."}')
        else:
            self._send(404, "text/plain; charset=utf-8", b"Not found")

    def _send(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def run_server(data_path, bind, port):
    server = ThreadingHTTPServer((bind, port), LookupHandler)
    server.data_path = data_path
    server.report_path = os.path.join(os.path.dirname(os.path.abspath(data_path)), REPORT_NAME)
    print(f"F5 VIP Lookup running at http://{bind}:{port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


def cmd_serve(args):
    run_server(args.data, args.bind, args.port)


def main():
    parser = argparse.ArgumentParser(description="Read-only F5 VIP inventory and lookup GUI.")
    sub = parser.add_subparsers(dest="command", required=True)

    c = sub.add_parser("collect", help="Read VIPs from all F5s (GET only).")
    c.add_argument("--hosts", required=True, help="Text file, one F5 management host/IP per line.")
    c.add_argument("--out-dir", default="output", help="Output folder (default: output).")
    c.add_argument("--workers", type=int, default=10, help="Parallel devices (default: 10).")
    c.add_argument("--timeout", type=int, default=30, help="HTTP timeout in seconds (default: 30).")
    c.add_argument("--verify-ssl", action="store_true", help="Verify device TLS certificates.")
    c.add_argument("--serve", action="store_true", help="Start the web GUI after collecting.")
    c.add_argument("--port", type=int, default=8080, help="GUI port when --serve is used (default: 8080).")
    c.set_defaults(func=cmd_collect)

    s = sub.add_parser("serve", help="Start the web GUI.")
    s.add_argument("--data", default=os.path.join("output", "f5_vips.json"), help="JSON from collect.")
    s.add_argument("--port", type=int, default=8080, help="Port (default: 8080).")
    s.add_argument("--bind", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    s.set_defaults(func=cmd_serve)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
