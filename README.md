# BIG-IP VIP Viewer

A read-only tool that inventories virtual servers (VIPs), self IPs, and pool members and nodes across many F5 BIG-IP devices and provides a local web page to search for an IP address or name and see which F5 owns it, whether it is a VIP, a self IP, or a node or pool member (with its pools). It recognizes HA pairs and shows each pair's VIPs, pools and nodes once, from the active node.

Files in this folder:

| File | Purpose |
|---|---|
| `f5_vips.py` | The script. Collects VIP data and runs the local search page. |
| `README.md` | This document. |
| `output\f5_vips.json` | Created by the script. The saved VIP inventory. Rewritten only when something changes. |
| `output\f5_run_report.json` | Created by the script. A short status of the latest run (which hosts were collected, which failed and why, and when each host last logged in successfully). Rewritten on every run. It contains no passwords and no VIP data. |

---

## 1. What the script does

1. **Reads a list of F5 devices** from a text file you provide (one hostname or IP per line).
2. **Logs in as `admin`** and asks for its password once, at the prompt. The account name is fixed in the script and can't be changed with a command-line option.
3. **Connects to each device over HTTPS** and reads:
   - the device's management IP (`/mgmt/tm/sys/management-ip`)
   - the device's configured hostname (`/mgmt/tm/sys/global-settings`)
   - all virtual servers (`/mgmt/tm/ltm/virtual`) in every partition, including `Common`
   - all self IPs (`/mgmt/tm/net/self`)
   - all pools with their members (`/mgmt/tm/ltm/pool?expandSubcollections=true`) and all nodes (`/mgmt/tm/ltm/node`), so a node or pool member can be found together with its pools, including nodes that are in no pool
   - the device's high-availability (HA) role: its failover state (`/mgmt/tm/cm/failover-status`), the devices known to it and their BIG-IP software versions and builds (`/mgmt/tm/cm/device`), and its device groups (`/mgmt/tm/cm/device-group`). This is how the script recognizes the two nodes of an HA pair. See section "How HA pairs are handled" below.
   - **only for VIPs that have no default pool:** the device's iRules (`/mgmt/tm/ltm/rule`), its LTM policies (`/mgmt/tm/ltm/policy`), and the policies attached to that VIP (`/mgmt/tm/ltm/virtual/<vip>/policies`). These identify pools that are selected by an iRule or policy instead of the VIP's Default Pool setting.
4. **Compares the results with the saved inventory** and rewrites `output\f5_vips.json` only if VIPs, self IPs, pool members or node OS versions were added, changed, or removed. Saved data is only replaced or removed by a successful login to the F5 it came from (see "How saved data is kept" below).
5. **Optionally starts a local web page** (`--serve`) where you can search for a VIP IP.

### Data collected for each F5 node (running OS)

The running BIG-IP software version of every F5 node is read from the devices themselves (`/mgmt/tm/cm/device`); nothing is looked up on the internet. It is stored in a separate `devices` list in the JSON file, so VIPs are never duplicated, and it is shown on the **F5 Devices & OS** tab of the page. There is one record for each node of an HA pair, active and standby, and one for each standalone device.

| Field | Meaning |
|---|---|
| `hostname`, `mgmt_ip`, `device` | The node's hostname and management IP. `device` is the address from the hosts file; it is empty for a node that is not in the hosts file. |
| `ha_state`, `ha_peer` | The node's failover state and the hostname of its partner |
| `os_version` | The running BIG-IP version and build |
| `source` | `collected` if the node was logged in to, or `peer-reported` if the version was reported by its HA partner because the node is not in the hosts file or could not be logged in to |

### Data collected for each VIP

| Field | Meaning |
|---|---|
| `device` | The F5 hostname or IP that was queried (as written in the hosts file). For an HA pair this is the node the VIP is shown from, normally the active node. |
| `hostname` | The hostname configured on the F5 itself. Falls back to `device` if it can't be read. |
| `mgmt_ip` | The management IP of that F5 |
| `ha_state` | `active`, `standby`, or another failover state for a node that belongs to an HA pair; `standalone` for a device that is not in a pair; `unknown` if the HA role could not be read |
| `ha_peer` | The hostname of the other node of the pair (empty if standalone) |
| `ha_note` | Set only when something needs attention, for example "no active node among the monitored devices" |
| `os_version` | The BIG-IP software version of the node shown, with its build if available |
| `ha_peer_os` | The HA peers' names, roles, and software versions. If a peer's version cannot be read directly, the version reported by the node shown is used when available and marked `peer_reported`. |
| `cluster`, `members` | Internal identifiers the script uses to recognize the same pair between runs. They don't need to be used. |
| `partition` | The F5 partition (folder) the VIP lives in |
| `vip_name` | The virtual server name |
| `destination_ip` | The VIP's IP address |
| `port` | The VIP's service port |
| `pool` | The VIP's default pool. If there is none, the pools named in its attached iRules or LTM policies (comma-separated). Empty if no pool could be found. |
| `pool_source` | Where `pool` came from: `default pool`, `iRule <name>`, `LTM policy <name>`, `iRule <name> (pool chosen at runtime)`, `iRule <name> (no pool command)`, or `none` |
| `status` | `enabled` or `disabled`, as configured on the VIP |
| `first_seen` | The date this script first found the VIP |
| `last_changed` | When the F5 last modified the virtual server (from the F5, if provided) |

### Data collected for each self IP

Self IPs are stored in the same JSON file, in a separate `self_ips` list. Each record also has the same device, OS, and HA fields as VIPs.

| Field | Meaning |
|---|---|
| `partition` | The F5 partition the self IP lives in |
| `name` | The self IP object name |
| `address` | The self IP address (route-domain suffix such as `%2` removed) |
| `prefix` | The netmask length, for example `24` |
| `vlan` | The VLAN the self IP is on |
| `floating` | `floating` (moves between HA units with its traffic group) or `non-floating` (belongs to this unit) |
| `traffic_group` | The traffic group, for example `/Common/traffic-group-1` or `/Common/traffic-group-local-only` |
| `first_seen` | The date this script first found the self IP |

Changes to these fields, and added or removed self IPs, count as changes and cause the file to be rewritten, the same as VIP changes. The F5 doesn't provide a last-modified time for self IPs.

### Data collected for each node and pool member

Nodes and pool members are stored in the same JSON file, in a separate `pool_members` list. Each record has `device`, `hostname`, `mgmt_ip` and the HA fields as for VIPs. There is one record for each pool member (a node used in two pools has two records), plus one record for each node that is in no pool.

| Field | Meaning |
|---|---|
| `partition` | The partition of the pool (or of the node, if it is in no pool) |
| `pool` | The full path of the pool, for example `/Prod/web_pool`. Empty for a node that is in no pool. |
| `member` | The pool member name, for example `10.1.1.5:80` or `web02:80`. For a node in no pool, the node name. |
| `node` | The full path of the node, for example `/Prod/web02` |
| `address` | The node's IP address (route-domain suffix such as `%2` removed). Empty for a node defined by an FQDN. |
| `port` | The member's port. Empty for a node in no pool. |
| `status` | `enabled`, `disabled`, or `forced offline`, as set by an administrator on the member or its node |
| `first_seen` | The date this script first found the record |

`status` shows only what an administrator configured. It is **not** the live health (up or down) from the health monitors. Live health changes every few minutes, and saving it would rewrite the file on almost every run. The page's "Used by VIPs" column is worked out when the page loads, by matching each pool with the VIPs that use it on the same F5 (or pair). It isn't stored. Only pools named exactly (for example `/Prod/web_pool`) are matched; pools picked by an iRule or policy are matched if the iRule or policy names them with their full path.

### How HA pairs are handled

Your hosts file can contain both nodes of an HA pair, only one of them, or standalone devices. Both nodes of a pair hold the same virtual servers, pools and nodes, so listing both would show every one of them twice. The script avoids this:

1. **It recognizes a pair.** Each device reports the members of its `sync-failover` device group. The script builds a pair ID from the members' chassis IDs. Both nodes work out the same ID, so the script doesn't depend on the order of the hosts file, on management IPs, or on host names.
2. **It checks which node is active.** The failover state comes from the F5 itself (`cm/failover-status`).
3. **It shows the pair's VIPs once, from the active node.** The page marks that node **Active** and shows its peer's name. The standby node's copy of the same VIPs is not shown.
4. **If the active node can't be used** (it isn't in your hosts file, or it is unreachable), the script shows the pair's VIPs from the standby node instead and marks the row with the note "no active node among the monitored devices". The VIPs are not lost, and the page switches back to the active node as soon as it is monitored again.
5. **Nothing is hidden by mistake.** If a device's HA role can't be read, it is treated as standalone and all its VIPs are shown. If a standby node has a VIP that its active peer doesn't (for example in a partition that is not synchronized), that VIP is shown too, with the note "not on the active peer (partition not synced?)".

**Self IPs are treated differently.** The nodes of a pair have their own non-floating self IPs, and the F5 does not synchronize them. If the standby's were hidden, searching for one of them would find nothing. So:

- **Floating self IPs** are shared by the pair and shown once, from the active node.
- **Non-floating self IPs** are shown for every node, each labeled with its node and role (Active or Standby).

**Failover.** Entries are tracked per pair, not per node. When the pair fails over, the same VIPs move to the other node: their owner, hostname, management IP, and Active/Standby marker change, and the file is rewritten once. They are not reported as removed and added again, and `first_seen` is kept.

**Limits to be aware of:**

- The role is for the whole device. If a pair runs active/active (traffic groups active on different nodes), the script still shows each VIP once, from the node that is active, or the first one in the hosts file if both are active. The VIP is configured on both nodes, so the VIP list is complete, but the page does not say which node is active for each traffic group.
- It relies on the F5 reporting its device group correctly. Devices that were built from a copy of another device and still have the same name and chassis ID can't be told apart. Give each device its own identity first.
- Failover state is a snapshot from the time of the run. A failover just after the 2:00 AM collection shows the old active node until the next run.

### How pools selected by iRules and LTM policies are found

Many VIPs have no Default Pool and send traffic to a pool through an iRule or an LTM policy. For those VIPs the script:

- **iRules:** reads the text of each iRule attached to the VIP and picks out pool names used by the `pool <name>`, `[active_members <name>]`, and `[members <name>]` commands. Comment lines and `set pool ...` variable assignments are ignored. If the pool name comes from a variable or a data-group lookup (for example `pool $p`), the pool can't be known without live traffic, so the source is shown as "pool chosen at runtime".
- **LTM policies:** reads the policies attached to the VIP and lists the pools used by their "forward traffic to pool" actions.

This is a best-effort reading of configuration, not a trace of live traffic. An iRule can list several pools when it chooses between them by URL, host, or health. In that case every pool it names is listed. Pool names written in an iRule without a partition prefix (for example `web_pool` instead of `/Prod/web_pool`) are shown exactly as written.

The iRule text is read into memory only to find pool names. It is not saved to the JSON file or anywhere else.

### What the script does **not** collect

- Pool member **health** (see above) or pool settings such as the load-balancing method and monitors
- Certificates, profiles, or the content of iRules and policies (only pool names are kept from them)
- Passwords or credentials of any kind
- Traffic, logs, or statistics

---

## 2. What the script changes

**Nothing on any F5.** The script sends only HTTP `GET` requests to the devices. It never sends `POST`, `PUT`, `PATCH`, or `DELETE`, and it never runs shell commands on the devices.

The only thing it writes is `output\f5_vips.json` on the local computer, and only when the inventory has changed.

---

## 3. Security design

### Credentials

| Behavior | Detail |
|---|---|
| Account | Always `admin`. There is no option to log in as another account. `admin` has full administrator rights. See the "Over-privileged account" risk below. |
| Entry | Typed at a prompt in PowerShell. The password is hidden as you type. |
| Storage | Held in memory only while the collection runs. |
| Not stored in | Files, environment variables, command-line arguments, or logs. |
| After collection | The script drops its reference to the password. |
| Transport | Sent only to the F5 devices, using HTTP Basic authentication over HTTPS. |


### Network

- Connections go out from the computer running the script to each F5 management address on HTTPS (TCP 443 by default).
- Up to 10 devices are queried at once (`--workers`). Each device receives nine read-only `GET` requests per run: management IP, hostname, failover status, device list, device groups, virtual servers, self IPs, pools (with members), and nodes. Devices with VIPs that lack a default pool get two more (iRules and policies, once per device) plus one per such VIP (its attached policies).
- **Each host gets one login attempt.** The first request to a device is its login. If the device answers 401 (wrong credentials) or 403 (account not allowed to use the REST API), the script stops talking to that device, does not retry, and moves on to the next one. A 401 on any later request also stops that device at once. A connection error or timeout is not retried either. A host that appears more than once in the hosts file is only tried once.
- The nodes of an HA pair are separate devices, and each is a separate login. A wrong password therefore produces one failed login on every device in the list, not one in total. See the "Account lockout" risk below.
- The local search page listens only on `127.0.0.1` (this computer). It is not reachable from the network.
- The page is self-contained. It loads no fonts, scripts, or images from the internet.

### Output

- `output\f5_vips.json` contains your VIP, pool, pool member, node, and self IP names and addresses. Self IPs also reveal internal subnets and VLAN names, and nodes reveal back-end server addresses. Treat it as internal configuration data.
- The file is not encrypted. Its protection depends on the Windows folder permissions on the computer where it is stored.
- `output\f5_run_report.json` lists host names or IPs that failed and the error returned by the device. It does not contain passwords. Apply the same folder permissions as for the inventory.

### Protecting the script from edits

Removing the `--user` option only helps if users can't edit the script. An administrator can lock the folder so that ordinary users can run the script but not change it, while still being able to write the `output` folder. Run in an elevated PowerShell from the folder that contains `BIG-IP-Viewer`, replacing `<DOMAIN\group>` with the group allowed to run collections:

```powershell
icacls "BIG-IP-Viewer" /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "<DOMAIN\group>:(OI)(CI)RX"
New-Item -ItemType Directory -Force "BIG-IP-Viewer\output" | Out-Null
icacls "BIG-IP-Viewer\output" /grant "<DOMAIN\group>:(OI)(CI)M"
```

Check the result with `icacls "BIG-IP-Viewer\f5_vips.py"`. The group should show `(RX)` only.

---

## 4. Risks in an enterprise environment

| Risk | Why it matters | Mitigation |
|---|---|---|
| **Account lockout** | Each host is tried once, but every host in the list is a separate login. If the password is wrong, every device receives one failed login. For local accounts the F5 counts failures per device, but if the F5s use a central directory (LDAP, Active Directory, TACACS+, RADIUS), the same account can fail 100 times in a few seconds and be locked out for everyone. Failed logins may also trigger security alerts. | Confirm the password before a full run, for example by logging in to one F5 manually. For a first run, put a single host in the hosts file. |
| **Over-privileged account (current configuration)** | The script logs in as `admin`, which has full administrator rights on every F5. The script itself sends only `GET` requests, but the account could change or delete any configuration. If the password is exposed, for example by an impersonated F5 while TLS verification is off, an attacker gains full control of all devices that share it. Use of `admin` is also harder to separate from interactive admin activity in F5 audit logs. | Recommended: create a dedicated account with the built-in **Auditor** role (view-only), set `DEFAULT_USER` in `f5_vips.py` to that account, and run with `--verify-ssl`. Until then, limit who runs the script and enable `--verify-ssl`. |
| **Script edited to use another account** | The fixed `admin` name stops casual use of other accounts, but anyone who can edit `f5_vips.py` could change it. It also doesn't stop someone from typing another account's password if they know it. | Make the `BIG-IP-Viewer` folder read-only for everyone except administrators (see below). Keep the `admin` password known only to approved staff. |
| **TLS certificate checks are off by default** | Without verification, someone on the network path could impersonate an F5 and capture the login. | Run with `--verify-ssl` and import your internal CA certificate. This is the most important item to change before production use. |
| **Credentials used interactively only** | The script cannot run unattended, so it can't yet support a 2:00 AM scheduled job. | Planned as a later change with a dedicated service identity and secure credential storage. |
| **Sensitive inventory on disk** | The JSON reveals network topology and application names. | Restrict the `output` folder to the service account and administrators. Do not store it in shared or source-controlled locations. |
| **Local web page has no login** | Anyone who can use this computer's browser can view the data. | Keep the default `127.0.0.1` binding. If it must be shared, put it behind an authenticated HTTPS reverse proxy. |
| **Data may be stale** | The file is only rewritten when something changes. If collection stops running, the page shows old data. | The page shows the `last_updated` time. Check it before relying on results. |
| **`first_seen` is not the creation date** | The F5 REST API does not expose when a VIP was created. `first_seen` is when this script first saw it. | Do not use it as an audit creation date. |
| **`last_changed` needs verification** | It comes from the F5 `lastUpdateMicros` field, which was not verified on a live device during development. | Check a few values against the F5 GUI on the first run. |
| **Removed VIPs are counted as changes** | A VIP that an F5 no longer reports, after it logged in successfully, is recorded as removed and the file is rewritten. | Expected behavior. Review the change summary after each run. |
| **Data kept from failed or unlisted hosts can be out of date** | If an F5 can't be logged in to, or is taken out of the hosts file, its last collected VIPs, self IPs, nodes and pool members stay in the inventory exactly as they were, even if the F5 has changed since. They aren't marked as old on the rows. A VIP deleted on a host that never logs in again, or a decommissioned F5, stays in the file. | The red notice on the page lists each failed host and when it last logged in successfully. Fix failing logins. To drop a decommissioned F5, delete its records from `output\f5_vips.json` (see "How saved data is kept"). |
| **Unreachable devices** | A device that fails is skipped and not treated as having removed its VIPs. Its last known VIPs and self IPs are kept until it logs in again. | Check the Run summary for failed hosts and fix them. |
| **HA pair detection** | If the script mistakes two unrelated devices for a pair, one device's VIPs would be hidden. If it fails to recognize a pair, the VIPs would be shown twice. | A pair is recognized only when both nodes report the same `sync-failover` device group. If the role can't be read, nothing is hidden. The console prints each device's role and how many duplicate VIPs were not shown. Compare that with the F5 once. |
| **Standby data shown when no active node is monitored** | The page shows the standby's copy of the pair's VIPs, which is identical to the active node's, but the "Active" marker is missing. | The row carries a note. Add the active node to the hosts file, or accept the note. |
| **iRule pool detection is best effort** | Pools picked from variables or data groups can't be read from configuration. Unusual iRule syntax could be missed, or text that looks like a pool command could be misread. | The `pool_source` column shows how each pool was found. Check VIPs marked "pool chosen at runtime" or "no pool command" in the F5 GUI. |
| **iRule text passes through memory** | iRules can contain sensitive values. The script must read them to find pool names. | Only pool names are kept. The text is never written to disk or logged. |

---

## 5. Requirements

- Windows with PowerShell
- Python 3.8 or newer
- The `requests` package: `pip install requests`
- An F5 account with read access to LTM (the built-in **Auditor** role is sufficient)
- Network access from this computer to each F5 management interface on HTTPS

---

## 6. How to use it

Run all commands from PowerShell in the `BIG-IP-Viewer` folder.

### Step 1: Create the hosts file

Create `f5_hosts.txt` in this folder with one F5 management hostname or IP per line. Lines starting with `#` are ignored:

```
# Site A
f5-site-a-01.example.com
10.20.30.40
```

### Step 2: Collect the VIPs

```powershell
python f5_vips.py collect --hosts f5_hosts.txt
```

The script logs in as `admin` and prompts only for its password:

```
Password for admin:     (typed characters are hidden)
```

The account name is fixed and can't be changed with a command-line option.

The console shows a line per device and a summary:

```
f5-site-a-01.example.com [bigip-site-a-01] (10.20.30.40): 12 virtual server(s) on device, 12 collected (2 disabled, 4 pooled via iRule/policy, 1 with no pool found), 4 self IP(s), 31 node/pool member row(s). Partitions: Common=3, Prod=9
    HA: active node of a pair with bigip-site-a-02; shows the pair's VIPs
f5-site-a-02.example.com [bigip-site-a-02] (10.20.30.41): 12 virtual server(s) on device, 12 collected (2 disabled, 4 pooled via iRule/policy, 1 with no pool found), 3 self IP(s), 31 node/pool member row(s). Partitions: Common=3, Prod=9
    HA: standby node of a pair with bigip-site-a-01; 12 duplicate VIP(s) not shown

HA pairs found: 1. Duplicates from standby nodes not shown: 12 VIP(s), 31 node/pool member row(s).
This run: 12 VIP(s). Added 12, changed 0, removed 0.
This run: 7 self IP(s). Added 7, changed 0, removed 0.
This run: 31 node/pool member row(s). Added 31, changed 0, removed 0.
Saved to output\f5_vips.json

Run summary: 14 host(s) listed, 12 collected, 1 authentication failure(s), 1 other error(s).
Authentication failed (each host was tried once, then skipped):
  10.20.30.77: authentication failed (HTTP 401)
Other errors (host skipped):
  10.20.30.88: timed out
Kept from earlier runs, not refreshed this time: 9 VIP(s), 3 self IP(s), 24 node/pool member row(s). They are replaced the next time their F5 logs in successfully.
```

Each device gets an `HA:` line saying whether it is standalone, the active node of a pair, or the standby node of a pair, and how many duplicate VIPs were left out. The "This run" counts are the records that are shown, not the ones collected. If a device's pools and nodes can't be read (for example the account lacks access to them), its line says so, the rest of its data is still collected, and its saved pool members are kept.

The **Run summary** at the end lists every host that could not be collected. Hosts that failed to log in are listed separately from other errors (such as timeouts). The same information is saved to `output\f5_run_report.json` and shown on the search page (see Step 3). The last line says how many saved VIPs, self IPs, and node/pool member rows belong to hosts that were not refreshed this time.

### How saved data is kept

A host that can't be collected is skipped, and the script moves on to the next host. Nothing that was saved for the skipped host is lost:

- **A failed login (or any error, timeout, or unexpected reply) changes nothing for that F5.** Its VIPs, self IPs, nodes and pool members stay in `output\f5_vips.json` exactly as last collected. One F5 failing never stops the others.
- **A successful login replaces what was saved for that F5.** New VIPs are added, VIPs that differ are overwritten with the newest values, and a VIP the F5 no longer has is removed. The `first_seen` date is kept when a VIP is overwritten.
- **Only the F5 that owns a record can remove it.** A host that is left out of the hosts file is not logged in to, so its saved data stays too.
- **HA pairs.** If one node of a pair fails and its partner logs in, the partner overwrites the pair's VIPs it also has. VIPs and non-floating self IPs that only the failed node reported are kept until that node logs in again. When both are back, the active node's data is used again.
- **If every host fails,** the inventory file is not touched at all.

To remove a decommissioned F5 from the inventory, stop the script, open `output\f5_vips.json` in a text editor, delete the entries (in both `vips` and `self_ips`) whose `"device"` is that F5's address, and save. Keep a copy of the file first.

The first run after upgrading to a version that adds new fields or record types (such as `hostname`, `status`, `pool_source`, self IPs, HA information, or pool members and nodes) rewrites the file once, so that the new data is added. When upgrading from a version without HA support, the standby node's duplicate VIPs are removed from the file at that point and counted as "removed" once. The `first_seen` dates of the VIPs that remain are kept.

### Step 3: Search for a VIP (optional)

To collect and open the search page in one step:

```powershell
python f5_vips.py collect --hosts f5_hosts.txt --serve
```

To open the page later without collecting again:

```powershell
python f5_vips.py serve
```

Then open <http://127.0.0.1:8080> in a browser. The page uses a dark theme with gold accents. Across the top, a summary bar shows the number of F5 devices, VIPs, and self IPs, and when the data was last updated. The top right of the page shows when the last collection ran and how many hosts it reached.

If any host could not be collected in the last run, a red notice appears above the summary bar, for example "4 of 6 hosts could not be collected (3 authentication failures)". Select **Show details** to see each failed host, whether it was an authentication failure or another error, the message returned, and when that host last logged in successfully (the age of the data kept for it). The notice is hidden when every host was collected. It is read from `output\f5_run_report.json`, so it reflects the last time `collect` ran.

Type part or all of an IP address or a name in the search box. Matching is not case-sensitive, so `web` finds `WEB_vs` and `web_vs`. The default search looks at VIP names and addresses, self IP addresses, and node and pool member addresses and names. Results are split into three tabs, **Virtual Servers**, **Self IPs**, and **Nodes & Pool Members**, and each tab shows how many matches it has. You can also pick a partition from the dropdown. If the tab you're on has no matches but another one does, the page switches to it automatically, so searching for a node's IP takes you straight to its pools and F5, and an IP that is only a self IP is never missed.

- Use the search-field dropdown to narrow or change what is searched: **Node or pool member only** (address, node name, member name, only on the Nodes & Pool Members tab), **device, management IP, or HA peer** (across all tabs), or **pool name** (finds the VIPs that use that pool and the members of that pool). Searching for the name of a standby node finds the data of its active partner, with a "HA peer:" line showing the match.
- Results are shown 50 at a time; use **Previous** and **Next** to browse. **Clear filters** resets the search, search field, and partition.
- Select **Show details** to reveal first-seen and last-changed values (VIPs), prefix, traffic group, and first-seen values (self IPs), or first-seen values (nodes and pool members). Select **Hide details** to return to the compact view.
- The **Device** column shows the BIG-IP software version and build of the node that supplied the row. Select **Show HA peer OS** to see the other node's role and version on the same row without adding duplicate VIPs. A version marked **peer-reported** may be stale. After upgrading the script, rerun `collect` to populate versions in saved inventory; missing versions show as **Unavailable**.
- A small **Active** or **Standby** marker appears next to the hostname of devices that belong to an HA pair. Standalone devices have no marker. Hover over the hostname to see the address that was queried and the peer's name. A note under the hostname appears only when something needs attention (see "How HA pairs are handled").

- **Virtual Servers tab:** F5 management IP, device hostname (with its Active or Standby marker), partition, VIP name, IP, port, status (enabled or disabled), pool, first-seen date, and last-changed time. For an HA pair, each VIP appears once, from the active node. When a pool comes from an iRule or LTM policy instead of the VIP's default pool, a small "via iRule ..." or "via LTM policy ..." line appears under the pool name.
- **Self IPs tab:** F5 management IP, device hostname (with its Active or Standby marker), partition, self IP name, address, prefix, VLAN, type (floating or non-floating), traffic group, and first-seen date. Non-floating self IPs appear for each node of a pair; floating self IPs appear once.
- **Nodes & Pool Members tab:** F5 management IP, device hostname (with its Active or Standby marker), partition, node or member name, address, port, status (enabled, disabled, or forced offline), the pool, and **Used by VIPs** (the VIPs that use that pool, with the full list on hover). A node that is in no pool shows "(not in any pool)". A node that is in several pools has one row per pool. Pools and nodes of an HA pair appear once, from the active node.

Matching text in the IP or name is highlighted. Press Ctrl+C in PowerShell to stop the page.

### Common options

| Option | Default | Purpose |
|---|---|---|
| `--hosts` | (required) | Path to the hosts file |
| `--out-dir` | `output` | Folder for `f5_vips.json` |
| `--verify-ssl` | off | **Recommended.** Verify F5 TLS certificates |
| `--workers` | 10 | Number of devices queried at once |
| `--timeout` | 30 | Seconds to wait for each device |
| `--serve` | off | Starts the search page after collecting if you add it to the python command and page does not launch if the flag is not present |
| `--port` | 8080 | Port for the search page |

### Troubleshooting

| Message | Cause and fix |
|---|---|
| `Cannot read hosts file` | The file name or path is wrong. Run the command from the `BIG-IP-Viewer` folder. |
| `No hosts found` | The hosts file is empty or contains only comments. |
| `authentication failed (HTTP 401)` | The device rejected the password, or the account is locked or doesn't exist on that device. The host was tried once and skipped, and its saved data is kept. Fix the credentials before running again, because every run tries each host once more. |
| `unexpected reply from device (...)` | The device answered, but with data the script didn't expect (for example, a different software version or a proxy page). Only that host is skipped and its saved data is kept. |
| `access denied (HTTP 403)` | The password was accepted, but the account isn't allowed to use the REST API on that device (for example, a role without API access). The host was skipped. |
| `ERROR: ... SSLError` | Certificate problem. Fix the certificate, or as a temporary test only, omit `--verify-ssl`. |
| `ERROR: ... Timeout` or `timed out` | Device unreachable from this computer, or too slow. Check network access and `--timeout`. The host was tried once and skipped. |
| `No VIPs, self IPs or pool members were returned...` | No reachable device returned any virtual server, self IP, or pool member. Compare the `Partitions:` line with the F5 GUI, and confirm the account can read LTM and network objects. |
| Pool shows `(no pool found)` with "pool chosen at runtime" | The iRule builds the pool name from a variable or data group. Check the iRule in the F5 GUI to see which pools it can pick. |
| Pool shows `(no pool found)` with "no pool command" | The iRule doesn't send traffic to a pool (for example, an HTTP-to-HTTPS redirect), or it uses a command the script doesn't recognize. |
| Console shows `HA: unknown (HA state could not be read, nothing hidden)` | The device didn't return its failover status, device list, or device groups (for example, the account lacks read access to the `cm` objects). The device is still collected and all its VIPs are shown. If it is one node of a pair, its VIPs may appear twice. |
| Console shows `standby node of a pair ... shows the pair's VIPs (no active node monitored)` | The active partner isn't in the hosts file, or it could not be reached. Check the `ERROR:` lines, or add the active node to the hosts file. |
| A VIP shows the note "not on the active peer (partition not synced?)" | The standby has a VIP its active partner doesn't. Check whether its partition is excluded from config sync, or whether the pair is out of sync. |
| Console shows `pool members and nodes could not be read (saved data kept)` | The device logged in, but it refused or didn't return its pools or nodes (for example the account lacks access to them, or the software version doesn't support the request). VIPs and self IPs are still collected. Its saved pool members and nodes are kept. If its HA partner can read them, the partner's copy is used for the shared ones. |
| `No new or changed VIPs, self IPs or pool members, so f5_vips.json was not written.` | Normal. The inventory matches the last saved run. |
| Search page says `Could not load data` | Run `collect` first, or check that `output\f5_vips.json` exists. |
