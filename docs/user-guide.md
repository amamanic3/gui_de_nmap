# User guide

## Run a scan

1. Enter a host, IP address, range, or CIDR network in **Target**. Separate multiple targets with spaces.
2. Choose a **Profile** or enter Nmap flags in **Argument**. The Argument field accepts flags, while Target supplies the hosts.
3. The read-only **Command** field previews the command using the name `nmap` rather than the executable's full path.
4. Select **Scan**. Nmap's normal output appears in **Nmap output**. Use **Cancel** to stop the active scan.

Choosing a profile fills its Nmap flags into Argument. If you edit the flags to match another saved profile, that profile is selected; otherwise the profile becomes **Custom**. Invalid Nmap options are reported by Nmap in the output.

The six most recent distinct targets and arguments are stored in SQLite and offered in their input dropdowns.

## Manage authorized hosts

Use the checkbox beside a host IP in **Ports/Hosts** to add that host to the white list or remove it. In the **White List** tab, **Add/Remove Host** opens the current scan's discovered hosts with checkboxes showing their white-list status; **Add New Host**, **Edit**, and **Remove** manage saved records directly. The list is stored in the local SQLite database.

## Review results

- **Ports/Hosts** shows each host's details and editable comment beside its port table on wide screens, stacking the table below on narrow screens. Select a host by clicking its IP address; use the checkbox beside the IP to add it to or remove it from the white list.
- **Topology** starts selected by default. It uses recorded traceroute hops where available; a host with no hops connects directly to the `127.0.0.1` localhost root node. Hosts matching a white-list hostname, IP address, or MAC address have a blue outer ring.
- To keep the browser responsive, topology rendering is capped at 1,000 hosts, matching Zenmap's default safety threshold.
- **Scans** lists saved scan runs. Select **View** to display one; its **Scan Details** section below the list shows the selected scan's metadata. **Delete** removes it and its parsed host data.
- **Nmap output** includes a scan selector when multiple scans are available.

## Open and save scans

Use **Import Scan** above the scan list to add an Nmap XML, JSON, or CSV file from your computer to scan history. The importer detects the format automatically. Each scan's **Save** menu exports that scan as a one-scan collection XML, one-item JSON list, or one-scan CSV collection. **Save All Scans** exports all saved scans in one collection XML file, JSON list, or CSV file. All formats preserve scan details, parsed hosts, ports, route hops, host comments, topology positions, and the original Nmap XML. CSV uses typed rows for scans, hosts, ports, route hops, and topology positions, linked by reference columns; values are stored directly in CSV cells.

