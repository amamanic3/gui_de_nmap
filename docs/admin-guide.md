# Administrator guide

## Configuration

Edit `config.py` before starting the app:

- `server_host`: defaults to `127.0.0.1` (loopback only).
- `server_port`: defaults to `8080`.
- `nmap_executable`: defaults to `nmap`; set an executable path if it is not on `PATH`.
- `database_url`: defaults to a SQLite file under `data/`.

The app is intended for one person on the local computer. If you change `server_host` to a network interface, anyone who can reach the app may be able to initiate scans as the account running it; do so only on a trusted network.

## Data and maintenance

- SQLite scan history and parsed hosts, ports, and traceroute hops are stored in `data/nmap_gui.sqlite3`.
- Scan profiles are stored in the SQLite `scan_profiles` table.
- Recent targets and arguments are stored as JSON values in the SQLite `app_settings` table, with duplicates moved to the front and the list limited to six.
- Removing a scan from the **Scans** tab also removes its parsed child records. XML scan files are downloaded by the browser and are not exported automatically to the project folder.

## Nmap on Windows

Nmap must be installed separately. The app looks for `nmap` on `PATH`, then checks the standard Program Files locations. If Nmap is installed elsewhere, set `nmap_executable` to the full path of `nmap.exe` in `config.py`. Some scan types need elevated privileges or Npcap; Nmap reports those conditions in the output.

## Dependencies and upgrades

Install from `requirements.txt` or the project metadata in `pyproject.toml`. The project hasn't been launched in the target Windows environment as part of this delivery, so verify dependency installation and the Nmap path locally before relying on scans.

