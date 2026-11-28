# Nmap GUI

A local browser-based Nmap frontend inspired by Zenmap. It uses NiceGUI for the interface, Nmap for scanning, python-nmap for parsing scan XML, PyVis for the topology graph, SQLAlchemy with SQLite for scan history, and Pydantic for configuration and data validation.

## Features

- Target and Nmap argument inputs with recent-value dropdowns (six distinct values, newest first).
- Zenmap-inspired profiles, editable command preview, scan and cancel controls.
- Live Nmap normal output and persisted scan history.
- Responsive Ports/Hosts view pairing each host's details with its ports; select a host from its IP address. Topology is built from traceroute hops with localhost fallback.
- Import Nmap XML, JSON, or CSV scan files; export one or all scans as collection XML, JSON, or CSV with scan metadata and results.
- English interface, dark-mode toggle, and localhost server defaults.

## Requirements

- Windows 10 64-bit.
- Python 3.10 or newer.
- Nmap installed and available on `PATH`, or configured in `config.py`.

Dependency declarations are in both `pyproject.toml` and `requirements.txt` (NiceGUI 3.x is used for its current upload-event API).

## Start the app

Create a virtual environment, install the dependencies from `requirements.txt`, then run `python main.py`. The server defaults to `http://127.0.0.1:8080`.

See [the user guide](docs/user-guide.md) for the workflow and [the administrator guide](docs/admin-guide.md) for configuration and data locations.

