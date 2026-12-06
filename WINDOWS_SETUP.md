# Windows 11 setup

1. Install Python 3.12+ and Node.js 22+.
2. Install a supported Npcap version from its official distribution. Enable WinPcap API-compatible mode if required by the installed Scapy build.
3. From PowerShell in the repository:

   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -e ".[test]"
   $env:SNIFFER_DATA_DIR = "data"
   python -m sniffer
   ```

4. In a separate PowerShell window:

   ```powershell
   cd frontend
   npm ci
   npm run dev
   ```

5. Open `http://127.0.0.1:5173`. Review the adapters and explicitly confirm authorization before capture.

The backend binds to `127.0.0.1:8000`; the Vite server binds to loopback and proxies HTTP/WebSocket requests. Do not expose either service remotely: the API has no authentication.

## Passive device discovery

The worker reads local interface addresses and Windows neighbor entries with `Get-NetNeighbor -AddressFamily IPv4` and `-AddressFamily IPv6`. These are operating-system neighbor-table reads; they do not send probes. ARP inventory updates use only frames visible to the already-authorized capture. Discovery is best-effort, and command errors or unsupported sources appear in `/api/discovery/health`.

Npcap capture permissions depend on adapter drivers, Windows policy, and the terminal's existing privileges. The application never elevates itself, disables Defender/Firewall, changes firewall rules, injects traffic, or probes other devices. A normal Wi-Fi client adapter usually cannot see unicast traffic exchanged between other clients; limited visibility is expected.

Windows/Npcap live behavior has not been validated by synthetic tests. Confirm the adapter and neighbor-table behavior in an authorized Windows lab before relying on alerts or inventory.
