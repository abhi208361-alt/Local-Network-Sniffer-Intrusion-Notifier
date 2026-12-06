# Windows 11 setup

1. Install Python 3.12+ and Node.js 22+.
2. Install Npcap from its official distribution. Enable WinPcap API-compatible mode if required by the Scapy installation.
3. From PowerShell in the repository, create and activate a virtual environment and install the project:

   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -e ".[test]"
   ```

4. Start the API and frontend in separate terminals:

   ```powershell
   python -m sniffer
   ```

   ```powershell
   cd frontend
   npm ci
   npm run dev
   ```

5. Open `http://127.0.0.1:5173`, review the listed adapters, and explicitly acknowledge that you are authorized before starting capture.

Capture permissions depend on Npcap, adapter drivers, Windows policy, and the terminal's existing privileges. The application never elevates itself, disables Defender/Firewall, or changes firewall rules. A normal Wi-Fi adapter generally cannot see unicast traffic between other clients; monitor only traffic the selected adapter can legitimately observe.

The API binds to `127.0.0.1:8000`. Do not change the bind address or proxy configuration to expose the unauthenticated service to a network.
