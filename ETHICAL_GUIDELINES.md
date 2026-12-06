# Ethical and authorized use

- Monitor only networks and devices you own or are explicitly authorized to administer. Obtain consent and follow organizational policy and applicable law.
- Keep the API and frontend on loopback. The API has no authentication or remote-deployment controls.
- Capture is opt-in. Confirm authorization for the selected interface before starting.
- The application is passive: it does not scan, probe, inject, spoof, block, modify a firewall, or disrupt network traffic.
- Only packet metadata is retained. Payload contents and DNS query names are not stored. Apply a retention period only after considering investigative needs and local policy.
- Neighbor-table discovery reads host-provided state; it cannot enumerate every network device. Capture sees only traffic delivered to the selected adapter.
- Treat unfamiliar devices and threshold detections as indicators for investigation, not proof of compromise. Keep unknown devices unclassified until an analyst makes a deliberate decision.
- Analyst exclusions suppress only the documented source/rule scope and expire; creating or removing them is audited. Exclusions should be limited to known benign activity.
- Protect the local database and backups as sensitive network inventory. Verify access controls and storage retention independently.
