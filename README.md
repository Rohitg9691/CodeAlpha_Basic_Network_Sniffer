# CodeAlpha Cyber Security Internship — Task 1
## Basic Network Sniffer

### Features
- Captures IP packets visible to the selected computer network interface.
- Displays source IP, destination IP, protocol, packet size.
- Displays TCP/UDP ports and ICMP type/code when available.
- Displays a limited 32-byte payload preview in readable and hexadecimal form.
- Uses Scapy; does not decrypt encrypted HTTPS/TLS traffic.

### Files
- `network_sniffer.py` — main Python program
- `requirements.txt` — dependency list

### Requirements
- Python 3.9+
- Scapy
- Windows: install Npcap from https://npcap.com/
- Linux/macOS: libpcap-compatible capture support
- Administrator/root permission may be required.

### Install
```bash
python -m pip install -r requirements.txt
```

### Run
Capture 20 packets:
```bash
python network_sniffer.py
```
Capture 50 packets:
```bash
python network_sniffer.py --count 50
```
List available interfaces:
```bash
python network_sniffer.py --list-interfaces
```
Select an interface:
```bash
python network_sniffer.py --interface "INTERFACE_NAME" --count 20
```
Capture only TCP:
```bash
python network_sniffer.py --filter "tcp" --count 20
```

### Working
1. Scapy `sniff()` listens for packets.
2. The callback receives each packet.
3. The program checks for an IP layer.
4. It extracts source/destination IP addresses.
5. It identifies TCP, UDP, ICMP or another IP protocol.
6. It displays TCP/UDP ports or ICMP type/code.
7. If raw payload data exists, it displays only the first 32 bytes.

### Limitations and safe use
- Most online compilers cannot access your computer's network interface; run locally.
- Only packets visible to the selected interface and allowed by the OS can be captured.
- The program does not decrypt TLS/HTTPS or bypass network protections.
- Payload previews may contain private information; do not publish sensitive output.
- Capture only your own device/network or traffic you are explicitly authorized to inspect.

### Verification
1. Start the program.
2. Generate ordinary network activity on your own computer.
3. Check that packet records show IP addresses and protocol names.
4. If no packets appear, list interfaces and select the active one.
5. If permission errors appear, check capture permissions and Npcap/libpcap.

### Submission checklist
- [ ] Install dependencies
- [ ] Run and verify the program
- [ ] Understand the displayed fields
- [ ] Upload source code to the required GitHub repository
- [ ] Record a demo using non-sensitive sample output
- [ ] Submit the repository link through the official internship process
