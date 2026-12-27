import argparse
import os
import socket
from scapy.all import ARP, Ether, IP, TCP, sr, srp
TRUSTED_FILE = "trusted_devices.txt"

RISKY_PORTS = {
    21: "FTP (Unencrypted File Transfer)",
    22: "SSH (Check if unauthorized remote access is needed)",
    23: "Telnet (High Risk - Plaintext credentials)",
    80: "HTTP (Unencrypted Web Traffic)",
    445: "SMB (Vulnerable to Ransomware/EternalBlue)",
    3389: "RDP (Target for Brute-Force attacks)"
}

def load_trusted_macs():
    """trusted_devices.txt file se known MAC addresses load karta hai."""
    if not os.path.exists(TRUSTED_FILE):
        return []
    with open(TRUSTED_FILE, "r") as file:
        return [line.strip().lower() for line in file if line.strip()]

def arp_scan(ip):
    """Performs a network scan using ARP requests."""
    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
    ans, unans = srp(request, timeout=2, retry=1)
    result = []

    for sent, received in ans:
        result.append({'IP': received.psrc, 'MAC': received.hwsrc.lower()})

    return result

def tcp_scan(ip, ports):
    """Performs a TCP SYN scan."""
    try:
        syn = IP(dst=ip) / TCP(dport=ports, flags="S")
    except socket.gaierror:
        raise ValueError('Hostname {} could not be resolved.'.format(ip))

    ans, unans = sr(syn, timeout=2, retry=1)
    result = []

    for sent, received in ans:
        if received[TCP].flags == "SA":
            result.append(received[TCP].sport)

    return result

def main():
    parser = argparse.ArgumentParser(
        description="Defensive Network Scanner & Rogue Device Detector"
    )
    subparsers = parser.add_subparsers(
        dest="command", help="Command to perform.", required=True
    )

    arp_subparser = subparsers.add_parser(
        'ARP', help='Scan network and detect unknown (rogue) devices.'
    )
    arp_subparser.add_argument(
        'IP', help='IP address or range (e.g. 192.168.1.254/24)'
    )

    tcp_subparser = subparsers.add_parser(
        'TCP', help='Scan TCP ports and flag insecure services.'
    )
    tcp_subparser.add_argument('IP', help='Target IP address or hostname.')
    tcp_subparser.add_argument(
        'ports', nargs='+', type=int,
        help='Ports to scan, delimited by spaces.'
    )
    tcp_subparser.add_argument(
        '--range', action='store_true',
        help='Specify a range of ports: <low_port> <high_port>.'
    )

    args = parser.parse_args()

    if args.command == 'ARP':
        trusted_macs = load_trusted_macs()
        print(f"\n[*] Loaded {len(trusted_macs)} trusted devices from {TRUSTED_FILE}...")
        print("[*] Starting Defensive ARP Scan...\n")
        
        result = arp_scan(args.IP)

        for mapping in result:
            mac = mapping['MAC']
            ip = mapping['IP']
            if mac in trusted_macs:
                print(f"[SAFE]  {ip} ==> {mac} (Trusted Device)")
            else:
                print(f"[ALERT] {ip} ==> {mac} (UNKNOWN / ROGUE DEVICE DETECTED!)")

    elif args.command == 'TCP':
        print("\n[*] Starting Defensive TCP Vulnerability Scan...\n")
        if args.range:
            ports = tuple(args.ports)
        else:
            ports = args.ports
        
        try:
            result = tcp_scan(args.IP, ports)
        except ValueError as error:
            print(error)
            exit(1)

        for port in result:
            if port in RISKY_PORTS:
                print(f"[WARNING] Port {port} is OPEN -> Risk: {RISKY_PORTS[port]}")
            else:
                print(f"[INFO]    Port {port} is open.")

if __name__ == '__main__':
    main()