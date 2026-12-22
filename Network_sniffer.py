
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Raw
from datetime import datetime

packet_count = 0

def analyze_packet(packet):
    global packet_count
    packet_count += 1

    print("\n" + "=" * 55)
    print(f"PACKET NUMBER: {packet_count}")
    print(f"TIME: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    # Identify IP packets
    if IP in packet:
        ip = packet[IP]

        print(f"Source IP      : {ip.src}")
        print(f"Destination IP : {ip.dst}")
        print(f"Packet Size    : {len(packet)} bytes")

        if TCP in packet:
            print("Protocol       : TCP")
            print(f"Source Port    : {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")

        elif UDP in packet:
            print("Protocol       : UDP")
            print(f"Source Port    : {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")

        elif ICMP in packet:
            print("Protocol       : ICMP")

        else:
            print(f"Protocol       : IP ({ip.proto})")

    elif ARP in packet:
        print("Protocol       : ARP")
        print(f"Source MAC     : {packet[ARP].hwsrc}")
        print(f"Destination MAC: {packet[ARP].hwdst}")

    # Show only a small payload preview
    if Raw in packet:
        payload = bytes(packet[Raw].load)
        preview = payload[:24]
        print(f"Payload Size   : {len(payload)} bytes")
        print(f"Payload Preview (hex): {preview.hex()}")

    else:
        print("Payload        : No raw payload available")

    print("=" * 55)


def start_sniffer():
    print("\n======================================")
    print("       CODEALPHA NETWORK SNIFFER")
    print("======================================")
    print("Capturing up to 30 packets...")
    print("Press Ctrl+C to stop early.")
    print("Use only on networks you are authorized to monitor.\n")

    try:
        sniff(
            prn=analyze_packet,
            count=30,
            store=False,
            filter="ip or arp"
        )

    except PermissionError:
        print("Permission denied. Run VS Code as Administrator.")

    except KeyboardInterrupt:
        print("\nPacket capturing stopped.")

    except Exception as error:
        print(f"Error: {error}")


if __name__ == "__main__":
    start_sniffer()
