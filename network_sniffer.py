
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime
import csv

# Wi-Fi interface
INTERFACE = r"\Device\NPF_{60459576-7F8B-4658-AB5F-13DEFC0667D7}"

# Packet counter
packet_count = 0
protocol_count = {
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "Other": 0
}

# CSV file
csv_file = open("captured_packets.csv", "w", newline="")
csv_writer = csv.writer(csv_file)

# CSV headings
csv_writer.writerow([
    "Packet Number",
    "Timestamp",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Packet Size",
    "Payload Preview"
])


def analyze_packet(packet):
    global packet_count

    if IP in packet:

        packet_count += 1

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        packet_size = len(packet)

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Identify protocol
        if TCP in packet:
                 protocol = "TCP"
        elif UDP in packet:
                protocol = "UDP"
        elif ICMP in packet:
                protocol = "ICMP"
        else:
                protocol = "Other"

        protocol_count[protocol] += 1

        # Extract a limited payload preview
        if Raw in packet:
            payload = bytes(packet[Raw].load)
            payload_preview = payload[:20].hex()
        else:
            payload_preview = "No payload"

        # Display information
        print("\n========================================")
        print(f"Packet Number  : {packet_count}")
        print(f"Timestamp      : {timestamp}")
        print(f"Source IP      : {source_ip}")
        print(f"Destination IP : {destination_ip}")
        print(f"Protocol       : {protocol}")
        print(f"Packet Size    : {packet_size} bytes")
        print(f"Payload Preview: {payload_preview}")
        print("========================================")

        # Save information to CSV
        csv_writer.writerow([
            packet_count,
            timestamp,
            source_ip,
            destination_ip,
            protocol,
            packet_size,
            payload_preview
        ])

        csv_file.flush()


print("========================================")
print("       CODEALPHA NETWORK SNIFFER")
print("========================================")
print("Starting packet capture...")
print("Press CTRL + C to stop.\n")

try:
    sniff(
        iface=INTERFACE,
        prn=analyze_packet,
        store=False
    )

except KeyboardInterrupt:
    print("\nCapture stopped!")

finally:
    csv_file.close()

    print(f"\nTotal packets captured: {packet_count}")
    print("Results saved to: captured_packets.csv")
    print("\n========== PROTOCOL SUMMARY ==========")
    print(f"TCP Packets   : {protocol_count['TCP']}")
    print(f"UDP Packets   : {protocol_count['UDP']}")
    print(f"ICMP Packets  : {protocol_count['ICMP']}")
    print(f"Other Packets : {protocol_count['Other']}")
    print("======================================")