from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP

def packet_handler(packet):
    if IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = ip_layer.proto

        print("\n📦 New Packet")
        print(f"Source IP      : {src_ip}")
        print(f"Destination IP : {dst_ip}")

        if TCP in packet:
            print("Protocol       : TCP")
            print(f"Source Port    : {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")

        elif UDP in packet:
            print("Protocol       : UDP")
            print(f"Source Port    : {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")

        else:
            print("Protocol       : Other")

        if packet.haslayer("Raw"):
            payload = packet["Raw"].load
            print(f"Payload        : {payload[:50]}")  # limit output

# Capture packets
print("🔍 Sniffing packets...")
sniff(prn=packet_handler, store=False)
