from scapy.all import rdpcap, wrpcap, IP

packets = rdpcap("original.pcap")

if packets and packets[0].haslayer(IP):
    packets[0][IP].dst = "1.1.1.1"

wrpcap("modified_real.pcap", packets)

print("Modified PCAP created: modified_real.pcap")