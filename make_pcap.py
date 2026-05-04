from scapy.all import IP, TCP, wrpcap

packets = []

for i in range(5):
    pkt = IP(dst="8.8.8.8")/TCP(dport=80)
    packets.append(pkt)

wrpcap("original.pcap", packets)
print("PCAP created: original.pcap")