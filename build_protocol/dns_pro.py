
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.sendrecv import send, sr1, sniff, srp1
from scapy.volatile import RandShort

if __name__ == '__main__':
    # IP layer
    ip_packet = IP()
    ip_packet.dst = '8.8.8.8'

    # transport layer
    udp_packet = UDP()
    udp_packet.sport = 4567
    udp_packet.dport = 53

    # application layer
    # 构造 DNS 查询记录层（DNSQR - DNS Query Record）
    # `qname` (Query Name) 是我们要查询的域名。
    # `qtype` (Query Type) 是查询类型，A 表示查询 IPv4 地址。
    # `qclass` (Query Class) 是查询类别，IN 表示互联网 (Internet)
    dns_packet = DNS()
    dns_packet.id = RandShort()  # 事务 ID
    dns_packet.qr = 0   # 查询报文时 QR = 0，响应报文时 QR = 1
    dns_packet.qd = DNSQR(qname='www.baidu.com', qtype='A', qclass='IN')

    # build packet
    packet = Ether()/ip_packet / udp_packet / dns_packet

    # packet.show()
    result = srp1(packet, iface="WLAN 3")
    result.show()

    # sniff()
    print('done!')
    pass