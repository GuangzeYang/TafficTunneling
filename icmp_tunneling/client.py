import argparse

from scapy.layers.inet import IP, ICMP
from scapy.packet import Raw
from scapy.sendrecv import send, sniff, sr, sr1, srp1

from base_class_tunneling.base_client import BaseTunnelingClient
from encoding.base_encode import Base32EncodeStrategy
from encryption.encrypt_strategy import XOREncryptStrategy

class ICMPTunnelingClient(BaseTunnelingClient):
    MAX_PAYLOAD_SIZE = 256-8-2-2

    def __init__(self, server_ip, client_ip, encode_strategy=Base32EncodeStrategy(),
                 encrypt_strategy=XOREncryptStrategy("NJUPT")):
        super().__init__(server_ip, encode_strategy, encrypt_strategy)
        self.client_ip = client_ip

    def build_packet_set(self, data):
        # 待发送数据总长度
        encrypted_data = self.get_encrypt_strategy().encrypt(data)
        print(f"加密数据：{encrypted_data}")
        encoded_data = self.get_encode_strategy().encode(encrypted_data)
        print(f"编码数据：{encoded_data}")
        payloads = self.division_payload(encoded_data)

        packets = list()
        for i, payload in enumerate(payloads):
            session_info = self.session_id + f"{len(payloads):02d}" + f"{i:02d}"
            payload = session_info+payload
            packet = IP(dst=self.server_ip, src=self.client_ip, ttl=64) / ICMP(type=8, id=12345, seq=1) / Raw(load=payload.encode('utf-8'))
            packets.append(packet)
        return *packets,


    def division_payload(self, encoded_data):
        start_index = 0
        payloads = list()
        while start_index + self.MAX_PAYLOAD_SIZE <= len(encoded_data):
            payloads.append(encoded_data[start_index:start_index + self.MAX_PAYLOAD_SIZE])
            start_index += self.MAX_PAYLOAD_SIZE
        if start_index < len(encoded_data):
            payloads.append(encoded_data[start_index:])
        return payloads


    def send_data(self, data):
        # 构建 ICMP Echo Request 包，将数据放入 Raw 层
        # 注意：这里的 ICMP ID 和 Sequence 是随便设置的，可以更复杂
        packets = self.build_packet_set(data)
        print(f"发送数据包总数：{len(packets)}")
        # 发送数据包
        for i, packet in enumerate(packets):
            print(f"发送数据包 {i+1}/{len(packets)}")
            response = sr1(packet, verbose=0, timeout=10)
            if response and response.haslayer(ICMP):
                icmp_response = response[ICMP]
                print(icmp_response)
            else:
                print(response)
                print("未收到有效响应")


# 启动交互式命令行
if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument("-di", "--server-ip", help="服务端 IP 地址", required=True)
    parser.add_argument("-si", "--client-ip", help="客户端 IP 地址")
    parser.add_argument("-m", "--message", help="要发送的数据")

    args = parser.parse_args()
    print( args.server_ip, args.client_ip)
    client = ICMPTunnelingClient(args.server_ip, args.client_ip)
    client.send_data(args.message)
    pass
