import argparse
from scapy.layers.dns import DNSQR, DNS
from scapy.layers.inet import IP, UDP
from scapy.sendrecv import sr1
from base_class_tunneling.base_client import BaseTunnelingClient
from encoding.base_encode import Base32EncodeStrategy
from encryption.encrypt_strategy import XOREncryptStrategy


class DNSTunnelClient(BaseTunnelingClient):
    DNS_MAX_LENGTH = 253
    LABEL_MAX_LENGTH = 63

    def __init__(self, server_ip, domain_name: str, src_port=53, dst_port=53):
        super().__init__(server_ip, Base32EncodeStrategy(), XOREncryptStrategy("NJUPT"))
        self.domain = domain_name
        self.src_port = src_port
        self.dst_port = dst_port
        # 计算域名固定长度(两个. 还有预留的两个总数字符、两个序号字符)
        self.__domain_length = len(self.domain) + len(self.session_id) + 2 + 2 + 2

    def build_packet_set(self, data):
        """构建待发送的DNS数据包"""
        # 待发送数据总长度
        encrypted_data = self.get_encrypt_strategy().encrypt(data)
        print(f"加密数据：{encrypted_data}")
        encoded_data = self.get_encode_strategy().encode(encrypted_data)
        print(f"编码数据：{encoded_data}")
        packet_payloads = self.build_domain_query_names(encoded_data)
        print("分截payload数据", packet_payloads)
        # 保存待发送的DNS包
        dns_packets = list()
        packet_counts = len(packet_payloads)
        for i, payload in enumerate(packet_payloads):
            session_info = f"{self.session_id}{packet_counts:02d}{i:02d}."
            query_domain = payload + session_info + self.domain
            # 构造DNS查询包
            packet = IP(dst=self.server_ip) / UDP(sport=self.src_port, dport=self.dst_port) / DNS(rd=1, qd=DNSQR(
                qname=query_domain, qtype="A"))
            dns_packets.append(packet)
        print("待发送的DNS包总数:", packet_counts)
        print("最后包序号:", i)
        return *dns_packets,

    def build_domain_query_names(self, encoded_data):
        """构建DNS查询域名"""
        payloads = list()
        data_length = len(encoded_data)
        # 单个DNS包可容载荷的最大长度
        payload_max_len = self.DNS_MAX_LENGTH - self.__domain_length
        # 左至右遍历索引
        data_index = 0
        # 如果数据大于DNS可容载荷的最大长度，则进行分段处理
        while data_length > data_index:
            sub_data = list()
            sub_data_len = 0
            while sub_data_len + self.LABEL_MAX_LENGTH < payload_max_len and data_index + self.LABEL_MAX_LENGTH < data_length:
                sub_data.append(".")
                sub_data_len += 1
                sub_data.append(encoded_data[data_index:data_index + self.LABEL_MAX_LENGTH])
                data_index += self.LABEL_MAX_LENGTH
                sub_data_len += self.LABEL_MAX_LENGTH+1
            if (remain_space := min(payload_max_len - sub_data_len, data_length - data_index)) > 0:
                sub_data.append(".")
                sub_data_len += 1
                sub_data.append(encoded_data[data_index:data_index + remain_space])
                data_index += remain_space
            # 逆序保存，因为在DNS域名中，右侧为头
            payloads.append("".join(sub_data[::-1]))
        return payloads

    def send_data(self, data):
        """通过DNS隧道发送数据"""

        dns_packets: tuple[DNS] = self.build_packet_set(data)
        # 此处需要考虑重传问题
        for dns_packet in dns_packets:
            # 发送DNS查询并等待响应
            print(f"发送数据包: {dns_packet.qd.qname.decode('utf-8').rstrip('.')}")
            response = sr1(dns_packet, verbose=0, timeout=10)
            if response and response.haslayer(DNS):
                dns_response = response[DNS]
                if dns_response.rcode == 0 and dns_response.an:
                    # 提取响应数据
                    rdata = dns_response.an.rdata
                    print(f"收到响应: {rdata}")
                else:
                    print("DNS服务器返回错误")
            else:
                print("未收到有效响应")

        return None


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="DNS Tunneling Client")
    parser.add_argument('-m', '--message', help='to send message', type=str)
    parser.add_argument('-i', '--server-ip', required=True, help='server ipv4 address', type=str)
    parser.add_argument('-d', '--domain', required=True, help='domain', type=str)
    parser.add_argument('-dp', '--dst-port', help='target port, default 53 ', type=int, default=53)
    parser.add_argument('-sp', '--src-port', help='source port, default 53', type=int, default=53)

    args = parser.parse_args()
    # 创建客户端实例
    client = DNSTunnelClient(args.server_ip, args.domain, args.src_port, args.dst_port)
    print(f"DNS隧道客户端 (会话ID: {client.session_id})")
    print("-" * 50)

    # 发送数据
    client.send_data(args.message)
