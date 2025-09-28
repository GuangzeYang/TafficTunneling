
from scapy.layers.inet import ICMP, IP

from scapy.layers.inet import IP, UDP
from scapy.all import *

from base_class_tunneling.base_server import BaseTunnelingServer
from encoding.base_encode import Base32EncodeStrategy
from encryption.encrypt_strategy import XOREncryptStrategy
from utils.net_interface import find_iface_name


class ICMPTunnelServer(BaseTunnelingServer):
    def __init__(self, listen_ip, listen_port:int, encode_strategy=Base32EncodeStrategy(),
                 encrypt_strategy=XOREncryptStrategy("NJUPT")):
        super().__init__(listen_ip, encode_strategy, encrypt_strategy)
        self.running =  False

    def start(self):
        """启动ICMP隧道服务器"""
        self.running = True
        iface_name = find_iface_name(self.listen_ip)
        print("服务器开始监听...")
        try:
            self.start_session_cleanup_worker()
            while self.running:
                # 接收数据
                # 使用 sniff 函数监听所有 ICMP 包
                print(f"[*] 服务端启动，监听 ICMP Echo Request...")
                sniff(iface=iface_name, filter=f"icmp and host {self.listen_ip}", prn=self.handle_packet, store=0)

        except KeyboardInterrupt:
            print("\n服务器停止中...")
        except Exception as e:
            print(f"服务器运行出错: {e}")
            import traceback
            traceback.print_exc()
        finally:
            self.running = False
            self.finish_session_cleanup_worker()
            print("服务器已停止")

    # 定义一个处理接收到数据包的函数
    def handle_packet(self, packet):
        # 确保是 ICMP Echo Request 并且发给了我们
        if packet.haslayer(ICMP) and packet[ICMP].type == 8:
            # 打印收到的数据
            raw_data = bytes(packet[Raw].load).decode('utf-8')
            session_info, payload = self.extract_session_payload(raw_data)
            result = self.add_packet_to_session(session_info, payload)
            if result:
                print(f"[*] 载荷解析成功，session_id: {session_info}")
                print(result)


    def extract_session_payload(self, data:str):
        session_info = data[:12]
        payload = data[12:]
        return session_info, payload

    def __general_response(self, q_packet:Packet):
        # 创建DNS响应
        # 构建一个 ICMP Echo Reply 包
        # 使用原始包中的 IP ID, ICMP ID 和 ICMP Sequence 来构建回复包，保持一致性
        data = bytes(q_packet[Raw].load).decode('utf-8')
        return (IP(dst=q_packet[IP].src,src=self.listen_ip,ttl=64) /
                ICMP(type=0,id=q_packet[ICMP].id,seq=q_packet[ICMP].seq) /
                Raw(load=data))



if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="DNS Tunneling Server")
    parser.add_argument("-p", "--port", help="listening port", type=int, default=53)
    parser.add_argument("-i", "--ip", help="listening ipv4 address",type=str, default="0.0.0.0")

    args = parser.parse_args()

    # 创建并启动DNS隧道服务器
    server = ICMPTunnelServer(listen_ip=args.ip, listen_port=args.port)
    try:
        server.start()
    except PermissionError:
        print("错误: 需要管理员权限来监听端口53")
    except KeyboardInterrupt:
        print("\n服务器已停止")
