from scapy.layers.dns import DNS, DNSRR
from scapy.all import *

from base_class_tunneling.base_server import BaseTunnelingServer
from encoding.base_encode import Base32EncodeStrategy
from encryption.encrypt_strategy import XOREncryptStrategy


class DNSTunnelServer(BaseTunnelingServer):
    def __init__(self, listen_ip, listen_port:int):
        super().__init__(listen_ip, Base32EncodeStrategy(), XOREncryptStrategy(key="NJUPT"))
        self.listen_port = listen_port
        self.running = False

    def start(self):
        """启动DNS隧道服务器"""
        print(f"DNS隧道服务器启动在 {self.listen_ip}:{self.listen_port}")

        # 创建UDP套接字
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        sock.bind((str(self.listen_ip), self.listen_port))
        self.running = True

        # 启动会话清理线程
        self.start_session_cleanup_worker()
        print("服务器开始监听...")
        try:
            while self.running:
                # 接收数据
                data, client_address = sock.recvfrom(1500)
                print(f"收到来自 {client_address} 的UDP数据包，长度: {len(data)}")
                # 处理DNS请求
                response = self.handle_dns_request(data)
                # 发送响应
                if response:
                    sock.sendto(response, client_address)
        except KeyboardInterrupt:
            print("\n服务器停止中...")
        except Exception as e:
            print(f"服务器运行出错: {e}")
            import traceback
            traceback.print_exc()
        finally:
            self.running = False
            sock.close()
            self.finish_session_cleanup_worker()
            print("服务器已停止")

    def handle_dns_request(self, packet_data):
        """处理DNS请求"""
        try:
            # 解析DNS包
            packet = DNS(packet_data)
            if packet.qr == 0:  # DNS查询
                query = packet.qd.qname.decode('utf-8').rstrip('.')
                encoded_data, session_info = self.extract_payload_from_fqdn(query)
                # 如果当前会话没有被保存则创建新会话的数据对象，并且将payload添加到对应序号中
                parse_data = self.add_packet_to_session(session_info, encoded_data)
                if parse_data:
                    print(parse_data)
                # 构造响应
                dns_response = self.__general_response(packet)
                print(f"生成DNS响应: {dns_response}")
                return bytes(dns_response)
            else:
                print("不是DNS查询包")
        except Exception as e:
            print(f"处理DNS请求时出错: {e}")
        return None

    def extract_payload_from_fqdn(self, fqdn:str):
        parts = fqdn.split('.')
        print(f"parts: {parts}")
        # 解析查询中的数据
        if len(parts) < 3:
            return None
        parts.pop()  # 弹出com域名
        parts.pop()  # 弹出根域名
        session_info = parts.pop()  # 弹出此报文的会话消息
        # 翻转数据包中的数据次序
        encoded_data = "".join(parts[::-1])
        return encoded_data, session_info

    def __general_response(self, q_packet:Packet):
        # 创建DNS响应
        return DNS(
            id=q_packet.id,
            qr=1,  # 响应
            opcode=q_packet.opcode,
            aa=1,  # 权威答案
            rd=1,  # 递归期望
            ra=1,  # 递归可用
            qd=q_packet.qd,
            an=DNSRR(
                rrname=q_packet.qd.qname,
                ttl=300,
                rdata="8.8.8.8",
                type="A"
            )
        )




if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="DNS Tunneling Server")
    parser.add_argument("-p", "--port", help="listening port", type=int, default=53)
    parser.add_argument("-i", "--ip", help="listening ipv4 address",type=str, default="0.0.0.0")

    args = parser.parse_args()

    # 创建并启动DNS隧道服务器
    server = DNSTunnelServer(listen_ip=args.ip, listen_port=args.port)
    try:
        server.start()
    except PermissionError:
        print("错误: 需要管理员权限来监听端口53")
    except KeyboardInterrupt:
        print("\n服务器已停止")
