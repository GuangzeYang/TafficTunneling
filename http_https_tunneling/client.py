import socket
import ssl
import sys
import argparse

from base_class_tunneling.base_client import BaseTunnelingClient
from encoding.base_encode import Base64EncodeStrategy
from encryption.encrypt_strategy import XOREncryptStrategy


class HTTPTunnelingClient(BaseTunnelingClient):
    def __init__(self, target_host, target_port,  is_encode, is_encrypt, cert_path:str=None,
                 encode_strategy=Base64EncodeStrategy(), encrypt_strategy=XOREncryptStrategy("NJUPT")):
        super().__init__(target_host, encode_strategy, encrypt_strategy)
        self.target_port = target_port
        self.is_encode = is_encode
        self.is_encrypt = is_encrypt
        self.cert_path = cert_path

    def build_request_message(self, *, method="GET", message=""):
        """
        构建HTTP请求
        """
        # 加密 & 编码
        if self.is_encode:
            message = self.get_encode_strategy().encode(message)
        if self.is_encrypt:
            message = self.get_encrypt_strategy().encrypt(message)

        # 构建HTTP请求头
        request = f"{method} / HTTP/1.1\r\n"
        request += f"Host: {self.server_ip}\r\n"
        request += f"Content-Length: {len(message)}\r\n"
        request += f"Content-Type: text/plain\r\n"
        request += f"Connection: close\r\n"
        request += f"is_encode: {self.is_encode}\r\n"
        request += f"is_encrypt: {self.is_encrypt}\r\n"
        request += f"\r\n\r\n"

        # 添加消息体
        request += message
        return request

    def send_data(self, data):
        """
        通过HTTP隧道发送数据
        """
        sock = socket.create_connection((self.server_ip, self.target_port))
        if self.cert_path:
            # 创建 SSL 上下文
            context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
            # 加载服务端的证书，作为“可信 CA”
            context.load_verify_locations(self.cert_path)
            # 强制要求验证服务端证书
            context.verify_mode = ssl.CERT_REQUIRED
            context.check_hostname = False  # 如果你要做域名验证，可以改成 True 并保证 CN/SAN 匹配

            # 建立 TCP 连接
            sock = context.wrap_socket(sock, server_hostname=self.server_ip)
        http_message = self.build_request_message(message=data)
        print("[*] Sending request to server:")
        print(http_message)
        sock.send(http_message.encode("utf-8", errors='ignore'))
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="HTTP/HTTPS Tunneling Client")
    parser.add_argument("-th", "--target-host", help="Target server hostname", default="www.google.com")
    parser.add_argument("-tp", "--target-port", help="Target server port", type=int, default=443)
    parser.add_argument("-m", "--message", help="Message to send through tunnel")
    parser.add_argument("-c", "--cert-path", help="SSL certificate path, enable https if specify the path")
    parser.add_argument("-e", "--is-encode", type=bool, default=False, help="bool, True is encode")
    parser.add_argument("-r", "--is-encrypt", type=bool, default=False,help="bool, True is encrypt")

    args = parser.parse_args()

    # 创建客户端实例
    client = HTTPTunnelingClient(args.target_host, args.target_port, args.is_encode, args.is_encrypt, args.cert_path)
    print("-" * 50)
    client.send_data(args.message)
