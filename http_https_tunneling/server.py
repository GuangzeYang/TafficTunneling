import ast
import socket
import ssl
import threading
import sys
import argparse

from base_class_tunneling.base_server import BaseTunnelingServer
from encoding.base_encode import Base64EncodeStrategy
from encryption.encrypt_strategy import XOREncryptStrategy


class HTTPTunnelingServer(BaseTunnelingServer):

    def __init__(self, listen_ip, listen_port, cert_path:str=None, private_key_path:str=None,
                 encode_strategy=Base64EncodeStrategy(), encrypt_strategy=XOREncryptStrategy("NJUPT")):
        # 使用本地IP作为监听地址，因为BaseTunnelingServer需要一个有效的IP地址
        super().__init__(listen_ip, encode_strategy, encrypt_strategy)
        self.listen_port = listen_port
        self.cert_path = cert_path
        self.private_key_path = private_key_path

    def receive_full_http_message(self, sock):
        """
        使用socket接收完整的HTTP报文。
        参数:
        sock: 已连接的socket对象。
        返回:
        完整的HTTP报文（字节串），如果接收失败则返回None。
        """
        try:
            # 1. 接收HTTP头
            header_data = b''
            while b'\r\n\r\n' not in header_data:
                chunk = sock.recv(4096)
                print(f"[-] Received HTTP header chunk:{chunk}")
                # if not chunk:
                #     return None, None  # 连接已关闭
                header_data += chunk
            print("[+] Received HTTP headers")
            # 将头和主体分离
            header_end_index = header_data.find(b'\r\n\r\n') + 4
            headers_raw = header_data[:header_end_index]
            body_data = header_data[header_end_index:]

            # 2. 解析头，找到Content-Length或Transfer-Encoding
            headers_str = headers_raw.decode('utf-8', 'ignore')
            headers = {}
            # 跳过第一行（请求行或状态行）
            lines = headers_str.split('\r\n')[1:]
            for line in lines:
                if ': ' in line:
                    key, value = line.split(': ', 1)
                    headers[key.strip().lower()] = value.strip()

            # 3. 根据头信息接收报文主体
            content_length = headers.get('content-length')
            if content_length:
                try:
                    body_length = int(content_length)
                    while len(body_data) < body_length:
                        chunk = sock.recv(4096)
                        if not chunk:
                            return None, None
                        body_data += chunk
                except ValueError as e:
                    print(f"[-]Content-Length无效: {e}")
                    # Content-Length无效，可能报文有问题
                    return None, None
            return headers, body_data.decode('utf-8', 'ignore')
        except Exception as e:
            print(f"接收HTTP报文时发生错误: {e}")
            return None

    def handle_client_message(self, header:dict,  body:str):
        if not body:
            return ""
        if "is_encode" in header and ast.literal_eval(header["is_encode"]):
            print("decoding body ...")
            body = self.get_encode_strategy().decode(body)
        if "is_encrypt" in header and ast.literal_eval(header["is_encrypt"]):
            print("decrypting body ...")
            body = self.get_encrypt_strategy().decrypt(body)
        return body

    def build_response(self, *,status_info:tuple[str, str]=("200", "OK"), message="",
                       is_encode=False, is_encrypt=False):
        """
        构造HTTP响应报文。
        参数:
        message: 服务器返回的消息。
        返回:
        完整的HTTP响应报文（字节串）。
        """
        response = f"HTTP/1.1 {status_info[0]} {status_info[1]}\r\nContent-Type: text/plain\r\n"
        if is_encode:
            message = self.get_encode_strategy().encode(message)
            response += "is_encode: True\r\n"
        if is_encrypt:
            message = self.get_encrypt_strategy().encrypt(message)
            response += "is_encrypt: True\r\n"

        # 添加header与body的分界
        response += "\r\n\r\n"
        response += message
        return response

    def start_listen(self):
        """启动HTTP/HTTPS隧道服务器"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0)
        sock.bind((self.listen_ip, self.listen_port))
        print(f"[*] HTTP/HTTPS server listening on {self.listen_ip}:{self.listen_port}...")
        sock.listen(5)
        print("[*] Waiting for clients...")
        while True:
            client_sock, addr = sock.accept()
            print(f"[+] Client connected: {addr}")
            try:
                # 升级为 SSL 套接字，进行TSL握手
                if all([self.cert_path, self.private_key_path]):
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.load_cert_chain(certfile=self.cert_path, keyfile=self.private_key_path)
                    client_sock = context.wrap_socket(client_sock, server_side=True)
                print("[+] SSL handshake complete")
                # 接收完整的HTTP报文
                header, body =self.receive_full_http_message(client_sock)
                print("[+] Received HTTP Header：", header)
                print(f"[+] Received HTTP Body：{body}")
                print("Handle body's message...")
                message = self.handle_client_message(header, body)
                print("message:", message)

                # 构造简单的 HTTP 响应
                # response = self.build_response()
                # client_sock.send(response.encode())

            except Exception as e:
                print(f"[!] Error: {e}")
            finally:
                client_sock.close()




if __name__ == "__main__":
    """
    http需要加密，https不需要，因为ssl证书自带加密
    """
    parser = argparse.ArgumentParser(description="HTTP/HTTPS Tunneling Server")
    parser.add_argument("-i", "--host", help="Listening host", default="0.0.0.0")
    parser.add_argument("-p", "--port", help="Listening port, default 443", type=int, default=443)
    parser.add_argument("-c", "--cert", help="Certificate Path", type=str, default=None)
    parser.add_argument("-k", "--key", help="private key Path", type=str, default=None)

    args = parser.parse_args()

    """主函数，启动代理服务器并循环监听连接"""
    print("Create Http Server...")
    server = HTTPTunnelingServer(args.host, args.port, args.cert, args.key)

    try:
        server.start_listen()
    except KeyboardInterrupt:
        print("\nProxy server shutting down.")
        sys.exit(0)