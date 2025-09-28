import socket
import ssl

def run_https_client():
    server_host = "192.168.95.154"
    server_port = 443

    # 创建 SSL 上下文
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)

    # 加载服务端的证书，作为“可信 CA”
    context.load_verify_locations("server.crt")

    # 强制要求验证服务端证书
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = False  # 如果你要做域名验证，可以改成 True 并保证 CN/SAN 匹配

    # 建立 TCP 连接
    sock = socket.create_connection((server_host, server_port))

    # 升级为 SSL
    ssl_sock = context.wrap_socket(sock, server_hostname=server_host)

    # 发送 HTTPS 请求
    request = "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n".format(server_host)
    ssl_sock.send(request.encode())

    # 接收响应
    response = ssl_sock.recv(4096).decode()
    print("[*] Response from server:")
    print(response)

    ssl_sock.close()

if __name__ == "__main__":
    run_https_client()
