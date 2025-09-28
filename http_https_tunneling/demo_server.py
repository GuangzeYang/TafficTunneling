import socket

import socket
import ssl

def run_https_server():
    server_cert = "server.crt"
    server_key = "server.key"

    # 创建 TCP 套接字
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0)
    sock.bind(("192.168.95.154", 80))
    sock.listen(5)
    print("[*] HTTPS server listening on port 8443...")

    # 创建 SSL 上下文
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=server_cert, keyfile=server_key)

    while True:
        client_sock, addr = sock.accept()
        print(f"[+] Client connected: {addr}")

        try:
            # 升级为 SSL 套接字
            ssl_sock = context.wrap_socket(client_sock, server_side=True)

            # 接收数据
            data = ssl_sock.recv(4096).decode()
            print("[*] Received:")
            print(data)

            # 构造简单的 HTTP 响应
            response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nHello HTTPS!"
            ssl_sock.send(response.encode())

        except Exception as e:
            print(f"[!] Error: {e}")
        finally:
            ssl_sock.close()

if __name__ == "__main__":
    run_https_server()
