import socket

http_message = """\
POST / HTTP/1.1\r
Host: 192.168.95.200\r
Content-Length: 5\r
Content-Type: application/x-www-form-urlencoded\r
Connection: close\r
\r
12345
"""

if __name__ == '__main__':
    target_ip = "192.168.95.154"
    target_port = 80
    print("创建套接字")
    socket_obj = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    print("连接指定地址")
    socket_obj.connect((target_ip, target_port))
    print("发送数据")
    socket_obj.send(http_message.encode())
    print("完成")
    pass