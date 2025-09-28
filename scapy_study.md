
# 函数

## sr1()与srp1()的区别

共同点：
1. 都是发送数据包，并监听返回的数据包。

不同点
sr1() - Send and Receive at Layer 3
- 工作层次：三层（网络层）操作
- 用途：发送三层包（如 IP 包）并等待一个回复
- 参数特点：不支持 iface 参数，自动选择网络接口
- 返回值：直接返回接收到的包（如 IP 层开始的包）

srp1() - Send and Receive at Layer 2
- 工作层次：二层（链路层）操作
- 用途：发送二层包（如 Ethernet 帧）并等待一个回复
- 参数特点：支持 iface 参数，可以指定网络接口（网卡的名称）
- 返回值：返回二元组 (sent_packet, received_packet)，都包含完整的链路层信息













