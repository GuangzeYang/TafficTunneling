from scapy.arch.windows import get_windows_if_list


def find_iface_name(target_ip):
    """
    根据目标 IP 找到对应的网卡名
    :param target_ip: 目标 IP
    :return: 网卡名
    """
    iface_name = None
    print(f"目标IP：{target_ip}")
    for iface in get_windows_if_list():
        ipv4_addr =iface_ips[1] if len(iface_ips:=iface.get("ips"))>1 else None
        print("正在检查IP:", ipv4_addr)
        if ipv4_addr and ipv4_addr == target_ip:
            iface_name = iface["name"]  # 这是 sniff 可用的名字
            print("找到接口:", iface)
            break
    return iface_name
