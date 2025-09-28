import time
from typing import Callable

from scapy.packet import Packet

from encoding.base_encode import BaseEncodeStrategy
from encryption.encrypt_strategy import EncryptStrategy


class SessionData:
    """
    处理DNS隧道的数据包
    """

    def __init__(self, session_id:str, count:int,
                 encode_strategy: BaseEncodeStrategy = None,
                 encrypt_strategy:EncryptStrategy=None
                 ):
        self.session_id = session_id
        self.count = count
        self.payload_dict = dict()
        for i in range(self.count):
            self.payload_dict[i] = None
        self.__last_activity_time = time.time()
        # 策略模式，加密方式
        self.__encode_strategy = encode_strategy
        self.__encrypt_strategy = encrypt_strategy

    @property
    def encrypt_strategy(self):
        return self.__encrypt_strategy

    @encrypt_strategy.setter
    def encrypt_strategy(self, strategy):
        if not isinstance(strategy, EncryptStrategy):
            raise TypeError("Encrypt strategy must be an instance of EncryptStrategy")
        self.__encrypt_strategy = strategy

    def add_packet(self, seq: int, sub_payload):
        if seq not in self.payload_dict.keys():
            raise ValueError("Sequence number out of range")
        self.payload_dict[seq] = sub_payload
        self.__last_activity_time = time.time()
        return self.parser_data()

    def is_integrity(self):
        for seq, sub_payload in self.payload_dict.items():
            if not sub_payload:
                return False
        return True

    def get_last_activity_time(self):
        return self.__last_activity_time

    def get_assembly_data(self):
        # 提取出所有包的载荷部分
        encoded_datas = ''
        for seq, sub_payload in self.payload_dict.items():
            encoded_datas += sub_payload
        print(f"提取完整载荷：{encoded_datas}")
        return encoded_datas

    def parser_data(self):
        if not self.is_integrity():
            print("数据包未完整收到，不能完成解析操作")
            return None

        encoded_datas = self.get_assembly_data()
        # 解码
        if self.__encode_strategy:
            decoded_datas = self.__encode_strategy.decode(encoded_datas)
        else:
            decoded_datas = encoded_datas

        # 解密
        print(f"当前加密策略：{self.__encrypt_strategy}")
        if self.__encrypt_strategy:
            decrypted_datas = self.__encrypt_strategy.decrypt(decoded_datas)
        else:
            decrypted_datas = decoded_datas
        return decrypted_datas






