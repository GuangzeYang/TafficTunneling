import base64
import math
import uuid
import argparse
import ipaddress

from encoding.base_encode import Base64EncodeStrategy, Base32EncodeStrategy, BaseEncodeStrategy
from encryption.encrypt_strategy import XOREncryptStrategy, EncryptStrategy


class BaseTunnelingClient:

    def __init__(self, server_ip, encode_strategy:BaseEncodeStrategy,
                 encrypt_strategy:EncryptStrategy):
        self.server_ip = str(ipaddress.IPv4Address(server_ip))
        self.session_id = str(uuid.uuid4())[:8]  # 生成一个随机的会话ID
        self.__encode_strategy = encode_strategy
        self.__encrypt_strategy = encrypt_strategy

    def set_encode_strategy(self, encode_strategy:BaseEncodeStrategy):
        self.__encode_strategy = encode_strategy

    def get_encode_strategy(self) -> BaseEncodeStrategy:
        return self.__encode_strategy

    def set_encrypt_strategy(self, encrypt_strategy:EncryptStrategy):
        self.__encrypt_strategy = encrypt_strategy

    def get_encrypt_strategy(self) -> EncryptStrategy:
        return self.__encrypt_strategy


