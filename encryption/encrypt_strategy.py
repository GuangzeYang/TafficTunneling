
import abc
import base64
import hashlib


class EncryptStrategy(abc.ABC):
    """
    加密策略抽象基类
    定义加密解密策略的通用接口
    """

    def __init__(self, key):
        self.key = key
        self.name = 'Unknown'

    @abc.abstractmethod
    def encrypt(self, data):
        """
        加密数据的抽象方法

        Args:
            data: 待加密的数据

        Returns:
            加密后的数据
        """
        pass

    @abc.abstractmethod
    def decrypt(self, data):
        """
        解密数据的抽象方法

        Args:
            data: 待解密的数据

        Returns:
            解密后的数据
        """
        pass


class CaesarEncryptStrategy(EncryptStrategy):
    """
    凯撒密码策略实现类
    """

    def __init__(self, key=3):
        """
        初始化凯撒密码策略

        Args:
            key: 位移量，默认为3
        """
        super().__init__(key)

    def encrypt(self, data):
        """
        使用凯撒密码加密数据

        Args:
            data: 待加密的字符串数据

        Returns:
            凯撒密码加密后的数据
        """
        if not isinstance(data, str):
            data = str(data)

        result = ""
        for char in data:
            if char.isalpha():
                # 处理字母字符
                ascii_offset = ord('A') if char.isupper() else ord('a')
                result += chr((ord(char) - ascii_offset + self.key) % 26 + ascii_offset)
            else:
                # 非字母字符保持不变
                result += char
        return result

    def decrypt(self, data):
        """
        使用凯撒密码解密数据

        Args:
            data: 待解密的字符串数据

        Returns:
            凯撒密码解密后的数据
        """
        if not isinstance(data, str):
            data = str(data)

        result = ""
        for char in data:
            if char.isalpha():
                # 处理字母字符
                ascii_offset = ord('A') if char.isupper() else ord('a')
                result += chr((ord(char) - ascii_offset - self.key) % 26 + ascii_offset)
            else:
                # 非字母字符保持不变
                result += char
        return result


class XOREncryptStrategy(EncryptStrategy):
    """
    XOR加密策略实现类
    """

    def __init__(self, key, name:str = 'XOR'):
        super().__init__(key)
        self.name = name

    def encrypt(self, data):
        """
        使用XOR加密数据
        Args:
            data: 待加密的数据
        Returns:
            XOR加密后的数据（Base64编码）
        """

        if not isinstance(data, bytes):
            data = data.encode('utf-8')

        if not isinstance(self.key, bytes):
            key = self.key.encode('utf-8')
        else:
            key = self.key

        encrypted = bytearray()
        for i in range(len(data)):
            encrypted.append(data[i] ^ key[i % len(key)])

        return encrypted.decode('utf-8')

    def decrypt(self, data):
        """
        使用XOR解密数据
        Args:
            data: 待解密的数据（Base64编码）
        Returns:
            XOR解密后的数据
        """

        if not isinstance(data, bytes):
            data = data.encode('utf-8')
        if not isinstance(self.key, bytes):
            key = self.key.encode('utf-8')
        else:
            key = self.key

        decrypted = bytearray()
        for i in range(len(data)):
            decrypted.append(data[i] ^ key[i % len(key)])

        return decrypted.decode('utf-8')