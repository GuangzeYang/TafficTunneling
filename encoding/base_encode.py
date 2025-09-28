import abc
import base64
import binascii


class BaseEncodeStrategy(abc.ABC):
    """
    Base编码策略抽象基类
    定义Base编码策略的通用接口
    """

    @abc.abstractmethod
    def encode(self, data):
        """
        编码数据的抽象方法

        Args:
            data: 待编码的数据

        Returns:
            编码后的数据
        """
        pass

    @abc.abstractmethod
    def decode(self, data):
        """
        解码数据的抽象方法

        Args:
            data: 待解码的数据

        Returns:
            解码后的数据
        """
        pass


class Base16EncodeStrategy(BaseEncodeStrategy):
    """
    Base16编码策略实现类
    """

    def encode(self, data):
        if not isinstance(data, bytes):
            data = data.encode('utf-8')
        return base64.b16encode(data).decode('utf-8')

    def decode(self, data):
        if not isinstance(data, bytes):
            data = data.encode('utf-8')
        return base64.b16decode(data).decode('utf-8')


class Base32EncodeStrategy(BaseEncodeStrategy):
    """
    Base32编码策略实现类
    """

    def encode(self, data):
        if not isinstance(data, bytes):
            data = data.encode('utf-8')
        return base64.b32encode(data).decode('utf-8').replace('=', '')

    def decode(self, encoded_data):
        # 补充可能缺失的填充字符
        missing_padding = len(encoded_data) % 8
        if missing_padding:
            encoded_data += '=' * (8 - missing_padding)
        try:
            return base64.b32decode(encoded_data.encode('utf-8')).decode('utf-8')
        except:
            return base64.b32decode(encoded_data.encode('utf-8'))


class Base64EncodeStrategy(BaseEncodeStrategy):
    """
    Base64编码策略实现类
    """

    def encode(self, data):
        if isinstance(data, str):
            data = data.encode('utf-8')
        return base64.b64encode(data).decode('utf-8').replace('=', '')


    def decode(self, encoded_data):
        # 补充可能缺失的填充字符
        missing_padding = len(encoded_data) % 8
        if missing_padding:
            encoded_data += '=' * (8 - missing_padding)
        try:
            return base64.b64decode(encoded_data.encode('utf-8')).decode('utf-8')
        except:
            return base64.b64decode(encoded_data.encode('utf-8'))