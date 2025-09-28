import ipaddress
import copy
import threading
import time
from data_model.session_data import SessionData
from encoding.base_encode import BaseEncodeStrategy
from encryption.encrypt_strategy import EncryptStrategy


class BaseTunnelingServer:
    def __init__(self, listen_ip, encode_strategy:BaseEncodeStrategy,
                 encrypt_strategy:EncryptStrategy):
        self.listen_ip = str(ipaddress.IPv4Address(listen_ip))
        self.session_timeout = 300  # 会话超时时间(秒)
        self.__clear_running = False
        self.__session_mapping_payload = dict()
        self.__session_lock = threading.Lock()
        self.__encode_strategy = encode_strategy
        self.__encrypt_strategy = encrypt_strategy

    def start_listen(self):
        pass

    def set_encode_strategy(self, encode_strategy:BaseEncodeStrategy):
        self.__encode_strategy = encode_strategy

    def get_encode_strategy(self) -> BaseEncodeStrategy:
        return self.__encode_strategy

    def set_encrypt_strategy(self, encrypt_strategy:EncryptStrategy):
        self.__encrypt_strategy = encrypt_strategy

    def get_encrypt_strategy(self) -> EncryptStrategy:
        return self.__encrypt_strategy

    def get_session_mapping_payload(self) ->  dict:
        return copy.deepcopy(self.__session_mapping_payload)

    def add_packet_to_session(self, session_info, payload):
        # 如果当前会话没有被保存则创建新会话的数据对象，并且将payload添加到对应序号中
        self.__session_lock.acquire()
        session_id, count, seq = session_info[:-4], int(session_info[-4:-2]), int(session_info[-2:])
        if session_id not in self.__session_mapping_payload:
            encode_strategy = self.get_encode_strategy()
            encrypt_strategy = self.get_encrypt_strategy()
            self.__session_mapping_payload[session_id] = SessionData(session_id, count, encode_strategy, encrypt_strategy)
        # 将残片数据保存,如果数据包完整，则打印数据包的内容
        parse_data = self.__session_mapping_payload[session_id].add_packet(seq, payload)
        self.__session_lock.release()
        return parse_data

    def start_session_cleanup_worker(self):
        """定期清理会话的工作线程"""
        # 启动会话清理线程
        self.__clear_running = True
        cleanup_thread = threading.Thread(target=self.__session_cleanup_worker, daemon=True)
        cleanup_thread.start()
        pass

    def finish_session_cleanup_worker(self):
        self.__clear_running = False
        pass

    def __session_cleanup_worker(self):
        """会话清理线程"""
        while self.__clear_running:
            time.sleep(60)  # 每分钟检查一次
            current_time = time.time()
            expired_sessions = []

            for session_id, session_data_obj in self.__session_mapping_payload.items():
                if current_time - session_data_obj.get_last_activity_time() > self.session_timeout:
                    expired_sessions.append(session_id)
            # 清理
            self.__session_lock.acquire()
            for session_id in expired_sessions:
                self.__session_mapping_payload.pop(session_id)
            self.__session_lock.release()
        pass

