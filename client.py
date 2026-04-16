import socket
import struct
import threading

from rsa import generate_keypair, pack_message, unpack_message


def _recv_all(sock, n):
    buf = b""
    while len(buf) < n:
        b = sock.recv(n - len(buf))
        if not b:
            return b""
        buf += b
    return buf


def _send_sized(sock, payload: bytes) -> None:
    """Один шматок даних: 4 байти довжини + тіло (TCP може розбити один recv — це виправляє)."""
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def _recv_sized(sock):
    head = _recv_all(sock, 4)
    if len(head) < 4:
        return None
    ln = struct.unpack("!I", head)[0]
    if ln > 65536:
        raise Exception("на етапі обміну ключами прийшло занадто довге повідомлення")
    body = _recv_all(sock, ln)
    if len(body) < ln:
        return None
    return body


def _send_frame(sock, data):
    """TCP — потік байтів; спочатку 4 байти довжини, потім повідомлення цілком."""
    sock.sendall(struct.pack("!I", len(data)) + data)


def _recv_frame(sock):
    head = _recv_all(sock, 4)
    if len(head) < 4:
        return None
    ln = struct.unpack("!I", head)[0]
    if ln > 8 * 1024 * 1024:
        raise Exception("від сервера прийшов занадто великий пакет")
    body = _recv_all(sock, ln)
    if len(body) < ln:
        return None
    return body


class Client:
    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.sock = None
        self.server_pub = None
        self.priv = None

    def run(self):
        name = input("Ваше ім'я: ").strip() or "користувач"
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.sock.connect((self.host, self.port))
        except Exception as e:
            print("Не вдалося підключитись до сервера:", e)
            return

        _send_sized(self.sock, name.encode("utf-8"))
        self.pub, self.priv = generate_keypair(128)
        blob = _recv_sized(self.sock)
        if blob is None:
            print("Сервер обірвав з'єднання ще до кінця обміну ключами.")
            return
        parts = blob.decode("utf-8").strip().split(",", 1)
        if len(parts) != 2:
            print("Від сервера прийшов не той формат ключа — потрібні два числа через кому (e,n).")
            return
        self.server_pub = (int(parts[0]), int(parts[1]))
        _send_sized(
            self.sock, f"{self.pub[0]},{self.pub[1]}".encode("utf-8")
        )
        print("Ключі є, можна писати. Кожен рядок після Enter — окреме повідомлення в чат.")

        threading.Thread(target=self.reader, daemon=True).start()
        self.writer()

    def reader(self):
        while True:
            raw = _recv_frame(self.sock)
            if raw is None:
                print("Сервер відключився — чат завершено.")
                break
            try:
                print(unpack_message(raw, self.priv))
            except Exception as e:
                print("Помилка при отриманні повідомлення:", e)

    def writer(self):
        while True:
            text = input()
            try:
                _send_frame(self.sock, pack_message(text, self.server_pub))
            except Exception as e:
                print("Не вийшло надіслати:", e)


if __name__ == "__main__":
    try:
        Client("127.0.0.1", 9001).run()
    except KeyboardInterrupt:
        raise SystemExit(0)
