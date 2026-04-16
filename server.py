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
    """TCP не гарантує «одне повідомлення = один recv» — тому довжина, потім тіло."""
    sock.sendall(struct.pack("!I", len(data)) + data)


def _recv_frame(sock):
    head = _recv_all(sock, 4)
    if len(head) < 4:
        return None
    ln = struct.unpack("!I", head)[0]
    if ln > 8 * 1024 * 1024:
        raise Exception("пакет занадто великий — відмовляюсь читати")
    body = _recv_all(sock, ln)
    if len(body) < ln:
        return None
    return body


class Server:
    def __init__(self, port):
        self.host = "127.0.0.1"
        self.port = port
        self.clients = []
        self.names = {}
        self.pub_by_conn = {}
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    def start(self):
        self.sock.bind((self.host, self.port))
        self.sock.listen(50)
        self.pub, self.priv = generate_keypair(128)
        print("Готово. Сервер чекає підключень на порту", self.port)
        while True:
            conn, _ = self.sock.accept()
            nb = _recv_sized(conn)
            if nb is None:
                conn.close()
                continue
            name = nb.decode("utf-8")
            print(name, "підключається")
            self.tell_all(f"новий учасник приєднався: {name}")
            _send_sized(conn, f"{self.pub[0]},{self.pub[1]}".encode("utf-8"))
            kb = _recv_sized(conn)
            if kb is None:
                conn.close()
                continue
            try:
                parts = kb.decode("utf-8").strip().split(",", 1)
                if len(parts) != 2:
                    raise Exception("потрібні два числа через кому: e,n")
                self.pub_by_conn[conn] = (int(parts[0]), int(parts[1]))
            except Exception as e:
                print("Не зрозумів публічний ключ клієнта:", e)
                conn.close()
                continue
            self.names[conn] = name
            self.clients.append(conn)
            threading.Thread(target=self.client_loop, args=(conn,), daemon=True).start()

    def tell_all(self, text: str):
        for c in self.clients:
            pub = self.pub_by_conn.get(c)
            if not pub:
                continue
            try:
                _send_frame(c, pack_message(text, pub))
            except Exception:
                pass

    def client_loop(self, conn):
        try:
            while True:
                raw = _recv_frame(conn)
                if raw is None:
                    self.drop(conn)
                    return
                try:
                    msg = unpack_message(raw, self.priv)
                except Exception as e:
                    print("Не вдалось обробити повідомлення від клієнта:", e)
                    continue
                sender = self.names.get(conn, "?")
                line = f"{sender}: {msg}"
                print(line)
                for c in self.clients:
                    if c is conn:
                        continue
                    pub = self.pub_by_conn.get(c)
                    if not pub:
                        continue
                    try:
                        _send_frame(c, pack_message(line, pub))
                    except Exception as e:
                        print("Не вийшло передати повідомлення іншому учаснику:", e)
        except Exception as e:
            print("Щось зламалось під час роботи з клієнтом:", e)
            self.drop(conn)

    def drop(self, conn):
        self.pub_by_conn.pop(conn, None)
        name = self.names.pop(conn, "?")
        if conn in self.clients:
            self.clients.remove(conn)
        try:
            conn.close()
        except Exception:
            pass
        self.tell_all(f"учасник вийшов: {name}")


if __name__ == "__main__":
    Server(9001).start()
