import socket
import sys
from pathlib import Path


def serve(port: int, out: str):
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", port))
        server.listen(1)
        client, _ = server.accept()
        with client, client.makefile("rb") as stream:
            client.sendall(b"220 sink\r\n")
            messages = bytearray()
            for line in stream:
                command = line.strip().upper()
                if command.startswith(b"EHLO"):
                    client.sendall(b"250-sink\r\n250 AUTH PLAIN LOGIN\r\n")
                elif command.startswith(b"AUTH"):
                    client.sendall(b"235 ok\r\n")
                elif command == b"DATA":
                    client.sendall(b"354 go\r\n")
                    for chunk in stream:
                        if chunk in (b".\r\n", b".\n"):
                            Path(out).write_bytes(messages)
                            client.sendall(b"250 queued\r\n")
                            break
                        messages.extend(chunk)
                elif command == b"QUIT":
                    client.sendall(b"221 bye\r\n")
                    break
                else:
                    client.sendall(b"250 ok\r\n")


if __name__ == "__main__":
    serve(int(sys.argv[1]), sys.argv[2])
