"""Минимальный SMTP-сервер для проверки отправки (сохраняет письмо в файл)."""
import socket, sys, threading
def serve(port, out):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port)); s.listen(1)
    c, _ = s.accept(); f = c.makefile("rb"); w = lambda t: c.sendall((t + "\r\n").encode())
    w("220 sink"); data = False; buf = []
    while True:
        line = f.readline()
        if not line: break
        if data:
            if line in (b".\r\n", b".\n"):
                data = False; open(out, "wb").write(b"".join(buf)); w("250 queued")
            else: buf.append(line)
            continue
        cmd = line.decode(errors="replace").strip().upper()
        if cmd.startswith("EHLO"): w("250-sink"); w("250 AUTH PLAIN LOGIN")
        elif cmd.startswith("AUTH"): w("235 ok")
        elif cmd == "DATA": data = True; w("354 go")
        elif cmd == "QUIT": w("221 bye"); break
        else: w("250 ok")
    c.close(); s.close()
if __name__ == "__main__": serve(int(sys.argv[1]), sys.argv[2])
