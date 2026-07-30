#!/usr/bin/env python3
import socket
import struct
import sys

def send_command(host, port, cmd):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect((host, port))
    cmd_bytes = cmd.encode('utf-8')
    s.sendall(struct.pack('>I', len(cmd_bytes)) + cmd_bytes)
    raw_len = s.recv(4)
    if len(raw_len) < 4:
        print("[-] 无返回数据")
        s.close()
        return
    out_len = struct.unpack('>I', raw_len)[0]
    output = b''
    while len(output) < out_len:
        chunk = s.recv(4096)
        if not chunk:
            break
        output += chunk
    s.close()
    print(output.decode('utf-8', errors='replace'))

if __name__ == '__main__':
    if len(sys.argv) < 4:
        print("用法: python3 client.py <host> <port> <command>")
        sys.exit(1)
    send_command(sys.argv[1], int(sys.argv[2]), sys.argv[3])