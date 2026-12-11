#!/usr/bin/env python3

import socket
import threading
import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

import paramiko

# Settings
HOST = "0.0.0.0"          # listen on all interfaces
SSH_PORT = 2222           # 2222 so it does not clash with the VM's real SSH on 22
WEB_PORT = 8080
LOG_FILE = "honeypot_log.txt"

DECOY_PORTS = {
    21: "220 FTP Server ready\r\n",
    23: "Ubuntu 20.04 LTS\r\nlogin: ",
    25: "220 mail.example.local ESMTP Postfix\r\n",
    3306: "5.7.33-0ubuntu0.18.04.1\r\n",
    5900: "RFB 003.008\n",
}

log_lock = threading.Lock()


# Logging
def log(service, source_ip, message):
    """Write one line to the screen and to the log file."""
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{now}] [{service}] {source_ip} - {message}"
    with log_lock:  # only one thread writes at a time
        print(line)
        with open(LOG_FILE, "a") as f:
            f.write(line + "\n")


# Fake SSH
HOST_KEY = paramiko.RSAKey.generate(2048)  # made fresh each run

FAKE_OUTPUT = {
    "whoami": "root",
    "pwd": "/root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "ls": "backup.tar.gz  notes.txt  passwords.txt",
    "uname -a": "Linux webserver 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
}


def fake_command_output(cmd):
    cmd = cmd.strip()
    if cmd in FAKE_OUTPUT:
        return FAKE_OUTPUT[cmd]
    if cmd.startswith("cat "):
        return cmd + ": Permission denied"
    return "bash: " + cmd + ": command not found"


class FakeSSHServer(paramiko.ServerInterface):
    def __init__(self, ip):
        self.ip = ip
        self.shell_event = threading.Event()
        self.exec_command = None

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        log("SSH", self.ip, f"LOGIN ATTEMPT user='{username}' password='{password}' -> accepted")
        return paramiko.AUTH_SUCCESSFUL  # accept anything

    def check_channel_pty_request(self, channel, term, width, height, pw, ph, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.shell_event.set()
        return True

    def check_channel_exec_request(self, channel, command):
        self.exec_command = command.decode(errors="replace")
        self.shell_event.set()
        return True


def run_fake_shell(chan, ip):
    """Very small fake shell: read a line, log it, print a canned answer."""
    chan.send("Welcome to Ubuntu 20.04 LTS\r\n")
    prompt = "root@webserver:~# "
    chan.send(prompt)
    line = ""
    while True:
        data = chan.recv(1024)
        if not data:
            break
        for ch in data.decode(errors="replace"):
            if ch in "\r\n":
                chan.send("\r\n")
                if line.strip() == "exit":
                    return
                if line.strip():
                    log("SSH", ip, f"COMMAND '{line.strip()}'")
                    chan.send(fake_command_output(line) + "\r\n")
                chan.send(prompt)
                line = ""
            elif ch in "\x7f\x08":  # backspace
                if line:
                    line = line[:-1]
                    chan.send("\b \b")
            else:
                line += ch
                chan.send(ch)  # echo the typed character


def handle_ssh_client(client, addr):
    ip = addr[0]
    log("SSH", ip, "connection opened")
    transport = None
    try:
        transport = paramiko.Transport(client)
        transport.add_server_key(HOST_KEY)
        server = FakeSSHServer(ip)
        transport.start_server(server=server)
        chan = transport.accept(20)
        if chan is None:
            return
        server.shell_event.wait(10)
        if server.exec_command:
            log("SSH", ip, f"EXEC COMMAND '{server.exec_command}'")
            chan.send(fake_command_output(server.exec_command) + "\r\n")
        else:
            run_fake_shell(chan, ip)
        chan.close()
    except Exception as e:
        log("SSH", ip, f"session ended ({e})")
    finally:
        if transport:
            transport.close()
        log("SSH", ip, "connection closed")


def ssh_listener():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, SSH_PORT))
    server.listen(20)
    print(f"Fake SSH listening on port {SSH_PORT}")
    while True:
        client, addr = server.accept()
        threading.Thread(target=handle_ssh_client, args=(client, addr), daemon=True).start()


# Fake website
LOGIN_PAGE = """<html><head><title>Admin Portal</title></head>
<body style="font-family:sans-serif;text-align:center;margin-top:80px">
<h2>Company Admin Portal</h2>
<p>{message}</p>
<form method="POST" action="/login">
Username: <input type="text" name="username"><br><br>
Password: <input type="password" name="password"><br><br>
<input type="submit" value="Log in">
</form></body></html>"""


class FakeWebHandler(BaseHTTPRequestHandler):
    def send_page(self, message=""):
        body = LOGIN_PAGE.format(message=message).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        ip = self.client_address[0]
        agent = self.headers.get("User-Agent", "none")
        log("WEB", ip, f"GET {self.path} (User-Agent: {agent})")
        self.send_page()  # every path shows the login page

    def do_POST(self):
        ip = self.client_address[0]
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode(errors="replace")
        fields = parse_qs(body)
        user = fields.get("username", [""])[0]
        pw = fields.get("password", [""])[0]
        log("WEB", ip, f"LOGIN ATTEMPT user='{user}' password='{pw}' -> rejected")
        self.send_page("Invalid username or password.")

    def log_message(self, format, *args):
        pass  # turn off the default console logging


def web_listener():
    httpd = HTTPServer((HOST, WEB_PORT), FakeWebHandler)
    print(f"Fake website listening on port {WEB_PORT}")
    httpd.serve_forever()


# Decoy ports
def handle_decoy(client, addr, port, banner):
    ip = addr[0]
    log("DECOY", ip, f"connection to port {port}")
    try:
        client.settimeout(5)
        client.send(banner.encode())
        data = client.recv(1024)
        if data:
            log("DECOY", ip, f"port {port} received data: {data[:200]!r}")
    except Exception:
        pass  # timeouts and resets are normal here
    finally:
        client.close()


def decoy_listener(port, banner):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind((HOST, port))
    except OSError as e:
        print(f"Could not open decoy port {port}: {e} (need sudo for ports below 1024?)")
        return
    server.listen(20)
    print(f"Decoy port {port} open")
    while True:
        client, addr = server.accept()
        threading.Thread(target=handle_decoy, args=(client, addr, port, banner), daemon=True).start()


# Main
def main():
    log("SYSTEM", "-", "honeypot started")
    threading.Thread(target=ssh_listener, daemon=True).start()
    threading.Thread(target=web_listener, daemon=True).start()
    for port, banner in DECOY_PORTS.items():
        threading.Thread(target=decoy_listener, args=(port, banner), daemon=True).start()

    try:
        while True:
            threading.Event().wait(1)  # keep the main thread alive
    except KeyboardInterrupt:
        log("SYSTEM", "-", "honeypot stopped")


if __name__ == "__main__":
    main()
