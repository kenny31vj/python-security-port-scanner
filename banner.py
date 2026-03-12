import socket


def grab_banner(ip, puerto):

    try:

        s = socket.socket()
        s.settimeout(1)

        s.connect((ip, puerto))

        banner = s.recv(1024).decode().strip()

        s.close()

        return banner

    except:
        return "No banner detectado"