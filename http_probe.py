import socket

def http_probe(ip, puerto):

    try:

        s = socket.socket()
        s.settimeout(2)

        s.connect((ip, puerto))

        request = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\n\r\n"

        s.send(request.encode())

        response = s.recv(4096).decode(errors="ignore")

        s.close()

        for line in response.split("\n"):

            if "Server:" in line:
                return line.strip()

        return "HTTP servicio detectado"

    except:
        return "No HTTP response"