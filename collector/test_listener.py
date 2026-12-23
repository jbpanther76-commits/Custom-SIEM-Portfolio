import socket

HOST = "127.0.0.1"
PORT = 9999

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind((HOST, PORT))
server.listen()

print(f"Listening on port {PORT}...")

while True:
	client, address = server.accept()
	print(f"Connection received from {address}")

	data = client.recv(4096)

	if data:
	    print(data.decode(errors="ignore"))

	client.close()
