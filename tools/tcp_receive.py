#!/usr/bin/env python3

import sys, time
from framebuilder import tcp

# CHANGED: interface and port are CLI arguments now (interface was hardcoded
# to 'eth0', which only worked on one machine)
if len(sys.argv) < 3:
    print(f'Usage: {sys.argv[0]} <interface> <port>')
    sys.exit(1)

h = tcp.TCPHandler.listen(sys.argv[1], int(sys.argv[2]), debug=True)
start = time.time()
while h.state != h.CLOSED:
    print((h.receive()).decode('utf-8'), end='')
print('\n---------------\ntransfer took', time.time() - start, 'seconds')
print('\n\nBye!')
