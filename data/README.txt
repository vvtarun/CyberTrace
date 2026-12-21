CyberTrace saves its local state in this folder.

devices.txt       Registered devices and allocated addresses
ip_pool.txt       First address and size of the configured pool
requests.txt      Pending and completed static-IP/database requests
network.txt       Graph nodes and explicitly configured connections
security_logs.txt Simulated events

The files are intentionally empty on first setup except network.txt, which
contains the sample graph. The program creates and updates the other files.
