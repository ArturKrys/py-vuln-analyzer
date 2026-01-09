secret = source()
packet = [1, 2, secret] 
send(packet)

send(packet[2])             # This should be a vuln.
send(packet[0])             # This should NOT be a vuln.
send(packet[1-1])           # This should NOT be a vuln.

# For testing Lists