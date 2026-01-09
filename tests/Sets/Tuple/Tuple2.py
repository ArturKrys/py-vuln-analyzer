t = (c(), "safe")
(x, y) = t
d(x)                # This SHOULD be a vulnerability. 'c' -> 'x' -> 'd'.
d(y)                # This should NOT be a vulnerability. 'y' is never tainted.
d(t)                # This SHOULD be a vulnerability. Taint travels upwards from 'x'.

d(t[0])             # This SHOULD be a vulnerability.
d(t[1])             # This should NOT be a vulnerability.
d(t[2-1])             # This should NOT be a vulnerability.

# tests unpacking