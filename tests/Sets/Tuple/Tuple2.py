t = (c(), "safe")
(x, y) = t
d(x)                # This SHOULD be a vulnerability. 'c' -> 'x' -> 'd'.
d(y)                # This should NOT be a vulnerability. 'y' is never tainted.         TODO
d(t)                # This SHOULD be a vulnerability. Taint travels upwards from 'x'.

# tests unpacking

# TODO: Confirmar isto