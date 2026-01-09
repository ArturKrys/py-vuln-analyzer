a = c()
b = "safe"
t = (a, b)
d(t)            # This SHOULD be a vulnerability. Taint travels upwards from 'a'.
d(b)            # This should NOT be a vulnerability. Taint does NOT travel horizontally.
