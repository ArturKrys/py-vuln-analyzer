secret = source()
public_accum = ""

while secret > 0:
    temp = 0
    while temp < 5:
        public_accum = public_accum + "X"
        temp = temp + 1
    secret = secret - 1

sink(public_accum)