secret = source()
flag = False

if secret == "admin":       # 'secret' implicitly taints 'flag'
    flag = True
output = "safe"

if flag:                    # The tainted 'flag' now acts as a condition
    output = "leaked_data"

sink(output)