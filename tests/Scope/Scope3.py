def make_taint():
    temp = source()
    sink(temp)

make_taint()
sink(temp)

# 'temp' should not exist at the global scope, so a vulnerability is caught
#   in line 6, not because of the tainted local 'temp' in line 2, but because
#   in line 6 'temp' it's an unknown variable. So the source of the second 
#   vuln. should be line 6, not line 2.