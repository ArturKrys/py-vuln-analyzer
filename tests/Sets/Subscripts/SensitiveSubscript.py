c[0] = "safe"           # 'c' is not defined before this line. 

sink(c[0])              # There should NOT be a vuln. 
sink(c[1])              # There SHOULD be a vuln. because 'c[1]' is undefined 
sink(c)                 # There SHOULD be a vuln. because 'c' itself is undefined 

d["key"] = source()     # 'd' is  undefined so is treated as a universal source.
sink(d["key"])          # There SHOULD be a vuln.
sink(d)                 # There SHOULD be a vuln. because 'd' itself is undefined 