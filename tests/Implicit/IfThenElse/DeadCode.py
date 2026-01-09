# Statically False Condition
v1 = "safe"
if 1 == 2:
    v1 = source()
sink(v1)            # This should NOT be a vuln.

# Statically True Condition
if 10 > 5:
    v2 = "safe"
else:
    v2 = source()
sink(v2)            # This should NOT be a vuln.

# Dynamic Condition
if x == 1:
    v3 = source()
else:
    v3 = "safe"
sink(v3)            # This sould be a vulnerability, as the behaviour cannot be statically determined

# Also, an implicit vulnerability SHOULD happen because 'x' is undefined so it's treated as a source.