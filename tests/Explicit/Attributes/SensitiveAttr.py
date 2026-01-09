c = "safe"
sink = c.good           # This SHOULD be a vulnerability, as c.good is uninitiated. Source should say good and the line.
c.bad = source()        # The whole object 'c' becomes tainted.
c.good = "safe"

sink = c                # This SHOULD be a vulnerabliity. Taint travels upwards from child to parent, but not down from parent to child
sink = c.good           # This should NOT be a vulnerability. Taint does NOT propagate horizontally.

d = "safe"
sink = d.source()       # This SHOULD be a vulnerability. 
