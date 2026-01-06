x = source()    # Global 'x' is TAINTED

def safe_zone():
    x = "safe"  # Local 'x' is clean
    sink(x)

safe_zone()
sink(x)         # Should be flagged due to tainted global 'x'