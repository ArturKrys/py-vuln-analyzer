secret = source()

def process():
    y = secret          # 'y' should become tainted
    sink(y)
    secret = "clean"    # Global 'secret' should stay tainted.
    sink(secret)        # Local 'secret' should be clean

process()
sink(secret)            # Global 'secret' should still be tainted