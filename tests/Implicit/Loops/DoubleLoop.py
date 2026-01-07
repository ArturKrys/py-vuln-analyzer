limit = source()
i = 0
mid_val = 0

# Loop 1: Runs 'limit' times
while i < limit:
    mid_val = mid_val + 2
    i = i + 1

# Loop 2: Runs 'mid_val' times, which implicitly depends on 'limit'
j = 0
final_res = 0
while j < mid_val:
    final_res = final_res + 1
    j = j + 1

sink(final_res)