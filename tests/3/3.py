raw = get_data()
clean_1 = escape_html(raw)
clean_2 = escape_sql(clean_1)
db_save(clean_2)