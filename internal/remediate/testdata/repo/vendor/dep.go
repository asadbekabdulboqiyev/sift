package dep

func f(db *sql.DB, id string) { db.Query("SELECT * FROM t WHERE id = " + id) }
