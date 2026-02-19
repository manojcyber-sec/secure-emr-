import sqlite3

conn = sqlite3.connect("database.db")
c = conn.cursor()

# Users table
c.execute("""
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password BLOB,
    role TEXT
)
""")

# Patients table
c.execute("""
CREATE TABLE patients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    age INTEGER,
    diagnosis TEXT,
    prescription TEXT,
    last_modified_by TEXT,
    signature TEXT
)
""")

conn.commit()
conn.close()

print("Database Created Successfully")
