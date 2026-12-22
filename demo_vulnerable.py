import subprocess, hashlib, pickle

DEBUG = True
db_password = "demo-only-not-real-123"

def run(user_input, cursor, blob):
    subprocess.run("ping " + user_input, shell=True)
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_input}'")
    pickle.loads(blob)
    return eval(user_input)
