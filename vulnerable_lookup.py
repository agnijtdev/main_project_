import sqlite3


def find_user(username):
    connection = sqlite3.connect("users.db")
    cursor = connection.cursor()

    # Intentionally vulnerable: SQL query uses string interpolation.
    query = f"SELECT username, role FROM users WHERE username = '{username}'"

    cursor.execute(query)
    result = cursor.fetchall()

    connection.close()
    return result