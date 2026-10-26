from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)


def init_db():
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE IF NOT EXISTS accounts (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    cursor.execute("DELETE FROM accounts")
    cursor.execute("INSERT INTO accounts (username, role) VALUES ('alice', 'developer')")
    cursor.execute("INSERT INTO accounts (username, role) VALUES ('admin', 'superadmin')")
    conn.commit()
    conn.close()


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "healthy"}), 200


@app.route("/user", methods=["GET"])
def get_user():
    username = request.args.get("username", "")
    if not username:
        return jsonify({"error": "Missing username"}), 400

    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # Pull Request addition: User lookup endpoint
    query = f"SELECT username, role FROM accounts WHERE username = '{username}'"
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()

    if user:
        return jsonify({"username": user[0], "role": user[1]}), 200
    return jsonify({"error": "not found"}), 404


if __name__ == "__main__":
    init_db()
    app.run(port=5000)
