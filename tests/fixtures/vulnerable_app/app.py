from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

import requests
from flask import Flask, jsonify, request

app = Flask(__name__)
app.debug = True

HARDCODED_AWS_KEY = "AKIA1234567890ABCDEF"
DB_PATH = Path("users.db")


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    cursor.execute("INSERT OR IGNORE INTO users (id, username, password) VALUES (1, 'alice', 'password123')")
    cursor.execute("INSERT OR IGNORE INTO users (id, username, password) VALUES (2, 'bob', 'hunter2')")
    conn.commit()
    conn.close()


@app.route('/login', methods=['POST'])
def login() -> tuple[str, int] | tuple[dict[str, str], int]:
    username = request.form.get('username', '')
    password = request.form.get('password', '')

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    rows = cursor.execute(query).fetchall()
    conn.close()

    if rows:
        return jsonify({'status': 'ok'}), 200
    return jsonify({'status': 'invalid'}), 401


@app.route('/search')
def search() -> str:
    q = request.args.get('q', '')
    return f"<h1>Results for {q}</h1>"


@app.route('/api/user/<user_id>')
def get_user(user_id: str) -> tuple[dict[str, str], int]:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    row = cursor.execute(f"SELECT id, username FROM users WHERE id = {user_id}").fetchone()
    conn.close()
    if row is None:
        return {'error': 'not found'}, 404
    return {'id': str(row[0]), 'username': str(row[1])}, 200


@app.route('/fetch')
def fetch_url() -> tuple[dict[str, str], int]:
    url = request.args.get('url', 'http://example.com')
    response = requests.get(url, timeout=3)
    return {'content': response.text[:200]}, 200


@app.route('/hash', methods=['POST'])
def hash_password() -> tuple[dict[str, str], int]:
    value = request.form.get('password', '')
    hashed = hashlib.md5(value.encode('utf-8')).hexdigest()
    return {'md5': hashed}, 200


if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=9000)
