"""
Tiny sample web app for Week 1 threat modeling.
You will NOT exploit this in Week 1 — you will draw a data-flow diagram
and apply STRIDE to its components (web client, app, SQLite DB, /upload).
"""
from flask import Flask, request, jsonify, send_from_directory
from werkzeug.utils import secure_filename
import os
import secrets
import sqlite3

app = Flask(__name__)
DB = "notes.db"
UPLOAD_DIR = "uploads"
ALLOWED_UPLOAD_EXTENSIONS = {".txt"}
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
os.makedirs(UPLOAD_DIR, exist_ok=True)

def init_db():
    con = sqlite3.connect(DB)
    con.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, body TEXT)")
    con.commit(); con.close()

@app.route("/notes", methods=["GET", "POST"])
def notes():
    con = sqlite3.connect(DB)
    if request.method == "POST":
        owner = request.json.get("owner", "anon")
        body = request.json.get("body", "")
        con.execute("INSERT INTO notes (owner, body) VALUES (?, ?)", (owner, body))
        con.commit()
    rows = con.execute("SELECT id, owner, body FROM notes").fetchall()
    con.close()
    return jsonify(rows)

@app.route("/upload", methods=["POST"])
def upload():
    f = request.files.get("file")
    if f is None or not f.filename:
        return {"error": "a file is required"}, 400

    original_name = f.filename
    canonical_name = secure_filename(original_name)
    if not canonical_name or canonical_name != original_name:
        return {"error": "invalid filename"}, 400

    extension = os.path.splitext(canonical_name)[1].lower()
    if extension not in ALLOWED_UPLOAD_EXTENSIONS:
        return {"error": "file type not allowed"}, 415

    # The client-controlled name is metadata only. Generate the path component
    # on the server so traversal, collisions, and overwrite-by-name disappear.
    stored_name = f"{secrets.token_hex(16)}{extension}"
    upload_root = os.path.abspath(UPLOAD_DIR)
    destination = os.path.abspath(os.path.join(upload_root, stored_name))
    if os.path.commonpath([upload_root, destination]) != upload_root:
        return {"error": "invalid destination"}, 400

    f.save(destination)
    return {"saved": stored_name}, 201

@app.route("/files/<name>")
def files(name):
    return send_from_directory(UPLOAD_DIR, name)

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
