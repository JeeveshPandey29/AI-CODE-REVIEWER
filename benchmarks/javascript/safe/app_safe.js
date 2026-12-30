const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { execFile } = require("child_process");

const BASE_DIR = path.resolve("/var/docs");
const TOKEN = process.env.API_TOKEN;

function getUserSafe(id, pool) {
  return pool.query("SELECT id, name FROM users WHERE id = $1", [id]);
}

function pingSafe(host, cb) {
  return execFile("ping", ["-c", "1", host], cb);
}

function renderSafe(msg, el) {
  el.textContent = msg;
}

function readDocSafe(name) {
  const clean = path.basename(name);
  const full = path.resolve(BASE_DIR, clean);
  if (!full.startsWith(BASE_DIR + path.sep)) {
    throw new Error("Invalid path");
  }
  return fs.readFileSync(full, "utf8");
}

function hashSafe(pw) {
  return crypto.createHash("sha256").update(pw).digest("hex");
}
