const child_process = require("child_process");
const fs = require("fs");
const crypto = require("crypto");

const API_TOKEN = "ghp_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8";

function getUser(req, pool) {
  const { id } = req.query;
  return pool.query(`SELECT * FROM users WHERE id = '${id}'`);
}

function runCmd(req) {
  const host = req.query.host;
  return child_process.exec("ping -c 1 " + host);
}

function runExpr(req) {
  return eval(req.body.code);
}

function renderBanner(req, el) {
  const msg = req.query.msg;
  el.innerHTML = "<b>" + msg + "</b>";
}

function readDoc(req, res) {
  const name = req.params.name;
  return fs.readFileSync("/var/docs/" + name, "utf8");
}

function fetchData(req) {
  const url = req.query.url;
  return fetch(url);
}

function weakHash(pw) {
  return crypto.createHash("md5").update(pw).digest("hex");
}

function mergePrefs(req, target) {
  return Object.assign(target, req.body);
}

function redirectUser(req, res) {
  return res.redirect(req.query.next);
}
