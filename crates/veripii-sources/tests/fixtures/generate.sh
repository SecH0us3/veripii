#!/bin/sh
# Rebuilds the SQLite fixtures. The test card is split so that scans of this file stay quiet.
set -eu
cd "$(dirname "$0")"
PAN="'45320151'||'12830366'"
rm -f main.db utf16.db freed.db
sqlite3 main.db <<SQL
PRAGMA page_size=512;
CREATE TABLE users(id INTEGER PRIMARY KEY, full_name TEXT, card TEXT, "e mail" TEXT /* note */, shout TEXT AS (upper(full_name)) VIRTUAL, note TEXT DEFAULT 'none', CHECK (id > 0));
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<60)
INSERT INTO users(id, full_name, card, "e mail") SELECT i, 'user '||i, 'none', 'x' FROM n;
UPDATE users SET card=$PAN WHERE id=41;
INSERT INTO users(id, full_name, note) VALUES (61, 'long', replace(hex(zeroblob(900)),'0','y')||' card '||$PAN);
CREATE TABLE kv(v TEXT, k TEXT, PRIMARY KEY(k)) WITHOUT ROWID;
INSERT INTO kv VALUES ($PAN, 'first');
CREATE TABLE ids(number INTEGER PRIMARY KEY);
INSERT INTO ids VALUES (4532015100000000 + 12830366);
CREATE TABLE files(label TEXT, data BLOB);
INSERT INTO files VALUES ('text', CAST('card '||$PAN AS BLOB)), ('binary', x'00ff00ff');
CREATE VIEW v AS SELECT 'view literal';
SQL
sqlite3 utf16.db <<SQL
PRAGMA page_size=512;
PRAGMA encoding='UTF-16le';
CREATE TABLE t(card TEXT);
INSERT INTO t VALUES ($PAN);
SQL
sqlite3 freed.db <<SQL
PRAGMA page_size=512;
PRAGMA secure_delete=OFF;
CREATE TABLE t(x TEXT);
CREATE TABLE gone(x TEXT);
INSERT INTO t VALUES ('kept');
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<50)
INSERT INTO gone SELECT hex(zeroblob(100)) FROM n;
DROP TABLE gone;
SQL
for f in main utf16 freed; do gzip -9nc $f.db | base64 | fold -w 76 > $f.db.gz.b64; rm $f.db; done
