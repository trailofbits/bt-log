"""SQLite proof archive and durable one-batch journal for a single-writer log."""
import base64
import hashlib
import json
import sqlite3
import subprocess
from contextlib import contextmanager, closing
from pathlib import Path
import fcntl

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def b64(s):
    return base64.b64decode(s, validate=True)


def checkpoint(raw, verifier):
    name, hint, key = verifier.split('+', 2)
    body, sigs = raw.split(b'\n\n', 1)
    origin, size, root = body.splitlines()[:3]
    key = b64(key)
    if origin.decode() != name or key[:1] != b'\x01' or len(key) != 33:
        raise ValueError('wrong checkpoint origin or note key type')
    for line in sigs.decode().splitlines():
        mark, signer, sig = line.split(' ')
        sig = b64(sig)
        if mark == '—' and signer == name and sig[:4].hex() == hint:
            Ed25519PublicKey.from_public_bytes(key[1:]).verify(sig[4:], body + b'\n')
            return int(size), b64(root)
    raise ValueError('missing log signature')


def verified_path(payload, index, size, hashes, root):
    """Verify the RFC 6962 path against the exact Go pypi.Entry.Marshal leaf."""
    leaf = 'pypi-transparency/v1\n{}\n{}'.format(payload['checksum'], payload['filename'])
    if pub := payload.get('publisher'):
        leaf += '\npublisher {} {}'.format(pub['issuer'], pub['subject'])
    h = hashlib.sha256(b'\0' + leaf.encode()).digest()
    n, last = index, size - 1
    packed = bytearray()
    for encoded in hashes:
        sibling = b64(encoded)
        if not last or len(sibling) != 32:
            raise ValueError('invalid inclusion path')
        if n & 1 or n == last:
            h = hashlib.sha256(b'\x01' + sibling + h).digest()
            while n and not n & 1:
                n >>= 1
                last >>= 1
        else:
            h = hashlib.sha256(b'\x01' + h + sibling).digest()
        packed.extend(sibling)
        n >>= 1
        last >>= 1
    if last or h != root:
        raise ValueError('proof does not match signed root')
    return bytes(packed)


@contextmanager
def open_archive(path, verifier, source):
    if Path(path).resolve() == Path(source).resolve() or (Path(path).exists() and Path(path).samefile(source)):
        raise ValueError('proof DB must be separate from ingestion DB')
    with open(str(path) + '.lock', 'a') as lock, closing(sqlite3.connect(path)) as db:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db.execute('PRAGMA synchronous=FULL')
        db.executescript('''
            CREATE TABLE IF NOT EXISTS identity(id INTEGER PRIMARY KEY CHECK(id=1), verifier TEXT, source TEXT);
            CREATE TABLE IF NOT EXISTS checkpoints(size INTEGER PRIMARY KEY, note BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS proofs(idx INTEGER PRIMARY KEY, filename TEXT NOT NULL,
                digest TEXT NOT NULL, size INTEGER NOT NULL, path BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY CHECK(id=1), first_idx INTEGER, manifest TEXT);
            CREATE TABLE IF NOT EXISTS progress(id INTEGER PRIMARY KEY CHECK(id=1), upload_time TEXT, filename TEXT);
        ''')
        with db:
            identity = (verifier, str(Path(source).resolve()))
            db.execute('INSERT OR IGNORE INTO identity VALUES(1,?,?)', identity)
            if db.execute('SELECT verifier,source FROM identity').fetchone() != identity:
                raise ValueError('archive belongs to another log or ingestion database')
        yield db


def save_batch(db, first, manifest, raw, results, verifier):
    size, root = checkpoint(raw, verifier)
    if size != first + len(manifest) or len(results) != len(manifest):
        raise ValueError('incomplete batch or unexpected tree size; leaving pending manifest')
    with db:
        db.execute('INSERT INTO checkpoints VALUES(?,?)', (size, raw))
        for p, _ in manifest:
            idx, path = results[p['filename']]
            if not first <= idx < size:
                raise ValueError('index outside pending range')
            packed = verified_path(p, idx, size, path, root)
            db.execute('INSERT INTO proofs VALUES(?,?,?,?,?)',
                       (idx, p['filename'], p['checksum'].removeprefix('sha256:'), size, packed))


def recover(args, first, count):
    # No POST on recovery, even when the published tree is short: an earlier
    # request may still be integrating. Do not retry an uncertain append.
    proc = subprocess.run([args.proof_reader, '-log-url', args.log_url, '-public-key', args.log_public_key,
                           '-first', str(first), '-count', str(count)], stdout=subprocess.PIPE, check=True)
    lines = iter(proc.stdout.splitlines())
    raw = b64(json.loads(next(lines)))
    rows = (json.loads(line) for line in lines)
    return raw, {r['Filename']: (r['Index'], r['Path'] or []) for r in rows}


def export_proof(db, index):
    row = db.execute('SELECT filename,digest,path,note FROM proofs JOIN checkpoints USING(size) WHERE idx=?',
                     (index,)).fetchone()
    if not row:
        raise KeyError(index)
    name, digest, path, note = row
    extra = json.dumps({'filename': name, 'sha256_digest': digest}, separators=(',', ':')).encode()
    lines = [b'c2sp.org/tlog-proof@v1', b'extra ' + base64.b64encode(extra), f'index {index}'.encode()]
    lines.extend(base64.b64encode(path[i:i+32]) for i in range(0, len(path), 32))
    return b'\n'.join(lines) + b'\n\n' + note
