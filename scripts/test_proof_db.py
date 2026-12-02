"""Integration tests against a temporary POSIX log, never the deployed service."""
import base64
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

import httpx
import query_pypi_bigquery as sync
import proof_db


class ArchiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.bin = Path(tmp.name)
        root = Path(__file__).resolve().parents[1]
        for cmd in ('gen-key', 'bt-log', 'bt-log-read-batch'):
            subprocess.run(['go', 'build', '-o', cls.bin / cmd, './cmd/' + cmd], cwd=root, check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        pub, priv = d / 'public', d / 'private'
        subprocess.run([self.bin / 'gen-key', '-origin=test.local', '-public-key-path', pub,
                        '-private-key-path', priv], check=True)
        server = subprocess.Popen([self.bin / 'bt-log', '-port', str(port), '-host', '127.0.0.1',
                                   '-storage-dir', d / 'tiles', '-private-key', priv, '-public-key', pub],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(server.wait, 10)
        self.addCleanup(server.terminate)
        url = f'http://127.0.0.1:{port}'
        with httpx.Client() as client:
            for _ in range(100):
                try:
                    if client.get(url + '/checkpoint').is_success:
                        break
                except httpx.ConnectError:
                    pass
                time.sleep(.1)
            else:
                self.fail('test log did not publish its empty checkpoint')
        self.args = SimpleNamespace(proof_db=str(d / 'proofs.db'), db=str(d / 'input.db'), log_public_key=pub,
                                    proof_reader=str(self.bin / 'bt-log-read-batch'), log_url=url, timeout=30,
                                    submit_concurrency=1, submit_batch_size=3, max_submit=None)
        self.conn = sync.init_db(self.args.db)
        self.addCleanup(self.conn.close)
        with self.conn:
            self.conn.executemany('INSERT INTO entries(package_name,filename,sha256_digest,upload_time,provenance_status) VALUES(?,?,?,?,?)',
                                  [('pkg', str(i), f'{i:064x}', str(i), 'none') for i in range(5)])

    def test_lost_response_then_verified_read_only_recovery(self):
        real_post = sync.submit_entries_bulk
        def lost(*args):
            real_post(*args)  # log has published; simulate losing the whole response
            raise TimeoutError('response lost')
        with patch.object(sync, 'submit_entries_bulk', side_effect=lost) as post, self.assertRaises(TimeoutError):
            sync.submit_to_archive(self.conn, self.args)
        self.assertEqual(post.call_count, 1)
        self.args.max_submit = 3
        with patch.object(sync, 'submit_entries_bulk', side_effect=AssertionError('unexpected second POST')):
            sync.submit_to_archive(self.conn, self.args)
        self.args.max_submit = None
        sync.submit_to_archive(self.conn, self.args)
        with sqlite3.connect(self.args.proof_db) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM proofs').fetchone()[0], 5)
            self.assertEqual(db.execute('SELECT count(*) FROM checkpoints').fetchone()[0], 2)
            name, digest, path, note = db.execute('SELECT filename,digest,path,note FROM proofs JOIN checkpoints USING(size) WHERE idx=2').fetchone()
            self.assertEqual(proof_db.export_proof(db, 2).decode(), sync.format_c2sp_tlog_proof(
                sync.ProofEntry(name, digest, 2), [base64.b64encode(path[i:i+32]).decode() for i in range(0,len(path),32)],
                base64.b64encode(note).decode()))
        self.assertEqual(self.conn.execute('SELECT count(*) FROM logged_entries').fetchone()[0], 5)
        self.assertEqual(httpx.get(self.args.log_url + '/checkpoint').text.splitlines()[1], '5')

    def test_committed_archive_before_bookkeeping(self):
        self.args.max_submit = 3
        with patch.object(sync, 'record_submit_batch', side_effect=OSError('crash')), self.assertRaises(OSError):
            sync.submit_to_archive(self.conn, self.args)
        with patch.object(sync, 'submit_entries_bulk', side_effect=AssertionError('unexpected POST')):
            sync.submit_to_archive(self.conn, self.args)
        self.assertEqual(self.conn.execute('SELECT count(*) FROM logged_entries').fetchone()[0], 3)

    def test_invalid_proof_rolls_back_whole_batch(self):
        real_post = sync.submit_entries_bulk
        def corrupt(*args):
            result = real_post(*args)
            result.proofs[result.results[-1][1]] = []
            return result
        with patch.object(sync, 'submit_entries_bulk', side_effect=corrupt), self.assertRaises(ValueError):
            sync.submit_to_archive(self.conn, self.args)
        with sqlite3.connect(self.args.proof_db) as db:
            for table, count in [('proofs', 0), ('checkpoints', 0), ('pending', 1)]:
                self.assertEqual(db.execute(f'SELECT count(*) FROM {table}').fetchone()[0], count)
        self.assertIsNone(sync.get_submit_cursor(self.conn))

    def test_partial_append_fails_closed(self):
        real_post = sync.submit_entries_bulk
        def partial(client, url, entries, retries, backoff):
            real_post(client, url, entries[:1], retries, backoff)
            raise TimeoutError('only one entry was published')
        with patch.object(sync, 'submit_entries_bulk', side_effect=partial), self.assertRaises(TimeoutError):
            sync.submit_to_archive(self.conn, self.args)
        with patch.object(sync, 'submit_entries_bulk', side_effect=AssertionError('unexpected POST')), self.assertRaises(subprocess.CalledProcessError):
            sync.submit_to_archive(self.conn, self.args)
        self.assertIsNone(sync.get_submit_cursor(self.conn))
        self.assertEqual(httpx.get(self.args.log_url + '/checkpoint').text.splitlines()[1], '1')

    def test_unpublished_batch_fails_closed(self):
        with patch.object(sync, 'submit_entries_bulk', side_effect=TimeoutError), self.assertRaises(TimeoutError):
            sync.submit_to_archive(self.conn, self.args)
        with patch.object(sync, 'submit_entries_bulk', side_effect=AssertionError('unexpected POST')), self.assertRaises(subprocess.CalledProcessError):
            sync.submit_to_archive(self.conn, self.args)
        self.assertIsNone(sync.get_submit_cursor(self.conn))
        self.assertEqual(httpx.get(self.args.log_url + '/checkpoint').text.splitlines()[1], '0')


if __name__ == '__main__':
    unittest.main()
