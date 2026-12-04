# SPDX-FileCopyrightText: Hathor Labs
# SPDX-License-Identifier: Apache-2.0

import json
import os
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

from structlog.testing import capture_logs

from hathor.p2p.peer import PeerKeyType, PrivatePeer
from hathor.p2p.peer_endpoint import PeerAddress
from hathor_cli.peer_id import create_parser, execute
from hathor_tests import unittest


class PeerIdTest(unittest.TestCase):
    def _generate(self, argv: list[str]) -> PrivatePeer:
        f = StringIO()
        with capture_logs():
            with redirect_stdout(f):
                execute(create_parser().parse_args(argv))
        # Transforming prints str in array
        output = f.getvalue().strip().splitlines()

        peer_id = json.loads(''.join(output))
        self.assertTrue('id' in peer_id)
        self.assertTrue('pubKey' in peer_id)
        self.assertTrue('entrypoints' in peer_id)
        self.assertTrue('privKey' in peer_id)
        return PrivatePeer.create_from_json(peer_id)

    def test_peer_id(self) -> None:
        # Both keys are the default because such a peer can connect to any other peer.
        peer = self._generate([])
        self.assertEqual(peer.key_type, PeerKeyType.RSA)
        assert peer.post_quantum is not None
        self.assertEqual(peer.post_quantum.key_type, PeerKeyType.ML_DSA_87)

    def test_peer_id_both(self) -> None:
        peer = self._generate(['--key-type', 'both'])
        self.assertEqual(peer.key_type, PeerKeyType.RSA)
        assert peer.post_quantum is not None
        self.assertEqual(peer.post_quantum.key_type, PeerKeyType.ML_DSA_87)

    def test_peer_id_rsa(self) -> None:
        peer = self._generate(['--key-type', 'rsa'])
        self.assertEqual(peer.key_type, PeerKeyType.RSA)
        self.assertIsNone(peer.post_quantum)

    def test_peer_id_ml_dsa_87(self) -> None:
        peer = self._generate(['--key-type', 'ml-dsa-87'])
        self.assertEqual(peer.key_type, PeerKeyType.ML_DSA_87)
        self.assertIsNone(peer.post_quantum)

    def test_upgrade(self) -> None:
        entrypoints = ['tcp://127.0.0.1:40403', 'tcp://[2001:db8::1]:40403']
        rsa_peer = PrivatePeer.auto_generated(key_type=PeerKeyType.RSA)
        for entrypoint in entrypoints:
            rsa_peer.info.entrypoints.add(PeerAddress.parse(entrypoint))
        path = os.path.join(self.mkdtemp(), 'peer.json')
        rsa_peer.save_to_file(path)

        peer = self._generate(['--upgrade', path])
        # The RSA key, its id and all the entrypoints are kept.
        self.assertEqual(peer.info.entrypoints_as_str(), entrypoints)
        self.assertEqual(peer.id, rsa_peer.id)
        self.assertEqual(peer.to_json_private()['privKey'], rsa_peer.to_json_private()['privKey'])
        assert peer.post_quantum is not None
        self.assertEqual(peer.post_quantum.key_type, PeerKeyType.ML_DSA_87)
        # The file itself is not changed.
        self.assertIsNone(PrivatePeer.create_from_json_path(path).post_quantum)

        # A peer that already has an ML-DSA-87 key cannot be upgraded.
        peer.save_to_file(path)
        with self.assertRaises(ValueError):
            self._generate(['--upgrade', path])

    def test_invalid_arguments(self) -> None:
        for argv in (['--key-type', 'ml-dsa-65'], ['--key-type', 'rsa', '--upgrade', 'peer.json']):
            with self.assertRaises(SystemExit):
                with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                    create_parser().parse_args(argv)
