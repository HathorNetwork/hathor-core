# SPDX-FileCopyrightText: Hathor Labs
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import base64
import hashlib
import json
import os
from itertools import product

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from OpenSSL import SSL
from structlog.testing import capture_logs

from hathor.p2p.peer import (
    POST_QUANTUM_TLS_GROUPS,
    TLS_GROUPS,
    InvalidPeerIdException,
    PeerKeyType,
    PrivatePeer,
    PublicPeer,
    _set_tls_groups,
    is_post_quantum_tls_group,
    warn_if_peer_key_is_not_post_quantum,
)
from hathor.simulator import FakeConnection
from hathor_tests import unittest

KEY_TYPES: list[PeerKeyType] = list(PeerKeyType)


def _tls_handshake(client: SSL.Connection, server: SSL.Connection) -> None:
    """Run a TLS handshake between two in-memory connections, moving the bytes between them by hand."""
    client.set_connect_state()
    server.set_accept_state()
    for _ in range(20):
        progressed = False
        for source, target in ((client, server), (server, client)):
            try:
                source.do_handshake()
            except SSL.WantReadError:
                pass
            try:
                data = source.bio_read(2 ** 16)
            except SSL.WantReadError:
                continue
            target.bio_write(data)
            progressed = True
        if not progressed:
            return
    raise AssertionError('TLS handshake did not finish')


class PeerKeyTypesTest(unittest.TestCase):
    def test_default_key_type_is_rsa(self) -> None:
        # RSA is the default because peers running older versions cannot connect to any other key type.
        peer = PrivatePeer.auto_generated()
        self.assertEqual(peer.key_type, PeerKeyType.RSA)
        self.assertIsInstance(peer.private_key, rsa.RSAPrivateKey)

    def test_key_types(self) -> None:
        rsa_peer = PrivatePeer.auto_generated(key_type=PeerKeyType.RSA)
        self.assertEqual(rsa_peer.key_type, PeerKeyType.RSA)
        self.assertEqual(rsa_peer.to_public_peer().key_type, PeerKeyType.RSA)
        self.assertIsInstance(rsa_peer.private_key, rsa.RSAPrivateKey)
        self.assertIsInstance(rsa_peer.public_key, rsa.RSAPublicKey)

        ml_dsa_peer = PrivatePeer.auto_generated(key_type=PeerKeyType.ML_DSA_87)
        self.assertEqual(ml_dsa_peer.key_type, PeerKeyType.ML_DSA_87)
        self.assertEqual(ml_dsa_peer.to_public_peer().key_type, PeerKeyType.ML_DSA_87)
        self.assertIsInstance(ml_dsa_peer.private_key, mldsa.MLDSA87PrivateKey)
        self.assertIsInstance(ml_dsa_peer.public_key, mldsa.MLDSA87PublicKey)

    def test_json_round_trip(self) -> None:
        for key_type in KEY_TYPES:
            peer = PrivatePeer.auto_generated(key_type=key_type)
            peer.validate()

            private_data = peer.to_json_private()
            private_peer = PrivatePeer.create_from_json(private_data)
            self.assertEqual(private_peer.key_type, key_type)
            self.assertEqual(private_peer.id, peer.id)
            self.assertEqual(private_peer.to_json_private(), private_data)

            public_data = peer.to_json()
            self.assertNotIn('privKey', public_data)
            public_peer = PublicPeer.create_from_json(public_data)
            self.assertEqual(public_peer.key_type, key_type)
            self.assertEqual(public_peer.id, peer.id)
            self.assertEqual(public_peer.to_json(), public_data)

    def test_peer_id_is_hash_of_public_key(self) -> None:
        for key_type in KEY_TYPES:
            peer = PrivatePeer.auto_generated(key_type=key_type)
            public_der = base64.b64decode(peer.to_json()['pubKey'])
            expected = hashlib.sha256(hashlib.sha256(public_der).digest()).hexdigest()
            self.assertEqual(str(peer.id), expected)

    def test_id_does_not_match_public_key(self) -> None:
        for key_type1, key_type2 in product(KEY_TYPES, KEY_TYPES):
            peer1 = PrivatePeer.auto_generated(key_type=key_type1)
            peer2 = PrivatePeer.auto_generated(key_type=key_type2)
            data = peer1.to_json()
            data['pubKey'] = peer2.to_json()['pubKey']
            with pytest.raises(InvalidPeerIdException, match='id does not match public key'):
                PublicPeer.create_from_json(data)

    def test_private_key_does_not_match_public_key(self) -> None:
        for key_type1, key_type2 in product(KEY_TYPES, KEY_TYPES):
            peer1 = PrivatePeer.auto_generated(key_type=key_type1)
            peer2 = PrivatePeer.auto_generated(key_type=key_type2)
            data = peer1.to_json_private()
            data['privKey'] = peer2.to_json_private()['privKey']
            with pytest.raises(InvalidPeerIdException, match='private/public pair does not match'):
                PrivatePeer.create_from_json(data)

    def test_other_key_types_are_rejected(self) -> None:
        other_keys: list[ec.EllipticCurvePrivateKey | mldsa.MLDSA44PrivateKey | mldsa.MLDSA65PrivateKey] = [
            ec.generate_private_key(ec.SECP256K1()),
            mldsa.MLDSA44PrivateKey.generate(),
            mldsa.MLDSA65PrivateKey.generate(),
        ]
        for private_key in other_keys:
            public_der = private_key.public_key().public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            private_der = private_key.private_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            data = {
                # The id is correctly derived, so only the key type can be the reason for the rejection.
                'id': hashlib.sha256(hashlib.sha256(public_der).digest()).hexdigest(),
                'pubKey': base64.b64encode(public_der).decode(),
                'privKey': base64.b64encode(private_der).decode(),
            }
            with pytest.raises(InvalidPeerIdException, match='unsupported key type'):
                PublicPeer.create_from_json(data)
            with pytest.raises(InvalidPeerIdException, match='unsupported key type'):
                PrivatePeer.create_from_json(data)

    def test_sign_verify(self) -> None:
        data = b'abacate'
        for key_type in KEY_TYPES:
            peer = PrivatePeer.auto_generated(key_type=key_type)
            public_peer = peer.to_public_peer()
            signature = peer.sign(data)
            self.assertTrue(public_peer.verify_signature(signature, data))
            self.assertFalse(public_peer.verify_signature(signature[::-1], data))
            self.assertFalse(public_peer.verify_signature(signature, b'another data'))

            # Valid signatures from other peers, of every key type.
            for other_key_type in KEY_TYPES:
                other_peer = PrivatePeer.auto_generated(key_type=other_key_type)
                self.assertFalse(public_peer.verify_signature(other_peer.sign(data), data))

    def test_certificate(self) -> None:
        for key_type in KEY_TYPES:
            peer = PrivatePeer.auto_generated(key_type=key_type)
            certificate_public_der = peer.certificate.public_key().public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            self.assertEqual(base64.b64encode(certificate_public_der).decode(), peer.get_public_key())

    def test_tls_handshake(self) -> None:
        """A real TLS handshake between peers of every combination of key types."""
        for client_key_type, server_key_type in product(KEY_TYPES, KEY_TYPES):
            client_peer = PrivatePeer.auto_generated(key_type=client_key_type)
            server_peer = PrivatePeer.auto_generated(key_type=server_key_type)
            client = SSL.Connection(client_peer.certificate_options.getContext(), None)
            server = SSL.Connection(server_peer.certificate_options.getContext(), None)
            _tls_handshake(client, server)

            for connection, remote_peer in ((client, server_peer), (server, client_peer)):
                self.assertEqual(connection.get_protocol_version_name(), 'TLSv1.3')
                # Both sides run this version, so the key exchange is post-quantum for any key type.
                self.assertTrue(is_post_quantum_tls_group(connection.get_group_name()))

                # Each side gets the certificate of the other one, with the other one's public key.
                remote_certificate = connection.get_peer_certificate()
                assert remote_certificate is not None
                remote_public_der = remote_certificate.to_cryptography().public_key().public_bytes(
                    encoding=serialization.Encoding.DER,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                self.assertEqual(base64.b64encode(remote_public_der).decode(), remote_peer.get_public_key())

    def test_post_quantum_tls_groups(self) -> None:
        self.assertTrue(is_post_quantum_tls_group('X25519MLKEM768'))
        # Other post-quantum groups are not offered by this node, so they are not accepted either.
        other_groups: tuple[str | None, ...] = (
            'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'MLKEM768', 'MLKEM1024',
            'X25519', 'x25519mlkem768', 'secp256r1', 'ffdhe2048', '', None,
        )
        for other_group in other_groups:
            self.assertFalse(is_post_quantum_tls_group(other_group))
        self.assertEqual(TLS_GROUPS, ('X25519MLKEM768', 'X25519'))
        self.assertLessEqual(POST_QUANTUM_TLS_GROUPS, set(TLS_GROUPS))

    def test_tls_groups_are_restricted(self) -> None:
        """A node only negotiates the groups of `TLS_GROUPS`, whatever the other side offers."""
        hybrid, classical = 'X25519MLKEM768', 'x25519'
        # What the other side offers, in its order of preference, and the group that must be negotiated when the
        # other side is the client and when it is the server. `None` means that the handshake must fail.
        cases: list[tuple[bytes, str | None, str | None]] = [
            # The default of OpenSSL, which has other groups too.
            (b'DEFAULT', hybrid, hybrid),
            # The other side prefers the classical group. The server is the one that selects the group in TLS, so
            # this node selects the post-quantum one when it is the server, and gets the classical one when it is
            # the client. In that case it is the PEER-ID state that refuses a peer with an ML-DSA key.
            (b'*X25519/*X25519MLKEM768', hybrid, classical),
            # Versions without ML-KEM support.
            (b'X25519:secp256r1:X448:secp521r1:secp384r1', classical, classical),
            # Groups this node does not have, post-quantum or not.
            (b'SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024', None, None),
            (b'secp256r1:X448:secp521r1:secp384r1:ffdhe2048', None, None),
        ]
        for other_is_client, (groups_list, group_as_client, group_as_server) in product((True, False), cases):
            msg = f'{"client" if other_is_client else "server"} offering {groups_list!r}'
            expected_group = group_as_client if other_is_client else group_as_server
            peer = PrivatePeer.auto_generated()
            other_peer = PrivatePeer.auto_generated()
            other_context = other_peer.certificate_options.getContext()
            _set_tls_groups(other_context, groups_list)
            contexts = [other_context, peer.certificate_options.getContext()]
            if not other_is_client:
                contexts.reverse()
            client = SSL.Connection(contexts[0], None)
            server = SSL.Connection(contexts[1], None)

            if expected_group is None:
                with self.assertRaises(SSL.Error, msg=msg):
                    _tls_handshake(client, server)
                continue

            _tls_handshake(client, server)
            for connection in (client, server):
                self.assertEqual(connection.get_group_name(), expected_group, msg)
                self.assertEqual(is_post_quantum_tls_group(connection.get_group_name()), expected_group == hybrid, msg)

    def _connect(
        self,
        key_type1: PeerKeyType,
        key_type2: PeerKeyType,
        *,
        tls_group: str | None = 'X25519MLKEM768',
    ) -> FakeConnection:
        """Connect two new nodes with the given key types and run the HELLO and PEER-ID steps."""
        manager1 = self.create_peer('testnet', peer=PrivatePeer.auto_generated(key_type=key_type1))
        manager2 = self.create_peer('testnet', peer=PrivatePeer.auto_generated(key_type=key_type2))
        conn = FakeConnection(manager1, manager2)
        conn.tr1._tls_connection.tls_group_name = tls_group
        conn.tr2._tls_connection.tls_group_name = tls_group
        self.assertRegex(conn.peek_tr1_value(), b'^HELLO')
        self.assertRegex(conn.peek_tr2_value(), b'^HELLO')
        conn.run_one_step()
        self.assertRegex(conn.peek_tr1_value(), b'^PEER-ID')
        self.assertRegex(conn.peek_tr2_value(), b'^PEER-ID')
        conn.run_one_step()
        return conn

    def test_connection(self) -> None:
        """Peers of every combination of key types connect to each other."""
        for key_type1, key_type2 in product(KEY_TYPES, KEY_TYPES):
            conn = self._connect(key_type1, key_type2)
            self.assertRegex(conn.peek_tr1_value(), b'^READY')
            self.assertRegex(conn.peek_tr2_value(), b'^READY')
            conn.run_one_step()
            self.assertFalse(conn.tr1.disconnecting)
            self.assertFalse(conn.tr2.disconnecting)
            assert conn.proto1.peer is not None and conn.proto2.peer is not None
            self.assertEqual(conn.proto1.peer.key_type, key_type2)
            self.assertEqual(conn.proto2.peer.key_type, key_type1)

    def test_classical_tls_group_with_rsa_peers(self) -> None:
        """Peers with RSA keys may run older versions, whose TLS key exchange is not post-quantum."""
        tls_groups: tuple[str | None, ...] = ('X25519', 'secp256r1', None)
        for tls_group in tls_groups:
            conn = self._connect(PeerKeyType.RSA, PeerKeyType.RSA, tls_group=tls_group)
            self.assertRegex(conn.peek_tr1_value(), b'^READY')
            self.assertRegex(conn.peek_tr2_value(), b'^READY')
            self.assertFalse(conn.tr1.disconnecting)
            self.assertFalse(conn.tr2.disconnecting)

    def test_classical_tls_group_with_ml_dsa_peers(self) -> None:
        """A peer with an ML-DSA key supports a post-quantum TLS key exchange, so anything else is refused."""
        error = b'ERROR A peer with an ML-DSA-87 key must use a post-quantum TLS key exchange.\r\n'
        tls_groups: tuple[str | None, ...] = ('X25519', 'secp256r1', None)
        for tls_group in tls_groups:
            conn = self._connect(PeerKeyType.ML_DSA_87, PeerKeyType.ML_DSA_87, tls_group=tls_group)
            self.assertEqual(conn.peek_tr1_value(), error)
            self.assertEqual(conn.peek_tr2_value(), error)
            self.assertTrue(conn.tr1.disconnecting)
            self.assertTrue(conn.tr2.disconnecting)

            # Only the side that sees an ML-DSA peer refuses the connection.
            conn = self._connect(PeerKeyType.RSA, PeerKeyType.ML_DSA_87, tls_group=tls_group)
            self.assertEqual(conn.peek_tr1_value(), error)
            self.assertTrue(conn.tr1.disconnecting)
            self.assertRegex(conn.peek_tr2_value(), b'^READY')

    def test_rsa_migration_warning(self) -> None:
        rsa_peer = PrivatePeer.auto_generated(key_type=PeerKeyType.RSA)
        with capture_logs() as logs:
            warn_if_peer_key_is_not_post_quantum(rsa_peer)
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]['log_level'], 'warning')
        self.assertIn('Add an ML-DSA-87 key', logs[0]['event'])
        self.assertIn('gen_peer_id --upgrade', logs[0]['event'])
        self.assertEqual(logs[0]['peer_id'], str(rsa_peer.id))

        post_quantum_peers = [
            PrivatePeer.auto_generated(key_type=PeerKeyType.ML_DSA_87),
            PrivatePeer.auto_generated_with_both_keys(),
            rsa_peer.with_post_quantum_key(),
        ]
        for peer in post_quantum_peers:
            with capture_logs() as logs:
                warn_if_peer_key_is_not_post_quantum(peer)
            self.assertEqual(logs, [])


class PeerWithBothKeysTest(unittest.TestCase):
    def test_identities(self) -> None:
        peer = PrivatePeer.auto_generated_with_both_keys()
        peer.validate()
        post_quantum = peer.post_quantum
        assert post_quantum is not None

        # The RSA identity is the peer itself, so everything that is not aware of two identities keeps using it.
        self.assertEqual(peer.key_type, PeerKeyType.RSA)
        self.assertEqual(post_quantum.key_type, PeerKeyType.ML_DSA_87)
        self.assertIsNone(post_quantum.post_quantum)
        self.assertNotEqual(peer.id, post_quantum.id)
        self.assertEqual(peer.identities, (post_quantum, peer))
        self.assertEqual(peer.ids, {peer.id, post_quantum.id})
        self.assertTrue(peer.has_post_quantum_key)

        # Each identity is a valid peer by itself, with its own id, key and certificate.
        for identity in peer.identities:
            public_peer = PublicPeer.create_from_json(identity.to_json())
            self.assertEqual(public_peer.id, identity.id)
            self.assertEqual(public_peer.key_type, identity.key_type)
            self.assertTrue(public_peer.verify_signature(identity.sign(b'abacate'), b'abacate'))
            certificate_public_der = identity.certificate.public_key().public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            self.assertEqual(base64.b64encode(certificate_public_der).decode(), identity.get_public_key())

    def test_single_key_peers(self) -> None:
        for key_type in KEY_TYPES:
            peer = PrivatePeer.auto_generated(key_type=key_type)
            self.assertIsNone(peer.post_quantum)
            self.assertEqual(peer.identities, (peer,))
            self.assertEqual(peer.ids, {peer.id})
            self.assertEqual(peer.has_post_quantum_key, key_type == PeerKeyType.ML_DSA_87)
            self.assertNotIn('postQuantum', peer.to_json_private())

    def test_identities_share_info(self) -> None:
        from hathor.p2p.peer_endpoint import PeerAddress
        peer = PrivatePeer.auto_generated_with_both_keys()
        assert peer.post_quantum is not None
        self.assertIs(peer.post_quantum.info, peer.info)
        peer.info.entrypoints.add(PeerAddress.parse('tcp://127.0.0.1:40403'))
        self.assertEqual(peer.post_quantum.to_json()['entrypoints'], ['tcp://127.0.0.1:40403'])

        loaded = PrivatePeer.create_from_json(peer.to_json_private())
        assert loaded.post_quantum is not None
        self.assertIs(loaded.post_quantum.info, loaded.info)
        self.assertEqual(loaded.post_quantum.to_json()['entrypoints'], ['tcp://127.0.0.1:40403'])

    def test_json_round_trip(self) -> None:
        peer = PrivatePeer.auto_generated_with_both_keys()
        assert peer.post_quantum is not None
        data = peer.to_json_private()
        self.assertEqual(set(data), {'id', 'pubKey', 'privKey', 'entrypoints', 'postQuantum'})
        self.assertEqual(set(data['postQuantum']), {'id', 'pubKey', 'privKey'})
        self.assertEqual(data['id'], str(peer.id))
        self.assertEqual(data['postQuantum']['id'], str(peer.post_quantum.id))
        # The private keys are never part of what is sent to other peers.
        self.assertEqual(set(peer.to_json()), {'id', 'pubKey', 'entrypoints'})

        loaded = PrivatePeer.create_from_json(data)
        assert loaded.post_quantum is not None
        self.assertEqual(loaded.id, peer.id)
        self.assertEqual(loaded.post_quantum.id, peer.post_quantum.id)
        self.assertEqual(loaded.to_json_private(), data)

    def test_file_is_readable_without_ml_dsa_support(self) -> None:
        """The RSA identity is where versions without ML-DSA support expect it, and they ignore the rest."""
        peer = PrivatePeer.auto_generated_with_both_keys()
        data = peer.to_json_private()
        old_version_data = {key: data[key] for key in ('id', 'pubKey', 'privKey', 'entrypoints')}
        rsa_peer = PrivatePeer.create_from_json(old_version_data)
        self.assertEqual(rsa_peer.key_type, PeerKeyType.RSA)
        self.assertEqual(rsa_peer.id, peer.id)

    def test_with_post_quantum_key(self) -> None:
        rsa_peer = PrivatePeer.auto_generated(key_type=PeerKeyType.RSA)
        peer = rsa_peer.with_post_quantum_key()
        assert peer.post_quantum is not None
        self.assertIsNone(rsa_peer.post_quantum)
        self.assertEqual(peer.id, rsa_peer.id)
        self.assertEqual(peer.get_public_key(), rsa_peer.get_public_key())
        self.assertEqual(peer.post_quantum.key_type, PeerKeyType.ML_DSA_87)

        with pytest.raises(ValueError, match='only a peer with just an RSA key'):
            peer.with_post_quantum_key()
        with pytest.raises(ValueError, match='only a peer with just an RSA key'):
            PrivatePeer.auto_generated(key_type=PeerKeyType.ML_DSA_87).with_post_quantum_key()

    def test_invalid_post_quantum_identity(self) -> None:
        peer = PrivatePeer.auto_generated_with_both_keys()
        rsa_data = PrivatePeer.auto_generated(key_type=PeerKeyType.RSA).to_json_private()
        ml_dsa_data = PrivatePeer.auto_generated(key_type=PeerKeyType.ML_DSA_87).to_json_private()

        # The post-quantum identity must be an ML-DSA-87 one.
        data = peer.to_json_private()
        data['postQuantum'] = {key: rsa_data[key] for key in ('id', 'pubKey', 'privKey')}
        with pytest.raises(InvalidPeerIdException, match='must have an RSA key and an ML-DSA-87 key'):
            PrivatePeer.create_from_json(data)

        # And the other one must be an RSA one.
        data = {**ml_dsa_data, 'postQuantum': peer.to_json_private()['postQuantum']}
        with pytest.raises(InvalidPeerIdException, match='must have an RSA key and an ML-DSA-87 key'):
            PrivatePeer.create_from_json(data)

        # Its id must be derived from its key.
        data = peer.to_json_private()
        data['postQuantum'] = {**data['postQuantum'], 'id': ml_dsa_data['id']}
        with pytest.raises(InvalidPeerIdException, match='id does not match public key'):
            PrivatePeer.create_from_json(data)

        # Its private key must match its public key.
        data = peer.to_json_private()
        data['postQuantum'] = {**data['postQuantum'], 'privKey': ml_dsa_data['privKey']}
        with pytest.raises(InvalidPeerIdException, match='private/public pair does not match'):
            PrivatePeer.create_from_json(data)

    def test_connection_between_simulated_nodes(self) -> None:
        """In a `FakeConnection`, nodes with both keys use their post-quantum identities."""
        peer1 = PrivatePeer.auto_generated_with_both_keys()
        peer2 = PrivatePeer.auto_generated_with_both_keys()
        assert peer1.post_quantum is not None and peer2.post_quantum is not None
        manager1 = self.create_peer('testnet', peer=peer1)
        manager2 = self.create_peer('testnet', peer=peer2)
        conn = FakeConnection(manager1, manager2)
        conn.run_one_step()  # HELLO
        conn.run_one_step()  # PEER-ID
        conn.run_one_step()  # READY
        self.assertFalse(conn.tr1.disconnecting)
        self.assertFalse(conn.tr2.disconnecting)
        self.assertIs(conn.proto1.my_identity, peer1.post_quantum)
        self.assertIs(conn.proto2.my_identity, peer2.post_quantum)
        assert conn.proto1.peer is not None and conn.proto2.peer is not None
        self.assertEqual(conn.proto1.peer.id, peer2.post_quantum.id)
        self.assertEqual(conn.proto2.peer.id, peer1.post_quantum.id)

    def test_own_ids_are_recognized(self) -> None:
        """A node refuses a connection from itself, whatever identity is announced."""
        peer = PrivatePeer.auto_generated_with_both_keys()
        manager = self.create_peer('testnet', peer=peer)
        for clone in (PrivatePeer.create_from_json(peer.to_json_private()), peer.identities[1]):
            other = self.create_peer('testnet', peer=clone)
            conn = FakeConnection(manager, other)
            conn.run_one_step()  # HELLO
            conn.run_one_step()  # PEER-ID
            self.assertEqual(conn.peek_tr1_value(), b'ERROR Are you my clone?!\r\n')
            self.assertTrue(conn.tr1.disconnecting)

    def test_malformed_post_quantum_identity(self) -> None:
        peer = PrivatePeer.auto_generated_with_both_keys()
        valid = peer.to_json_private()['postQuantum']
        malformed: list[object] = [
            'abc',
            [],
            {},
            {key: valid[key] for key in ('id', 'pubKey')},
            {**valid, 'entrypoints': []},
            # A post-quantum identity cannot have another one.
            {**valid, 'postQuantum': valid},
            {**valid, 'id': 123},
        ]
        for post_quantum_data in malformed:
            data = {**peer.to_json_private(), 'postQuantum': post_quantum_data}
            with pytest.raises(InvalidPeerIdException, match='postQuantum'):
                PrivatePeer.create_from_json(data)

    def test_peer_file_has_all_entrypoints(self) -> None:
        """IPv6 entrypoints are not sent to every peer, but they must not be lost when a peer file is written."""
        from hathor.p2p.peer_endpoint import PeerAddress
        entrypoints = ['tcp://127.0.0.1:40403', 'tcp://[2001:db8::1]:40403']
        peers = [PrivatePeer.auto_generated(key_type=key_type) for key_type in KEY_TYPES]
        peers.append(PrivatePeer.auto_generated_with_both_keys())
        for peer in peers:
            for entrypoint in entrypoints:
                peer.info.entrypoints.add(PeerAddress.parse(entrypoint))
            self.assertEqual(peer.to_json_private()['entrypoints'], entrypoints)
            self.assertEqual(peer.to_json()['entrypoints'], entrypoints[:1])
            loaded = PrivatePeer.create_from_json(peer.to_json_private())
            self.assertEqual(loaded.info.entrypoints_as_str(), entrypoints)

    def test_reload_entrypoints(self) -> None:
        from hathor.p2p.peer_endpoint import PeerAddress
        path = os.path.join(self.mkdtemp(), 'peer.json')
        PrivatePeer.auto_generated_with_both_keys().save_to_file(path)
        peer = PrivatePeer.create_from_json_path(path)
        assert peer.post_quantum is not None
        self.assertEqual(peer.info.entrypoints_as_str(), [])

        # New entrypoints in the file are reloaded, for both identities.
        other = PrivatePeer.create_from_json_path(path)
        other.info.entrypoints.add(PeerAddress.parse('tcp://127.0.0.1:40403'))
        other.save_to_file(path)
        peer.reload_entrypoints_from_source_file()
        self.assertEqual(peer.info.entrypoints_as_str(), ['tcp://127.0.0.1:40403'])
        self.assertEqual(peer.post_quantum.to_json()['entrypoints'], ['tcp://127.0.0.1:40403'])

        # A file whose identities are not the same is ignored, even if only the post-quantum one changed.
        changed_files = [
            PrivatePeer.create_from_json({
                key: value for key, value in other.to_json_private().items() if key != 'postQuantum'
            }),
            PrivatePeer.create_from_json({
                key: value for key, value in other.to_json_private().items() if key != 'postQuantum'
            }).with_post_quantum_key(),
            PrivatePeer.auto_generated_with_both_keys(),
        ]
        for changed in changed_files:
            changed.info.entrypoints.add(PeerAddress.parse('tcp://127.0.0.1:40404'))
            changed.save_to_file(path)
            with capture_logs() as logs:
                peer.reload_entrypoints_from_source_file()
            self.assertEqual([log['log_level'] for log in logs], ['error'])
            self.assertEqual(peer.info.entrypoints_as_str(), ['tcp://127.0.0.1:40403'])

    def test_peer_id_of_another_peer_is_refused(self) -> None:
        """A PEER-ID message with the id of another peer and the sender's own public key is refused."""
        for own_key_type, victim_key_type in product(KEY_TYPES, KEY_TYPES):
            msg = f'{own_key_type.value} peer announces the id of a {victim_key_type.value} peer'
            victim = PrivatePeer.auto_generated(key_type=victim_key_type)
            manager1 = self.create_peer('testnet')
            manager2 = self.create_peer('testnet', peer=PrivatePeer.auto_generated(key_type=own_key_type))
            conn = FakeConnection(manager1, manager2)
            conn.run_one_step()  # HELLO
            conn.tr1.clear()
            payload = json.dumps({**manager2.connections.my_peer.to_json(), 'id': str(victim.id)})
            conn.proto1.dataReceived(f'PEER-ID {payload}\r\n'.encode())
            self.assertEqual(
                conn.tr1.value(), b'ERROR Unable to parse peer id. Reason: id does not match public key\r\n', msg
            )
            self.assertTrue(conn.tr1.disconnecting, msg)
            self.assertFalse(manager1.connections.is_peer_connected(victim.id), msg)

    def test_invalid_peer_id_messages_are_refused(self) -> None:
        """A PEER-ID message that cannot be accepted gets an error as answer, whatever is wrong with it."""
        valid = PrivatePeer.auto_generated().to_json()
        ec_private_key = ec.generate_private_key(ec.SECP256K1())
        ec_public_der = ec_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        ec_peer = {
            'id': hashlib.sha256(hashlib.sha256(ec_public_der).digest()).hexdigest(),
            'pubKey': base64.b64encode(ec_public_der).decode(),
            'entrypoints': [],
        }
        payloads: list[tuple[str, bytes]] = [
            (json.dumps(ec_peer), b'unsupported key type'),
            (json.dumps({**valid, 'id': ec_peer['id']}), b'id does not match public key'),
            (json.dumps({key: value for key, value in valid.items() if key != 'pubKey'}), b'pubKey'),
            (json.dumps({**valid, 'pubKey': 123}), b''),
            (json.dumps({**valid, 'id': 123}), b''),
            (json.dumps([]), b''),
            ('not json', b''),
        ]
        for payload, reason in payloads:
            manager1 = self.create_peer('testnet')
            manager2 = self.create_peer('testnet')
            conn = FakeConnection(manager1, manager2)
            conn.run_one_step()  # HELLO
            conn.tr1.clear()
            with capture_logs() as logs:
                conn.proto1.dataReceived(f'PEER-ID {payload}\r\n'.encode())
            answer = conn.tr1.value()
            self.assertTrue(answer.startswith(b'ERROR Unable to parse peer id. Reason: '), (payload, answer))
            self.assertIn(reason, answer)
            self.assertTrue(conn.tr1.disconnecting)
            # It is the peer's fault, so it must not be logged as an error of this node.
            self.assertEqual([log for log in logs if log['log_level'] == 'error'], [], payload)
