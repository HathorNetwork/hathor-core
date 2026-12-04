# SPDX-FileCopyrightText: Hathor Labs
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from enum import Enum
from itertools import product
from typing import cast
from unittest.mock import Mock, patch

from OpenSSL import SSL
from twisted.internet.address import IPv4Address
from twisted.protocols.tls import TLSMemoryBIOFactory, TLSMemoryBIOProtocol
from twisted.test import iosim

from hathor.manager import HathorManager
from hathor.p2p.peer import PeerKeyType, PrivatePeer, _set_tls_groups, get_tls_group_name
from hathor.p2p.protocol import HathorProtocol
from hathor_tests import unittest

# The signature algorithms offered by the OpenSSL of versions without ML-DSA support (OpenSSL 3.2).
_OLD_VERSION_SIGNATURE_ALGORITHMS: bytes = (
    b'ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ed25519:ed448:'
    b'rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:'
    b'rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:'
    b'rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512'
)

# The key-exchange groups offered by the OpenSSL of versions without ML-KEM support (OpenSSL 3.2).
_OLD_VERSION_TLS_GROUPS: bytes = b'X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072'


class NodeKind(Enum):
    """The kinds of nodes that can meet in the network while it upgrades."""
    # A node running a version without ML-DSA support, which can only have an RSA key.
    OLD = 'old'
    # Nodes running this version, by the keys they have.
    RSA = 'rsa'
    ML_DSA = 'ml-dsa'
    BOTH = 'both'

    def has_rsa_key(self) -> bool:
        return self != NodeKind.ML_DSA

    def has_ml_dsa_key(self) -> bool:
        return self in (NodeKind.ML_DSA, NodeKind.BOTH)


def _expected_key_type(node: NodeKind, other: NodeKind) -> PeerKeyType | None:
    """Return the key `node` must use with `other`, or `None` when they cannot connect."""
    if node.has_ml_dsa_key() and other != NodeKind.OLD:
        # ML-DSA is used whenever the other node supports it.
        return PeerKeyType.ML_DSA_87
    if node.has_rsa_key():
        return PeerKeyType.RSA
    return None


class PeerKeyTypesTLSTest(unittest.TestCase):
    """Connect two nodes through real TLS, for every combination of node kinds.

    Unlike a `FakeConnection`, the nodes here are wrapped by Twisted's TLS exactly as `ConnectionsManager` does for
    real connections, so the PEER-ID state validates the certificate and the key-exchange group produced by an actual
    TLS handshake. Only the socket is replaced, by an in-memory transport.
    """

    def _create_manager(self, kind: NodeKind) -> HathorManager:
        peer: PrivatePeer
        match kind:
            case NodeKind.OLD | NodeKind.RSA:
                peer = PrivatePeer.auto_generated(key_type=PeerKeyType.RSA)
            case NodeKind.ML_DSA:
                peer = PrivatePeer.auto_generated(key_type=PeerKeyType.ML_DSA_87)
            case NodeKind.BOTH:
                peer = PrivatePeer.auto_generated_with_both_keys()
        if kind == NodeKind.OLD:
            # An old version is simulated by its TLS behavior: it neither offers nor accepts ML-DSA signatures, and
            # its key-exchange groups are not post-quantum.
            # XXX: pyOpenSSL has no public API for the signature algorithms.
            context = peer.certificate_options.getContext()
            assert SSL._lib.SSL_CTX_set1_sigalgs_list(context._context, _OLD_VERSION_SIGNATURE_ALGORITHMS) == 1
            _set_tls_groups(context, _OLD_VERSION_TLS_GROUPS)
        manager: HathorManager = self.create_peer('testnet', peer=peer)
        return manager

    def _connect(
        self,
        initiator: HathorManager,
        acceptor: HathorManager,
    ) -> tuple[HathorProtocol, HathorProtocol, iosim.IOPump]:
        """Open a TLS connection from `initiator` to `acceptor` and return both protocols, in that order."""
        initiator_addr = IPv4Address('TCP', '127.0.0.1', 54321)
        acceptor_addr = IPv4Address('TCP', '127.0.0.1', 40403)

        # Same wrapping as `ConnectionsManager.connect_to_endpoint()` and `ConnectionsManager.listen()`.
        client_factory = TLSMemoryBIOFactory(
            initiator.connections.my_peer.certificate_options, True, initiator.connections.client_factory,
            clock=self.clock,
        )
        server_factory = TLSMemoryBIOFactory(
            acceptor.connections.my_peer.certificate_options, False, acceptor.connections.server_factory,
            clock=self.clock,
        )
        client_tls = cast(TLSMemoryBIOProtocol, client_factory.buildProtocol(acceptor_addr))
        server_tls = cast(TLSMemoryBIOProtocol, server_factory.buildProtocol(initiator_addr))

        client_transport = iosim.FakeTransport(
            client_tls, False, hostAddress=initiator_addr, peerAddress=acceptor_addr,
        )
        server_transport = iosim.FakeTransport(
            server_tls, True, hostAddress=acceptor_addr, peerAddress=initiator_addr,
        )
        pump = iosim.connect(server_tls, server_transport, client_tls, client_transport, greet=False)

        client_protocol = client_tls.wrappedProtocol
        server_protocol = server_tls.wrappedProtocol
        assert isinstance(client_protocol, HathorProtocol)
        assert isinstance(server_protocol, HathorProtocol)
        return client_protocol, server_protocol, pump

    def _settle(self, pump: iosim.IOPump, *, rounds: int = 50) -> None:
        """Move the bytes between both sides until there is nothing else to deliver."""
        for _ in range(rounds):
            self.clock.advance(0.1)
            if not pump.pump():
                # Nothing was delivered, but TLS may have buffered writes waiting for the clock.
                self.clock.advance(0.1)
                if not pump.pump():
                    return
        raise AssertionError('connection did not settle')

    def _get_identity(self, manager: HathorManager, key_type: PeerKeyType) -> PrivatePeer:
        [identity] = [x for x in manager.connections.my_peer.identities if x.key_type == key_type]
        return identity

    def _test_connection(self, initiator_kind: NodeKind, acceptor_kind: NodeKind) -> None:
        msg = f'{initiator_kind.value} connects to {acceptor_kind.value}'
        initiator = self._create_manager(initiator_kind)
        acceptor = self._create_manager(acceptor_kind)
        client_protocol, server_protocol, pump = self._connect(initiator, acceptor)
        self._settle(pump)

        initiator_key_type = _expected_key_type(initiator_kind, acceptor_kind)
        acceptor_key_type = _expected_key_type(acceptor_kind, initiator_kind)

        if initiator_key_type is None or acceptor_key_type is None:
            # A node that only has an ML-DSA key and a node without ML-DSA support have no key in common.
            for protocol in (client_protocol, server_protocol):
                self.assertFalse(protocol.is_state(HathorProtocol.PeerState.READY), msg)
            self.assertEqual(list(initiator.connections.iter_ready_connections()), [], msg)
            self.assertEqual(list(acceptor.connections.iter_ready_connections()), [], msg)
            return

        for protocol in (client_protocol, server_protocol):
            self.assertFalse(protocol.aborting, msg)
            self.assertTrue(protocol.is_state(HathorProtocol.PeerState.READY), msg)

            # The values the PEER-ID state validated come from an actual TLS handshake.
            assert protocol.transport is not None
            connection = cast(SSL.Connection, protocol.transport.getHandle())  # type: ignore[attr-defined]
            self.assertIsInstance(connection, SSL.Connection)
            self.assertEqual(connection.get_protocol_version_name(), 'TLSv1.3', msg)
            # The key exchange is post-quantum whenever both nodes run this version, whatever their keys are.
            is_old_version_involved = NodeKind.OLD in (initiator_kind, acceptor_kind)
            expected_group = 'x25519' if is_old_version_involved else 'X25519MLKEM768'
            self.assertEqual(get_tls_group_name(protocol), expected_group, msg)

        # Each node used the expected identity, and authenticated the other one's.
        initiator_identity = self._get_identity(initiator, initiator_key_type)
        acceptor_identity = self._get_identity(acceptor, acceptor_key_type)
        self.assertIs(client_protocol.my_identity, initiator_identity, msg)
        self.assertIs(server_protocol.my_identity, acceptor_identity, msg)

        self.assertEqual(client_protocol.peer.id, acceptor_identity.id, msg)
        self.assertEqual(client_protocol.peer.key_type, acceptor_key_type, msg)
        self.assertEqual(client_protocol.peer.get_public_key(), acceptor_identity.get_public_key(), msg)
        self.assertTrue(client_protocol.peer.validate_certificate(client_protocol), msg)

        self.assertEqual(server_protocol.peer.id, initiator_identity.id, msg)
        self.assertEqual(server_protocol.peer.key_type, initiator_key_type, msg)
        self.assertEqual(server_protocol.peer.get_public_key(), initiator_identity.get_public_key(), msg)
        self.assertTrue(server_protocol.peer.validate_certificate(server_protocol), msg)

        # Each node sees the other one as a connected peer, by the id of the identity that was used and only by it.
        for manager, other, other_identity in (
            (initiator, acceptor, acceptor_identity),
            (acceptor, initiator, initiator_identity),
        ):
            for identity in other.connections.my_peer.identities:
                self.assertEqual(manager.connections.is_peer_connected(identity.id), identity is other_identity, msg)

    def test_connections(self) -> None:
        """Every kind of node connecting to every kind of node: 16 cases, 14 of which must connect."""
        cases = list(product(NodeKind, NodeKind))
        self.assertEqual(len(cases), 16)
        cannot_connect = [
            (a, b) for a, b in cases if _expected_key_type(a, b) is None or _expected_key_type(b, a) is None
        ]
        self.assertEqual(cannot_connect, [(NodeKind.OLD, NodeKind.ML_DSA), (NodeKind.ML_DSA, NodeKind.OLD)])
        for initiator_kind, acceptor_kind in cases:
            self._test_connection(initiator_kind, acceptor_kind)

    def test_both_keys_uses_rsa_only_with_old_versions(self) -> None:
        """A node with both keys uses ML-DSA with every node that supports it, even if that node uses RSA."""
        for other in NodeKind:
            expected = PeerKeyType.RSA if other == NodeKind.OLD else PeerKeyType.ML_DSA_87
            self.assertEqual(_expected_key_type(NodeKind.BOTH, other), expected)

    def test_certificate_of_another_peer(self) -> None:
        """A node that announces a key different from the one in its TLS certificate is refused.

        The node that lies may be the one that starts the connection or the one that accepts it.
        """
        for liar_is_initiator, own_key_type, victim_key_type in product((True, False), PeerKeyType, PeerKeyType):
            msg = (
                f'{"initiator" if liar_is_initiator else "acceptor"} with a {own_key_type.value} key announces '
                f'a {victim_key_type.value} peer'
            )
            liar = self.create_peer('testnet', peer=PrivatePeer.auto_generated(key_type=own_key_type))
            honest = self._create_manager(NodeKind.BOTH)

            # The liar runs TLS with its own key, but announces the identity of another peer.
            victim = PrivatePeer.auto_generated(key_type=victim_key_type)
            own_certificate_options = liar.connections.my_peer.certificate_options
            victim.__dict__['certificate_options'] = own_certificate_options
            liar.connections.my_peer = victim
            liar.connections.client_factory.my_peer = victim
            liar.connections.server_factory.my_peer = victim

            if liar_is_initiator:
                _, honest_protocol, pump = self._connect(liar, honest)
            else:
                honest_protocol, _, pump = self._connect(honest, liar)

            with patch.object(
                honest_protocol,
                'send_error_and_close_connection',
                wraps=honest_protocol.send_error_and_close_connection,
            ) as send_error:
                self._settle(pump)

            send_error.assert_called_once_with('Public keys from peer and certificate are not the same.')
            self.assertFalse(honest_protocol.is_state(HathorProtocol.PeerState.READY), msg)
            self.assertTrue(honest_protocol.aborting, msg)
            self.assertFalse(honest.connections.is_peer_connected(victim.id), msg)
            self.assertEqual(list(honest.connections.iter_ready_connections()), [], msg)

    def test_ml_dsa_peer_selecting_a_classical_key_exchange(self) -> None:
        """A peer with an ML-DSA key that makes TLS select a key exchange that is not post-quantum is refused.

        The acceptor is the one that selects the key exchange, so a node cannot prevent this in TLS when it is the
        one that starts the connection.
        """
        cases = (
            (NodeKind.BOTH, NodeKind.ML_DSA, False),
            (NodeKind.BOTH, NodeKind.BOTH, False),
            # Only when both use RSA keys, as the acceptor also refuses an initiator with an ML-DSA key.
            (NodeKind.RSA, NodeKind.RSA, True),
        )
        for initiator_kind, acceptor_kind, connects in cases:
            initiator = self._create_manager(initiator_kind)
            acceptor = self._create_manager(acceptor_kind)
            _set_tls_groups(acceptor.connections.my_peer.certificate_options.getContext(), b'*X25519/*X25519MLKEM768')
            client_protocol, server_protocol, pump = self._connect(initiator, acceptor)
            with patch.object(
                client_protocol,
                'send_error_and_close_connection',
                wraps=client_protocol.send_error_and_close_connection,
            ) as send_error:
                self._settle(pump)

            self.assertEqual(client_protocol.is_state(HathorProtocol.PeerState.READY), connects)
            if connects:
                # An RSA peer is accepted, as it cannot be told apart from a version without ML-KEM support.
                send_error.assert_not_called()
                self.assertEqual(get_tls_group_name(client_protocol), 'x25519')
            else:
                send_error.assert_called_once_with(
                    'A peer with an ML-DSA-87 key must use a post-quantum TLS key exchange.'
                )
                self.assertEqual(list(initiator.connections.iter_ready_connections()), [])

    def test_duplicate_connections_tie_break(self) -> None:
        """Both sides of a connection must agree on which one of two duplicate connections is dropped.

        Each side compares its own id with the other one's, so a node with two identities must use the id of the
        identity it is using in the connection, which is the id the other side has.
        """
        for initiator_kind, acceptor_kind in ((NodeKind.BOTH, NodeKind.BOTH), (NodeKind.OLD, NodeKind.BOTH)):
            for _ in range(4):
                initiator = self._create_manager(initiator_kind)
                acceptor = self._create_manager(acceptor_kind)
                client_protocol, server_protocol, pump = self._connect(initiator, acceptor)
                self._settle(pump)
                self.assertTrue(client_protocol.is_state(HathorProtocol.PeerState.READY))

                initiator_id = bytes(client_protocol.my_identity.id)
                acceptor_id = bytes(server_protocol.my_identity.id)
                self.assertEqual(bytes(server_protocol.peer.id), initiator_id)
                self.assertEqual(bytes(client_protocol.peer.id), acceptor_id)
                # The connection started by the peer with the larger id is the one that is kept.
                keeps_this_one = initiator_id > acceptor_id

                for manager, protocol in ((initiator, client_protocol), (acceptor, server_protocol)):
                    other_connection = Mock()
                    manager.connections.connected_peers[protocol.peer.id] = other_connection
                    dropped = manager.connections.get_connection_to_drop(protocol)
                    self.assertIs(dropped, other_connection if keeps_this_one else protocol)
                    manager.connections.connected_peers[protocol.peer.id] = protocol

    def test_expected_peer_id(self) -> None:
        """A node connecting to a known peer id only accepts the identity with that id."""
        for expected_key_type, connects in ((PeerKeyType.ML_DSA_87, True), (PeerKeyType.RSA, False)):
            initiator = self._create_manager(NodeKind.BOTH)
            acceptor = self._create_manager(NodeKind.BOTH)
            client_protocol, server_protocol, pump = self._connect(initiator, acceptor)
            # Both nodes support ML-DSA, so the acceptor uses its ML-DSA identity, never the RSA one.
            client_protocol.expected_peer_id = self._get_identity(acceptor, expected_key_type).id
            self._settle(pump)
            self.assertEqual(client_protocol.is_state(HathorProtocol.PeerState.READY), connects)
            self.assertEqual(client_protocol.aborting, not connects)

    def test_downgrade_to_rsa_of_expected_peer(self) -> None:
        """Someone holding the RSA key of a peer cannot pass for the post-quantum identity of that peer.

        This is what an attacker able to break RSA would do: answer for a node with both keys as if it was a version
        without ML-DSA support, so that only the RSA key is needed.
        """
        victim = PrivatePeer.auto_generated_with_both_keys()
        assert victim.post_quantum is not None
        rsa_only = PrivatePeer.create_from_json({
            key: value for key, value in victim.to_json_private().items() if key != 'postQuantum'
        })
        initiator = self._create_manager(NodeKind.BOTH)
        acceptor = self.create_peer('testnet', peer=rsa_only)
        client_protocol, server_protocol, pump = self._connect(initiator, acceptor)
        client_protocol.expected_peer_id = victim.post_quantum.id
        self._settle(pump)
        self.assertFalse(client_protocol.is_state(HathorProtocol.PeerState.READY))
        self.assertTrue(client_protocol.aborting)
        self.assertEqual(list(initiator.connections.iter_ready_connections()), [])
