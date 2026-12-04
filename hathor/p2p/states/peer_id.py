# SPDX-FileCopyrightText: Hathor Labs
# SPDX-License-Identifier: Apache-2.0

from typing import TYPE_CHECKING, Any

from structlog import get_logger

from hathor.conf.settings import HathorSettings
from hathor.p2p.messages import ProtocolMessages
from hathor.p2p.peer import PeerKeyType, PublicPeer, get_tls_group_name, is_post_quantum_tls_group
from hathor.p2p.peer_id import PeerId
from hathor.p2p.states.base import BaseState
from hathor.util import json_dumps, json_loads

if TYPE_CHECKING:
    from hathor.p2p.protocol import HathorProtocol  # noqa: F401

logger = get_logger()


class PeerIdState(BaseState):
    def __init__(self, protocol: 'HathorProtocol', settings: HathorSettings) -> None:
        super().__init__(protocol, settings)
        self.log = logger.new(remote=protocol.get_short_remote())
        self.cmd_map.update({
            ProtocolMessages.PEER_ID: self.handle_peer_id,
            ProtocolMessages.READY: self.handle_ready,
        })

        # Flags to know when each peer is valid to change state to ready
        self.my_peer_ready = False
        self.other_peer_ready = False

        # Common capabilities between the two peers
        common_capabilities = protocol.capabilities & set(protocol.node.capabilities)

        # whether to relay IPV6 entrypoints
        self.should_relay_ipv6_entrypoints: bool = self._settings.CAPABILITY_IPV6 in common_capabilities

    def on_enter(self) -> None:
        if self.protocol.use_ssl:
            # A node with two identities announces the one its side of the TLS handshake used.
            self.protocol.my_identity = self.protocol.my_peer.get_connection_identity(self.protocol)
        self.send_peer_id()

    def send_ready(self) -> None:
        """ Send a READY message, so the other peer knows you have already finished peer id validations
        """
        self.my_peer_ready = True
        self.send_message(ProtocolMessages.READY)
        if self.other_peer_ready:
            # In case both peers are already ready, we change the state to READY
            self.protocol.change_state(self.protocol.PeerState.READY)

    def handle_ready(self, payload: str) -> None:
        """ Handles a received READY message
        """
        self.other_peer_ready = True
        if self.my_peer_ready:
            # In this case this peer already completed the peer-id validation
            # So it was just waiting for the ready message from the other peer to change the state to READY
            self.protocol.change_state(self.protocol.PeerState.READY)

    def _get_peer_id_data(self) -> dict[str, Any]:
        my_peer = self.protocol.my_identity

        if not self.should_relay_ipv6_entrypoints:
            entrypoints_as_str = my_peer.info.ipv4_entrypoints_as_str()
        else:
            entrypoints_as_str = my_peer.info.entrypoints_as_str()

        return dict(
            id=str(my_peer.id),
            pubKey=my_peer.get_public_key(),
            entrypoints=entrypoints_as_str,
        )

    def send_peer_id(self) -> None:
        """ Send a PEER-ID message, identifying the peer.
        """
        data = self._get_peer_id_data()
        self.send_message(ProtocolMessages.PEER_ID, json_dumps(data))

    async def handle_peer_id(self, payload: str) -> None:
        """ Executed when a PEER-ID is received. It basically checks
        the identity of the peer. Only after this step, the peer connection
        is considered established and ready to communicate.
        """
        from hathor.p2p.netfilter import get_table
        from hathor.p2p.netfilter.context import NetfilterContext

        protocol = self.protocol
        assert protocol.transport is not None

        try:
            data = json_loads(payload)
            peer = PublicPeer.create_from_json(data)
        except (ValueError, KeyError, TypeError) as e:
            # XXX: `KeyError` and `TypeError` are for payloads with missing fields or with fields of the wrong type.
            protocol.send_error_and_close_connection(f'Unable to parse peer id. Reason: {str(e)}')
            return

        assert peer.id is not None

        # If the connection URL had a peer-id parameter we need to check it's the same
        if protocol.expected_peer_id and peer.id != protocol.expected_peer_id:
            protocol.send_error_and_close_connection('Peer id different from the requested one.')
            return

        # is it on the whitelist?
        if peer.id and self._should_block_peer(peer.id):
            if self._settings.WHITELIST_WARN_BLOCKED_PEERS:
                protocol.send_error_and_close_connection(f'Blocked (by {peer.id}). Get in touch with Hathor team.')
            else:
                protocol.send_error_and_close_connection('Connection rejected.')
            return

        if peer.id in protocol.my_peer.ids:
            protocol.send_error_and_close_connection('Are you my clone?!')
            return

        if protocol.connections is not None:
            if protocol.connections.is_peer_connected(peer.id):
                protocol.send_error_and_close_connection('We are already connected.')
                return

        entrypoint_valid = await peer.info.validate_entrypoint(protocol)
        if not entrypoint_valid:
            protocol.send_error_and_close_connection('Connection string is not in the entrypoints.')
            return

        if protocol.entrypoint is not None and protocol.entrypoint.peer_id is not None:
            assert protocol.entrypoint.peer_id == peer.id

        if protocol.use_ssl:
            certificate_valid = peer.validate_certificate(protocol)
            if not certificate_valid:
                protocol.send_error_and_close_connection('Public keys from peer and certificate are not the same.')
                return

            # A peer with a post-quantum key runs a version that supports a post-quantum TLS key exchange, and so
            # do we, so anything else is refused. Peers with RSA keys may be running older versions, which do not.
            # XXX: TLS already selects the post-quantum group of `TLS_GROUPS` whenever the peer offers it, so this
            #      only happens with a peer that has an ML-DSA key but does not offer that group.
            tls_group = get_tls_group_name(protocol)
            if peer.key_type != PeerKeyType.RSA and not is_post_quantum_tls_group(tls_group):
                self.log.warn('TLS key exchange is not post-quantum', tls_group=tls_group)
                protocol.send_error_and_close_connection(
                    'A peer with an ML-DSA-87 key must use a post-quantum TLS key exchange.'
                )
                return

        # If it gets here, the peer is validated, and we are ready to start communicating.
        protocol._peer = peer

        context = NetfilterContext(
            protocol=protocol,
            connections=protocol.connections,
            addr=protocol.transport.getPeer(),
        )
        verdict = get_table('filter').get_chain('post_peerid').process(context)
        if not bool(verdict):
            protocol.disconnect('rejected by netfilter: filter post_peerid', force=True)
            return

        self.send_ready()

    def _should_block_peer(self, peer_id: PeerId) -> bool:
        """Determine whether the peer should be denied admission.

        The decision is delegated to the connection's WhitelistManager, which knows the
        active policy, the whitelist contents, and the local enforcement flags.
        """
        assert self.protocol.connections is not None
        return not self.protocol.connections.whitelist.is_connection_allowed(peer_id)
