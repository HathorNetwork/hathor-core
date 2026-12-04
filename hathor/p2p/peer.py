# SPDX-FileCopyrightText: Hathor Labs
# SPDX-License-Identifier: Apache-2.0

"""
This module exposes three peer classes that share similar behavior but must not be mixed.

This is the class structure:

    PeerInfo has entrypoints and reconnect info
    UnverifiedPeer has a PeerId and PeerInfo
    PublicPeer has an UnverifiedPeer and a public-key
    PrivatePeer has a PublicPeer and a private-key

This way the shared behavior is implemented and propagated through the private classes, and the public classes don't
share the same inheritance tree and for example a `peer: PublicPeer` will have `isinstance(peer, UnverifiedPeer) ==
False`, so they can't be mixed.

This makes it harder for external functions to support "subtypes" by accepting a base class, but this is intentional.
If a function can work for any type of peer, it should be defined as `def foo(peer: UnverifiedPeer)` and callers will
have to call `private_peer.to_unverified_peer()` because `PrivatePeer` is not a subclass of `UnverifiedPeer`.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from functools import cached_property
from math import inf
from typing import TYPE_CHECKING, Any, TypeAlias, cast

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, padding, rsa
from OpenSSL import SSL
from OpenSSL.crypto import FILETYPE_ASN1, X509, PKey, load_privatekey
from structlog import get_logger
from twisted.internet.interfaces import ISSLTransport
from twisted.internet.ssl import Certificate, CertificateOptions, TLSVersion, trustRootFromCertificates
from typing_extensions import Self, assert_never

from hathor.conf.get_settings import get_global_settings
from hathor.conf.settings import HathorSettings
from hathor.daa import DAAFactory
from hathor.p2p.peer_endpoint import PeerAddress, PeerEndpoint
from hathor.p2p.peer_id import PeerId
from hathor.p2p.utils import discover_dns, generate_certificate
from hathor.util import not_none

if TYPE_CHECKING:
    from hathor.p2p.protocol import HathorProtocol  # noqa: F401

logger = get_logger()


class InvalidPeerIdException(ValueError):
    pass


class PeerFlags(str, Enum):
    RETRIES_EXCEEDED = 'retries_exceeded'


class PeerKeyType(StrEnum):
    """The signature scheme of a peer identity key.

    The same key signs the TLS handshake, so the handshake proves possession of the key the peer id is derived from.
    """
    # RSA-2048. It is not post-quantum safe, but it is the only type that peers running older versions support.
    RSA = 'rsa'
    # ML-DSA-87 (FIPS 204), a post-quantum signature scheme. Peers running older versions cannot connect to it.
    ML_DSA_87 = 'ml-dsa-87'


PeerPublicKey: TypeAlias = rsa.RSAPublicKey | mldsa.MLDSA87PublicKey
PeerPrivateKey: TypeAlias = rsa.RSAPrivateKey | mldsa.MLDSA87PrivateKey

# Domain separation for messages signed with an ML-DSA peer key outside of TLS.
_ML_DSA_SIGNATURE_CONTEXT: bytes = b'hathor-p2p-peer'

# The only TLS 1.3 key-exchange groups this node offers and accepts, in order of preference. The first one is a hybrid
# of X25519 and ML-KEM-768 (FIPS 203), used with every peer that has it. The second one is not post-quantum and is
# there for peers running versions without ML-KEM support.
# XXX: These are set explicitly, instead of left to the defaults of OpenSSL, so an OpenSSL upgrade does not change
#      what nodes negotiate.
TLS_GROUPS: tuple[str, ...] = ('X25519MLKEM768', 'X25519')

# The format is the one of `SSL_CTX_set1_groups_list()`: `/` separates groups by preference, so the first one is
# selected whenever the other side supports it, and `*` makes a client send a key share for the group, which avoids
# an extra round trip with the peers that only support the second one.
_TLS_GROUPS_LIST: bytes = '/'.join(f'*{group}' for group in TLS_GROUPS).encode()

# The groups in `TLS_GROUPS` that include a post-quantum KEM.
POST_QUANTUM_TLS_GROUPS: frozenset[str] = frozenset({'X25519MLKEM768'})

_UNSUPPORTED_KEY_MESSAGE = 'unsupported key type, peer keys must be either RSA or ML-DSA-87'


def _parse_pubkey(pubkey_string: str) -> PeerPublicKey:
    """ Helper function to parse a public key from string."""
    public_key_der = base64.b64decode(pubkey_string)
    public_key = serialization.load_der_public_key(data=public_key_der, backend=default_backend())
    if not isinstance(public_key, (rsa.RSAPublicKey, mldsa.MLDSA87PublicKey)):
        raise InvalidPeerIdException(_UNSUPPORTED_KEY_MESSAGE)
    return public_key


def _parse_privkey(privkey_string: str) -> PeerPrivateKey:
    """ Helper function to parse a private key from string."""
    private_key_der = base64.b64decode(privkey_string)
    private_key = serialization.load_der_private_key(data=private_key_der, password=None, backend=default_backend())
    if not isinstance(private_key, (rsa.RSAPrivateKey, mldsa.MLDSA87PrivateKey)):
        raise InvalidPeerIdException(_UNSUPPORTED_KEY_MESSAGE)
    return private_key


def is_post_quantum_tls_group(group_name: str | None) -> bool:
    """Return whether a negotiated TLS key-exchange group includes a post-quantum KEM."""
    return group_name in POST_QUANTUM_TLS_GROUPS


def get_tls_group_name(protocol: HathorProtocol) -> str | None:
    """Return the name of the key-exchange group negotiated by the connection's TLS handshake."""
    assert protocol.transport is not None
    # XXX: `getHandle()` returns the `OpenSSL.SSL.Connection` of a TLS transport, see the FIXME in
    #      `PublicPeer.validate_certificate()` about the transport's type.
    connection = cast(SSL.Connection, protocol.transport.getHandle())  # type: ignore[attr-defined]
    return connection.get_group_name()


def warn_if_peer_key_is_not_post_quantum(peer: PrivatePeer) -> None:
    """Log a warning asking the operator to add an ML-DSA-87 key if the node only has an RSA peer key."""
    if not peer.has_post_quantum_key:
        logger.warn(
            'This node only has an RSA peer identity key, which is not post-quantum safe. Add an ML-DSA-87 key to '
            'the peer file with `hathor-cli gen_peer_id --upgrade <peer file>`. The RSA key and its peer id are '
            'kept for peers running versions without ML-DSA support, and the node gets a second peer id, used with '
            'all other peers.',
            peer_id=str(peer.id),
        )


def _set_tls_groups(ctx: SSL.Context, groups_list: bytes) -> None:
    """Set the key-exchange groups a TLS context offers and accepts."""
    # XXX: pyOpenSSL has no public API for this, so OpenSSL is called through its bindings. `curves` is the old name
    #      of `groups` in OpenSSL, and the only one the bindings have.
    result = SSL._lib.SSL_CTX_set1_curves_list(ctx._context, groups_list)
    if result != 1:
        raise ValueError(f'unable to set the TLS key-exchange groups: {groups_list!r}')


class _PeerCertificateOptions(CertificateOptions):
    """Certificate options with the key-exchange groups of `TLS_GROUPS` that can hold more than one certificate.

    Each certificate has a key of a different type. OpenSSL keeps one certificate per key type and, in each
    handshake, sends the one the other side supports, preferring ML-DSA. This is what lets a node with both an RSA
    and an ML-DSA key connect to any peer.
    """

    def __init__(self, *, extra_certificates_and_keys: list[tuple[X509, PKey]], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._extra_certificates_and_keys = extra_certificates_and_keys
        self._is_context_configured = False

    def getContext(self) -> SSL.Context:
        # XXX: The parent creates the context once and returns the same one afterwards.
        ctx: SSL.Context = super().getContext()
        if not self._is_context_configured:
            _set_tls_groups(ctx, _TLS_GROUPS_LIST)
            for certificate, private_key in self._extra_certificates_and_keys:
                ctx.use_certificate(certificate)
                ctx.use_privatekey(private_key)
                ctx.check_privatekey()
            self._is_context_configured = True
        return ctx


def _calculate_peer_id(public_key: PeerPublicKey) -> PeerId:
    """ Helper function to calculate a peer id from a public key."""
    public_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    h1 = hashlib.sha256(public_der)
    h2 = hashlib.sha256(h1.digest())
    return PeerId(h2.digest())


@dataclass(kw_only=True, slots=True)
class PeerInfo:
    """ Stores entrypoint and connection attempts information.
    """

    entrypoints: set[PeerAddress] = field(default_factory=set)
    retry_timestamp: int = 0  # should only try connecting to this peer after this timestamp
    retry_interval: int = 5  # how long to wait for next connection retry. It will double for each failure
    retry_attempts: int = 0  # how many retries were made
    last_seen: float = inf  # last time this peer was seen
    flags: set[str] = field(default_factory=set)
    _settings: HathorSettings = field(default_factory=get_global_settings, repr=False)

    def get_ipv4_only_entrypoints(self) -> list[PeerAddress]:
        return list(filter(lambda e: not e.is_ipv6(), self.entrypoints))

    def get_ipv6_only_entrypoints(self) -> list[PeerAddress]:
        return list(filter(lambda e: e.is_ipv6(), self.entrypoints))

    def ipv4_entrypoints_as_str(self) -> list[str]:
        return sorted(map(str, self.get_ipv4_only_entrypoints()))

    def ipv6_entrypoints_as_str(self) -> list[str]:
        return sorted(map(str, self.get_ipv6_only_entrypoints()))

    def entrypoints_as_str(self) -> list[str]:
        """Return a list of entrypoints serialized as str"""
        return sorted(map(str, self.entrypoints))

    def _merge(self, other: PeerInfo) -> None:
        """Actual merge execution, must only be made after verifications."""
        self.entrypoints.update(other.entrypoints)

    async def validate_entrypoint(self, protocol: HathorProtocol) -> bool:
        """ Validates if connection entrypoint is one of the peer entrypoints
        """
        # If has no entrypoints must be behind a NAT, so we add the flag to the connection
        if len(self.entrypoints) == 0:
            protocol.warning_flags.add(protocol.WarningFlags.NO_ENTRYPOINTS)
            # If there are no entrypoints, we don't need to validate it
            return True

        # Entrypoint validation with connection string and connection host
        # Entrypoints have the format tcp://IP|name:port
        for entrypoint in self.entrypoints:
            if protocol.entrypoint is not None:
                # Connection string has the format tcp://IP:port
                # So we must consider that the entrypoint could be in name format
                if protocol.entrypoint.addr == entrypoint:
                    return True
                # TODO: don't use `daa.TEST_MODE` for this
                test_mode = not_none(DAAFactory.singleton).TEST_MODE
                result = await discover_dns(entrypoint.host, test_mode)
                if protocol.entrypoint.addr in [endpoint.addr for endpoint in result]:
                    return True
            else:
                # When the peer is the server part of the connection we don't have the full entrypoint description
                # So we can only validate the host from the protocol
                assert protocol.transport is not None
                connection_remote = protocol.transport.getPeer()
                connection_host = getattr(connection_remote, 'host', None)
                if connection_host is None:
                    continue
                # Connection host has only the IP
                # So we must consider that the entrypoint could be in name format and we just validate the host
                if connection_host == entrypoint.host:
                    return True
                test_mode = not_none(DAAFactory.singleton).TEST_MODE
                result = await discover_dns(entrypoint.host, test_mode)
                if connection_host in [entrypoint.addr.host for entrypoint in result]:
                    return True

        return False

    def increment_retry_attempt(self, now: int) -> None:
        """ Updates timestamp for next retry.

        :param now: current timestamp
        """
        self.retry_timestamp = now + self.retry_interval
        self.retry_attempts += 1
        self.retry_interval = self.retry_interval * self._settings.PEER_CONNECTION_RETRY_INTERVAL_MULTIPLIER
        if self.retry_interval > self._settings.PEER_CONNECTION_RETRY_MAX_RETRY_INTERVAL:
            self.retry_interval = self._settings.PEER_CONNECTION_RETRY_MAX_RETRY_INTERVAL

    def reset_retry_timestamp(self) -> None:
        """ Resets retry values.
        """
        self.retry_interval = 5
        self.retry_timestamp = 0
        self.retry_attempts = 0
        self.flags.discard(PeerFlags.RETRIES_EXCEEDED)

    def can_retry(self, now: int) -> bool:
        """ Return if can retry to connect to self in `now` timestamp
            We validate if peer already has RETRIES_EXCEEDED flag, or has reached the maximum allowed attempts
            If not, we check if the timestamp is already a valid one to retry
        """
        if now < self.retry_timestamp:
            return False
        return True


@dataclass(slots=True)
class UnverifiedPeer:
    """ Represents a peer with an unverified id and entrypoint list, which we can try to connect to.
    """

    id: PeerId
    info: PeerInfo = field(default_factory=PeerInfo)

    def to_json(self, only_ipv4_entrypoints: bool = True) -> dict[str, Any]:
        """ Return a JSON serialization of the object.

        This format is compatible with libp2p.
        """
        if only_ipv4_entrypoints:
            entrypoints_as_str = self.info.ipv4_entrypoints_as_str()
        else:
            entrypoints_as_str = self.info.entrypoints_as_str()

        return {
            'id': str(self.id),
            'entrypoints': entrypoints_as_str,
        }

    @classmethod
    def create_from_json(cls, data: dict[str, Any]) -> Self:
        """ Create a new UnverifiedPeer from JSON data.

        It is to create an UnverifiedPeer from a peer connection.
        """
        peer_id = PeerId(data['id'])
        endpoints = set()

        for endpoint_str in data.get('entrypoints', []):
            # We have to parse using PeerEndpoint to be able to support older peers that still
            # send the id in entrypoints, but we validate that they're sending the correct id.
            endpoint = PeerEndpoint.parse(endpoint_str)
            if endpoint.peer_id is not None and endpoint.peer_id != peer_id:
                raise ValueError(f'conflicting peer_id: {endpoint.peer_id} != {peer_id}')
            endpoints.add(endpoint.addr)

        obj = cls(
            id=peer_id,
            info=PeerInfo(entrypoints=endpoints),
        )
        obj.validate()
        return obj

    def merge(self, other: UnverifiedPeer) -> None:
        """ Merge two UnverifiedPeer objects, checking that they have the same
        id, public_key, and private_key. The entrypoints are merged without
        duplicating their entries.
        """
        assert self.id == other.id
        self.info._merge(other.info)
        self.validate()

    def validate(self) -> None:
        """Check if there are too many entrypoints."""
        if len(self.info.entrypoints) > self.info._settings.PEER_MAX_ENTRYPOINTS:
            raise InvalidPeerIdException('too many entrypoints')


@dataclass(slots=True)
class PublicPeer:
    """ Represents a peer that can verify signatures, and thus communicate to.
    """

    _peer: UnverifiedPeer
    public_key: PeerPublicKey

    @property
    def id(self) -> PeerId:
        return self._peer.id

    @property
    def key_type(self) -> PeerKeyType:
        """The signature scheme of this peer's identity key."""
        match self.public_key:
            case rsa.RSAPublicKey():
                return PeerKeyType.RSA
            case mldsa.MLDSA87PublicKey():
                return PeerKeyType.ML_DSA_87
            case _:
                assert_never(self.public_key)

    @property
    def info(self) -> PeerInfo:
        return self._peer.info

    def to_unverified_peer(self) -> UnverifiedPeer:
        """Convert to a simple UnverifiedPeer."""
        return self._peer

    def to_json(self) -> dict[str, Any]:
        """ Return a JSON serialization of the object.

        This format is compatible with libp2p.
        """
        public_der = self.public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return {
            **self._peer.to_json(),
            'pubKey': base64.b64encode(public_der).decode('utf-8'),
        }

    @classmethod
    def create_from_json(cls, data: dict[str, Any]) -> Self:
        """ Create a new PublicPeer from JSON data.

        It is used to create a PublicPeer from that same peer.
        """
        public_key = _parse_pubkey(data['pubKey'])
        peer = UnverifiedPeer.create_from_json(data)
        obj = cls(
            _peer=peer,
            public_key=public_key,
        )
        obj.validate()
        return obj

    def calculate_id(self) -> PeerId:
        """ Calculate and return the id based on the public key.
        """
        return _calculate_peer_id(self.public_key)

    def get_public_key(self) -> str:
        """ Return the public key in DER encoding as an `str`.
        """
        public_der = self.public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return base64.b64encode(public_der).decode('utf-8')

    def validate_certificate(self, protocol: HathorProtocol) -> bool:
        """ Validates if the public key of the connection certificate is the public key of the peer
        """
        assert protocol.transport is not None
        # from hathor.simulator.fake_connection import HathorStringTransport
        # assert isinstance(protocol.transport, (ISSLTransport, HathorStringTransport))
        # FIXME: we can't easily use the above strategy because ISSLTransport is a zope.interface and thus won't have
        #        an "isinstance" relation, and HathorStringTransport does not implement the zope.interface, but does
        #        implement the needed "sub-interface" for this method, a typing.cast is being used to fool mypy, but we
        #        should come up with a proper solution
        transport = cast(ISSLTransport, protocol.transport)

        # We must validate that the public key used to generate the connection certificate
        # is the same public key from the peer
        connection_cert = cast(X509, transport.getPeerCertificate())
        cert_pubkey = connection_cert.to_cryptography().public_key()
        cert_pubkey_bytes = cert_pubkey.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        peer_pubkey_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if cert_pubkey_bytes != peer_pubkey_bytes:
            return False

        return True

    def verify_signature(self, signature: bytes, data: bytes) -> bool:
        """ Verify a signature of a data. Both must be of type `bytes`.
        """
        try:
            match self.public_key:
                case rsa.RSAPublicKey():
                    self.public_key.verify(
                        signature,
                        data,
                        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                        hashes.SHA256(),
                    )
                case mldsa.MLDSA87PublicKey():
                    self.public_key.verify(signature, data, _ML_DSA_SIGNATURE_CONTEXT)
                case _:
                    assert_never(self.public_key)
        except InvalidSignature:
            return False
        else:
            return True

    def validate(self) -> None:
        """Calculate the PeerId based on the public key and raise an exception if it does not match."""
        if self.id != self.calculate_id():
            raise InvalidPeerIdException('id does not match public key')

    def merge(self, other: PublicPeer) -> None:
        """ Merge two PublicPeer objects, checking that they have the same
        id, public_key, and private_key. The entrypoints are merged without
        duplicating their entries.
        """
        assert self.id == other.id
        assert self.get_public_key() == other.get_public_key()
        self._peer.merge(other._peer)
        self.validate()


# XXX: no slots because we have cached properties
@dataclass
class PrivatePeer:
    """ Represents a peer that can be used to sign messages, and thus communicate from.

    A node may have two identities: an RSA one, for peers running versions without ML-DSA support, and a
    post-quantum one, held by `post_quantum`, for all other peers. Each identity has its own key and its own peer id,
    and both share the same `PeerInfo`. Which one is used in a connection is decided by the TLS handshake, see
    `get_connection_identity()`.
    """

    _public_peer: PublicPeer
    private_key: PeerPrivateKey
    _source_file: str | None = None
    # The post-quantum identity of this node. Only an RSA peer can have one, and it is always an ML-DSA-87 peer.
    post_quantum: PrivatePeer | None = None

    # XXX: `post_quantum` is never changed after the peer is created, so what depends on it can be cached.
    @cached_property
    def identities(self) -> tuple[PrivatePeer, ...]:
        """All the identities of this node, the one preferred by upgraded peers first."""
        if self.post_quantum is not None:
            return (self.post_quantum, self)
        return (self,)

    @cached_property
    def ids(self) -> frozenset[PeerId]:
        """The peer ids of all the identities of this node."""
        return frozenset(identity.id for identity in self.identities)

    @property
    def has_post_quantum_key(self) -> bool:
        """Whether this node has an identity with a post-quantum key."""
        return any(identity.key_type != PeerKeyType.RSA for identity in self.identities)

    def get_connection_identity(self, protocol: HathorProtocol) -> PrivatePeer:
        """Return the identity this node used in the TLS handshake of a connection.

        When a node has two identities, both certificates are available to TLS, which sends the ML-DSA one to peers
        that support it and the RSA one to the others. The identity announced to the peer must be the one whose
        certificate was sent, as that is what the peer validates.
        """
        if len(self.identities) == 1:
            return self
        assert protocol.transport is not None
        # XXX: see `get_tls_group_name()` about `getHandle()`.
        connection = cast(SSL.Connection, protocol.transport.getHandle())  # type: ignore[attr-defined]
        certificate = connection.get_certificate()
        assert certificate is not None
        sent_public_key = base64.b64encode(certificate.to_cryptography().public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )).decode('utf-8')
        for identity in self.identities:
            if identity.get_public_key() == sent_public_key:
                return identity
        raise AssertionError('the TLS certificate must be from one of the identities')

    def with_post_quantum_key(self) -> PrivatePeer:
        """Return a copy of this RSA peer with a new ML-DSA-87 key, that is, with a post-quantum identity."""
        if self.key_type != PeerKeyType.RSA or self.post_quantum is not None:
            raise ValueError('only a peer with just an RSA key can get a post-quantum key')
        ml_dsa_private_key = mldsa.MLDSA87PrivateKey.generate()
        ml_dsa_public_key = ml_dsa_private_key.public_key()
        post_quantum = PrivatePeer(
            _public_peer=PublicPeer(
                _peer=UnverifiedPeer(id=_calculate_peer_id(ml_dsa_public_key), info=self.info),
                public_key=ml_dsa_public_key,
            ),
            private_key=ml_dsa_private_key,
        )
        peer = PrivatePeer(
            _public_peer=self._public_peer,
            private_key=self.private_key,
            _source_file=self._source_file,
            post_quantum=post_quantum,
        )
        peer.validate()
        return peer

    @property
    def id(self) -> PeerId:
        return self._public_peer._peer.id

    @property
    def info(self) -> PeerInfo:
        return self._public_peer._peer.info

    @property
    def public_key(self) -> PeerPublicKey:
        return self._public_peer.public_key

    @property
    def key_type(self) -> PeerKeyType:
        """The signature scheme of this peer's identity key."""
        return self._public_peer.key_type

    def to_unverified_peer(self) -> UnverifiedPeer:
        """Convert to a simple UnverifiedPeer."""
        return self._public_peer._peer

    def to_public_peer(self) -> PublicPeer:
        """Convert to a simple PublicPeer."""
        return self._public_peer

    def to_json(self) -> dict[str, Any]:
        """ Return a JSON serialization of the object without the private key.

        This format is compatible with libp2p.
        """
        return self._public_peer.to_json()

    def to_json_private(self) -> dict[str, Any]:
        """ Return a JSON serialization of the object with the private key.

        This format is compatible with libp2p.
        """
        private_der = self.private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            # TODO encryption_algorithm=serialization.BestAvailableEncryption(b'mypassword')
            encryption_algorithm=serialization.NoEncryption(),
        )
        data = {
            **self._public_peer.to_json(),
            # XXX: Unlike what is sent to other peers, the peer file has all the entrypoints, including IPv6 ones.
            'entrypoints': self.info.entrypoints_as_str(),
            'privKey': base64.b64encode(private_der).decode('utf-8'),
        }
        if self.post_quantum is not None:
            # XXX: The RSA identity stays at the top level, where versions without ML-DSA support expect it, so the
            #      same file works with them.
            post_quantum_data = self.post_quantum.to_json_private()
            data['postQuantum'] = {key: post_quantum_data[key] for key in ('id', 'pubKey', 'privKey')}
        return data

    def get_public_key(self) -> str:
        """ Return the public key in DER encoding as an `str`.
        """
        return self._public_peer.get_public_key()

    @classmethod
    def create_from_json(cls, data: dict[str, Any]) -> Self:
        private_key = _parse_privkey(data['privKey'])
        public_peer = PublicPeer.create_from_json(data)

        post_quantum: PrivatePeer | None = None
        post_quantum_data = data.get('postQuantum')
        if post_quantum_data is not None:
            if not isinstance(post_quantum_data, dict) or set(post_quantum_data) != {'id', 'pubKey', 'privKey'}:
                raise InvalidPeerIdException('`postQuantum` must have exactly `id`, `pubKey` and `privKey`')
            if not all(isinstance(value, str) for value in post_quantum_data.values()):
                raise InvalidPeerIdException('`postQuantum` values must be strings')
            post_quantum = PrivatePeer(
                _public_peer=PublicPeer(
                    # Both identities share the same info, most importantly the entrypoints.
                    _peer=UnverifiedPeer(id=PeerId(post_quantum_data['id']), info=public_peer.info),
                    public_key=_parse_pubkey(post_quantum_data['pubKey']),
                ),
                private_key=_parse_privkey(post_quantum_data['privKey']),
            )

        obj = cls(
            _public_peer=public_peer,
            private_key=private_key,
            post_quantum=post_quantum,
        )
        obj.validate()
        return obj

    def validate(self) -> None:
        if self.post_quantum is not None:
            if self.key_type != PeerKeyType.RSA or self.post_quantum.key_type != PeerKeyType.ML_DSA_87:
                raise InvalidPeerIdException('a peer with two keys must have an RSA key and an ML-DSA-87 key')
            if self.post_quantum.post_quantum is not None:
                raise InvalidPeerIdException('a post-quantum identity cannot have another one')
            assert self.post_quantum.info is self.info  # allow-is
            self.post_quantum.validate()
        self._public_peer.validate()
        public_der1 = self._public_peer.public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        public_der2 = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if public_der1 != public_der2:
            raise InvalidPeerIdException('private/public pair does not match')

    @classmethod
    def auto_generated_with_both_keys(cls) -> PrivatePeer:
        """Generate a peer with both an RSA key and an ML-DSA-87 key, which any other peer can connect to."""
        return cls.auto_generated(key_type=PeerKeyType.RSA).with_post_quantum_key()

    @classmethod
    def auto_generated(cls, key_size: int = 2048, *, key_type: PeerKeyType = PeerKeyType.RSA) -> Self:
        """ Generate a random pair of private key and public key.
        It also calculates the id of this peer, based on its public key.

        The default key type is RSA because it is the only one that peers running older versions can connect to.
        `key_size` is only used for RSA keys. See also `auto_generated_with_both_keys()`.
        """
        private_key: PeerPrivateKey
        public_key: PeerPublicKey
        match key_type:
            case PeerKeyType.RSA:
                # https://security.stackexchange.com/questions/5096/rsa-vs-dsa-for-ssh-authentication-keys
                rsa_private_key = rsa.generate_private_key(
                    public_exponent=65537,
                    key_size=key_size,
                    backend=default_backend(),
                )
                private_key, public_key = rsa_private_key, rsa_private_key.public_key()
            case PeerKeyType.ML_DSA_87:
                ml_dsa_private_key = mldsa.MLDSA87PrivateKey.generate()
                private_key, public_key = ml_dsa_private_key, ml_dsa_private_key.public_key()
            case _:
                assert_never(key_type)
        return cls(
            _public_peer=PublicPeer(
                _peer=UnverifiedPeer(id=_calculate_peer_id(public_key)),
                public_key=public_key,
            ),
            private_key=private_key,
        )

    def sign(self, data: bytes) -> bytes:
        """ Sign any data (of type `bytes`).
        """
        match self.private_key:
            case rsa.RSAPrivateKey():
                return self.private_key.sign(
                    data,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256(),
                )
            case mldsa.MLDSA87PrivateKey():
                return self.private_key.sign(data, _ML_DSA_SIGNATURE_CONTEXT)
            case _:
                assert_never(self.private_key)

    @cached_property
    def certificate(self) -> x509.Certificate:
        """ Return certificate generated and signed with peer private key.

        The result is cached so subsequent calls are really cheap.
        """
        _settings = self._public_peer._peer.info._settings
        return generate_certificate(
            self.private_key,
            _settings.CA_FILEPATH,
            _settings.CA_KEY_FILEPATH,
        )

    @cached_property
    def certificate_options(self) -> CertificateOptions:
        """ Return certificate options with certificate generated and signed with peer private key.

        The result is cached so subsequent calls are really cheap.
        """
        _settings = self._public_peer._peer.info._settings
        openssl_certificate, openssl_pkey = self._get_openssl_certificate_and_key()

        with open(_settings.CA_FILEPATH, 'rb') as f:
            ca = x509.load_pem_x509_certificate(data=f.read(), backend=default_backend())

        openssl_ca = X509.from_cryptography(ca)
        ca_cert = Certificate(openssl_ca)
        trust_root = trustRootFromCertificates([ca_cert])

        # We should not use a ContextFactory
        # https://twistedmatrix.com/documents/19.7.0/api/twisted.protocols.tls.TLSMemoryBIOFactory.html
        certificate_options = _PeerCertificateOptions(
            privateKey=openssl_pkey,
            certificate=openssl_certificate,
            trustRoot=trust_root,
            raiseMinimumTo=TLSVersion.TLSv1_3,
            extra_certificates_and_keys=[
                identity._get_openssl_certificate_and_key() for identity in self.identities if identity is not self
            ],
        )
        return certificate_options

    def _get_openssl_certificate_and_key(self) -> tuple[X509, PKey]:
        """Return the certificate and the private key of this identity, alone, as pyOpenSSL objects."""
        # XXX: pyOpenSSL does not accept ML-DSA keys from `cryptography`, neither in `PKey.from_cryptography_key()`
        #      nor directly in `Context.use_privatekey()`, so the key goes through its DER encoding into a `PKey`,
        #      even though passing a `PKey` is deprecated.
        private_der = self.private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return X509.from_cryptography(self.certificate), load_privatekey(FILETYPE_ASN1, private_der)

    @classmethod
    def create_from_json_path(cls, path: str) -> Self:
        """Create a new PrivatePeer from a JSON file."""
        data = json.load(open(path, 'r'))
        peer = cls.create_from_json(data)
        peer._source_file = path
        return peer

    def reload_entrypoints_from_source_file(self) -> None:
        """Update this PrivatePeer's entrypoints from the json file."""
        if not self._source_file:
            raise ValueError('Trying to reload entrypoints but no peer config file was provided.')

        new_peer = PrivatePeer.create_from_json_path(self._source_file)

        if new_peer.ids != self.ids:
            # XXX: This includes a file that got or lost its post-quantum identity, which requires a restart.
            logger.error(
                'Ignoring peer id file update because the peer ids do not match.',
                current_peer_ids=sorted(str(peer_id) for peer_id in self.ids),
                new_peer_ids=sorted(str(peer_id) for peer_id in new_peer.ids),
            )
            return

        self._public_peer._peer.info.entrypoints = new_peer._public_peer._peer.info.entrypoints

    def save_to_file(self, path: str) -> None:
        """ Save the object to a JSON file.
        """
        import json
        data = self.to_json_private()
        fp = open(path, 'w')
        json.dump(data, fp, indent=4)
        fp.close()
