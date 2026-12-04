# SPDX-FileCopyrightText: Hathor Labs
# SPDX-License-Identifier: Apache-2.0

""" Generates a random Peer and print it to stdout.
It may be used to testing purposes.
"""

import json
from argparse import ArgumentParser, Namespace


# A peer with both an RSA key and an ML-DSA-87 key, which is not a key type by itself.
BOTH_KEY_TYPES = 'both'


def create_parser() -> ArgumentParser:
    from hathor.p2p.peer import PeerKeyType
    from hathor_cli.util import create_parser
    parser = create_parser()
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        '--key-type',
        choices=[BOTH_KEY_TYPES, *(key_type.value for key_type in PeerKeyType)],
        default=BOTH_KEY_TYPES,
        help='Keys of the new peer. `ml-dsa-87` is post-quantum safe, but peers running versions without support '
             'for it cannot connect to a peer that only has it. `rsa` is not post-quantum safe. `both` generates '
             'the two keys: the peer has two peer ids, the ML-DSA-87 one for peers that support it and the RSA one '
             'for the others. Default: %(default)s',
    )
    group.add_argument(
        '--upgrade',
        metavar='PEER_FILE',
        help='Instead of generating a new peer, add an ML-DSA-87 key to the peer of this file, which must only have '
             'an RSA key. The RSA key and its peer id are kept. The file is not changed, the result is printed.',
    )
    return parser


def execute(args: Namespace) -> None:
    from hathor.p2p.peer import PeerKeyType, PrivatePeer

    peer: PrivatePeer
    if args.upgrade is not None:
        peer = PrivatePeer.create_from_json_path(args.upgrade).with_post_quantum_key()
    elif args.key_type == BOTH_KEY_TYPES:
        peer = PrivatePeer.auto_generated_with_both_keys()
    else:
        peer = PrivatePeer.auto_generated(key_type=PeerKeyType(args.key_type))
    data = peer.to_json_private()
    txt = json.dumps(data, indent=4)
    print(txt)


def main() -> None:
    parser = create_parser()
    args = parser.parse_args()
    execute(args)
