"""A small DNS client (RFC 1035), because the images ship none that Python can use.

It asks the name servers of this machine, like any program does. What matters here is the
difference between « this name does not exist », which is a fact, and « no answer », which
says nothing: the first is an Answer, the second raises NoAnswer.
"""
import secrets
import socket
import struct
from collections import namedtuple

A, NS, CNAME, SOA, PTR, MX, TXT, AAAA = 1, 2, 5, 6, 12, 15, 16, 28
# exists: False when the server says that the name does not exist (NXDOMAIN, RFC 2308).
# For a name with an alias, it speaks of the end of the chain: `alias` gives the chain.
Answer = namedtuple('Answer', 'exists values alias')
TIMEOUT, TRIES = 3, 2


class NoAnswer(Exception):
    """No server answered, or the one that did could not find out."""


def servers():
    try:
        with open('/etc/resolv.conf') as f:
            found = [line.split()[1].split('%')[0] for line in f if line.startswith('nameserver') and len(line.split()) > 1]
    except OSError:
        found = []
    return found[:3] or ['127.0.0.1']


def _question(name, kind, number):
    labels = name.strip('.').encode('idna' if not name.isascii() else 'ascii').split(b'.')
    if any(not 0 < len(x) < 64 for x in labels) or sum(len(x) + 1 for x in labels) > 254:
        raise ValueError(f'not a DNS name: {name[:80]}')
    asked = b''.join(bytes([len(x)]) + x for x in labels) + b'\0' + struct.pack('!HH', kind, 1)
    # Recursion wanted; the last record (EDNS, RFC 6891) accepts answers up to 1232 bytes.
    return struct.pack('!6H', number, 0x0100, 1, 0, 0, 1) + asked + b'\0' + struct.pack('!HHIH', 41, 1232, 0, 0), asked


def _name(data, at):
    """(name, position after it). A name may point to an earlier part of the message."""
    labels, after, jumps = [], None, 0
    while True:
        size = data[at]
        if size >= 192:
            after = after or at + 2
            at, jumps = struct.unpack('!H', data[at:at + 2])[0] & 0x3FFF, jumps + 1
            if jumps > 40:
                raise ValueError('loop in the answer')
        elif size:
            labels.append(data[at + 1:at + 1 + size].decode('latin-1').lower())
            at += 1 + size
        else:
            return '.'.join(labels), after or at + 1


def _read(data, asked, number, kind):
    got, flags, questions, answers, *_rest = struct.unpack('!6H', data[:12])
    if got != number or not flags & 0x8000 or questions != 1 or data[12:12 + len(asked)].lower() != asked.lower():
        raise ValueError('answer to another question')
    code, at, values, alias = flags & 15, 12 + len(asked), [], []
    if code not in (0, 3):
        raise NoAnswer(f'the server answered with the error {code}')
    for _n in range(answers):
        _owner, at = _name(data, at)
        what, _class, _ttl, size = struct.unpack('!HHIH', data[at:at + 10])
        at += 10
        if what == CNAME and kind != CNAME:
            alias.append(_name(data, at)[0])
        elif what == kind:
            if kind in (CNAME, NS, SOA, PTR):
                values.append(_name(data, at)[0])
            elif kind == MX:
                values.append(_name(data, at + 2)[0])
            elif kind == TXT:  # a long text comes in pieces of 255 bytes, to put together (RFC 7208, 3.3)
                text, x = b'', at
                while x < at + size:
                    text += data[x + 1:x + 1 + data[x]]
                    x += 1 + data[x]
                values.append(text.decode('utf-8', 'replace'))
            else:
                values.append(socket.inet_ntop(socket.AF_INET if kind == A else socket.AF_INET6, data[at:at + size]))
        at += size
    return Answer(code == 0, values, alias)


def _by_tcp(server, message):
    with socket.create_connection((server, 53), timeout=TIMEOUT) as s:
        s.sendall(struct.pack('!H', len(message)) + message)
        data = b''
        while len(data) < 2 or len(data) < 2 + struct.unpack('!H', data[:2])[0]:
            piece = s.recv(65535)
            if not piece:
                raise OSError('cut answer')
            data += piece
        return data[2:]


def _by_udp(server, message):
    with socket.socket(socket.AF_INET6 if ':' in server else socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(TIMEOUT)
        s.connect((server, 53))  # only this server can answer
        s.send(message)
        return s.recv(65535)


def ask(name, kind=A):
    """What the DNS says of this name. NoAnswer when it says nothing."""
    number, why = secrets.randbelow(65536), 'no name server'
    message, asked = _question(name, kind, number)
    for _try in range(TRIES):
        for server in servers():
            try:
                data = _by_udp(server, message)
                if data[2] & 2:  # too long for one datagram
                    data = _by_tcp(server, message)
                return _read(data, asked, number, kind)
            except (OSError, ValueError, IndexError, struct.error, NoAnswer) as e:
                why = str(e) or type(e).__name__
    raise NoAnswer(f'{name}: {why}')
