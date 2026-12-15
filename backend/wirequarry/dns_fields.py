"""DNS wire fields used by analysis and packet filters."""
import struct

import dpkt

DNS_TYPES = {1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV',
             35: 'NAPTR', 39: 'DNAME', 43: 'DS', 46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY', 50: 'NSEC3', 52: 'TLSA',
             64: 'SVCB', 65: 'HTTPS', 251: 'IXFR', 252: 'AXFR', 255: 'ANY', 256: 'URI', 257: 'CAA'}


def dns_messages(data, tcp=False):
    if not tcp:
        if data:
            yield data, 0
        return
    cursor = 0
    while cursor + 2 <= len(data):
        size = int.from_bytes(data[cursor:cursor + 2], 'big')
        end = cursor + 2 + size
        if size < 12 or end > len(data):
            break
        yield bytes(data[cursor + 2:end]), cursor
        cursor = end


def dns_fields(payload):
    try:
        if len(payload) < 12 or int.from_bytes(payload[4:6], 'big') > 64:
            return None
        message = dpkt.dns.DNS(bytes(payload))
    except (dpkt.Error, UnicodeError, IndexError, ValueError, struct.error):
        return None
    if message.opcode != dpkt.dns.DNS_QUERY or not (message.qd or message.qr and message.rcode != 0):
        return None
    return message


def question_types(payload, tcp):
    found = set()
    for data, _ in dns_messages(payload, tcp):
        if message := dns_fields(data):
            found.update(q.type for q in message.qd)
    return sorted(found)


def type_token(term):
    value = term.strip().upper()
    if value.isdecimal() and len(value) <= 5 and int(value) <= 65535:
        return int(value)
    return next((number for number, name in DNS_TYPES.items() if name == value), None)


def encoded_types(numbers):
    return ''.join(f'|{number}' for number in numbers) + '|' if numbers else ''
