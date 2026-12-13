#!/usr/bin/env python3
import sys; assert sys.version_info[0] >= 3, "Python 3 required."

import math

from .pallas import Fp, Point
from ..utils import cldiv, lebs2ip, i2leosp
from .group_hash import group_hash

SINSEMILLA_K = 10

# Interprets a string or a list as a sequence of bits.
def str_to_bits(s):
    for c in s:
        assert c in ['0', '1', 0, 1, False, True]
    # Regular Python truthiness is fine here except for bool('0') == True.
    return [c != '0' and bool(c) for c in s]

def pad(n, m):
    padding_needed = n * SINSEMILLA_K - len(m)
    zeros = [0] * padding_needed
    m = list(m) + zeros

    return [lebs2ip(str_to_bits(m[i*SINSEMILLA_K : (i+1)*SINSEMILLA_K])) for i in range(n)]

def sinsemilla_hash_to_point(d, m):
    n = cldiv(len(m), SINSEMILLA_K)
    m = pad(n, m)
    acc = group_hash(b"z.cash:SinsemillaQ", d)

    for m_i in m:
        acc = acc.checked_incomplete_add(
            group_hash(b"z.cash:SinsemillaS", i2leosp(32, m_i))
        ).checked_incomplete_add(acc)

    return acc

def sinsemilla_hash(d, m):
    return sinsemilla_hash_to_point(d, m).extract()
